import { describe, it, expect, spyOn } from 'bun:test'
import {
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import type { Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  generateProxyEnvVars,
  CA_TRUST_VARS,
} from '../../src/sandbox/sandbox-utils.js'
import * as platform from '../../src/utils/platform.js'
import { quote } from '../../src/utils/shell-quote.js'
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'
import type { SandboxRuntimeConfig } from '../../src/sandbox/sandbox-config.js'
import { bwrapCanNamespaceNetwork } from '../helpers/bwrap-namespace.js'
import { spawnAsync } from '../helpers/spawn.js'
import { isLinux, isWindows } from '../helpers/platform.js'

describe('generateProxyEnvVars', () => {
  it('sets CLOUDSDK_PROXY_TYPE to http (gcloud rejects "https")', () => {
    // gcloud's proxy/type only accepts http, http_no_tunnel, socks4, socks5.
    // Our local proxy is an HTTP CONNECT proxy regardless of the traffic it
    // tunnels, so the value must be "http" — see issue #151.
    const env = generateProxyEnvVars(3128, 1080)

    expect(env).toContain('CLOUDSDK_PROXY_TYPE=http')
    expect(env).toContain('CLOUDSDK_PROXY_ADDRESS=localhost')
    expect(env).toContain('CLOUDSDK_PROXY_PORT=3128')
    expect(env).not.toContain('CLOUDSDK_PROXY_TYPE=https')
  })

  it('omits CLOUDSDK_PROXY_* when no HTTP proxy port is configured', () => {
    const env = generateProxyEnvVars(undefined, 1080)

    expect(env.some(v => v.startsWith('CLOUDSDK_PROXY_'))).toBe(false)
  })

  describe('GRPC_PROXY', () => {
    const grpcNames = ['GRPC_PROXY', 'grpc_proxy']

    it('advertises the HTTP CONNECT proxy, and never SOCKS alongside it', () => {
      // gRPC C-core rejects socks5h:// ("scheme not supported in proxy URI"),
      // ignores the var, and resolves directly via c-ares — which the sandbox
      // blocks. It must get an http:// URL, and must not also get a socks one:
      // two values for the same var in the child env is a coin flip.
      const env = generateProxyEnvVars(3128, 1080)

      for (const name of grpcNames) {
        expect(env).toContain(`${name}=http://localhost:3128`)
        expect(env.filter(v => v.startsWith(`${name}=`))).toHaveLength(1)
      }
    })

    it('carries proxy credentials in the URL', () => {
      const env = generateProxyEnvVars(3128, 1080, undefined, 'tok')

      for (const name of grpcNames) {
        expect(env).toContain(`${name}=http://srt:tok@localhost:3128`)
      }
    })

    it('is emitted when only an HTTP proxy port is configured', () => {
      // The value does not depend on the SOCKS port, and a gRPC client in an
      // HTTP-only sandbox needs it just as much.
      const env = generateProxyEnvVars(3128, undefined)

      for (const name of grpcNames) {
        expect(env).toContain(`${name}=http://localhost:3128`)
      }
    })

    it('falls back to SOCKS when no HTTP proxy port is configured', () => {
      const env = generateProxyEnvVars(undefined, 1080)

      for (const name of grpcNames) {
        expect(env).toContain(`${name}=socks5h://localhost:1080`)
      }
    })
  })

  describe('caCertPath', () => {
    it('sets all trust env vars to the CA path when provided', () => {
      const env = generateProxyEnvVars(3128, 1080, '/etc/srt/ca.crt')
      for (const v of CA_TRUST_VARS) {
        expect(env).toContain(`${v}=/etc/srt/ca.crt`)
      }
    })

    it('sets trust env vars even when no proxy ports are configured', () => {
      // tlsTerminate implies network restriction in practice, but the env-var
      // helper should not couple the two.
      const env = generateProxyEnvVars(undefined, undefined, '/etc/srt/ca.crt')
      for (const v of CA_TRUST_VARS) {
        expect(env).toContain(`${v}=/etc/srt/ca.crt`)
      }
    })

    it('omits trust env vars when caCertPath is not provided', () => {
      const env = generateProxyEnvVars(3128, 1080)
      for (const v of CA_TRUST_VARS) {
        expect(env.some(e => e.startsWith(`${v}=`))).toBe(false)
      }
    })
  })

  describe('NO_PROXY', () => {
    it('does not exclude .local hostnames from the proxy', () => {
      // Under network restriction the child has no usable resolver, so a
      // NO_PROXY match on *.local makes clients attempt direct getaddrinfo()
      // and fail before any request is sent. .local must go through the
      // proxy so the parent resolves it (e.g. k8s *.svc.cluster.local).
      const env = generateProxyEnvVars(3128, 1080)
      for (const name of ['NO_PROXY', 'no_proxy']) {
        const entry = env.find(e => e.startsWith(`${name}=`))
        expect(entry).toBeDefined()
        const tokens = entry!.slice(name.length + 1).split(',')
        expect(tokens).not.toContain('.local')
        expect(tokens).not.toContain('*.local')
      }
    })

    it.if(isLinux)(
      'sandboxed curl to a .local hostname reaches the parent proxy',
      async () => {
        let proxy: Server | undefined
        const received: string[] = []
        try {
          proxy = createServer((req, res) => {
            received.push(req.url ?? '')
            res.writeHead(200)
            res.end('ok')
          })
          proxy.on('connect', (req, sock) => {
            received.push(req.url ?? '')
            sock.end('HTTP/1.1 200 OK\r\n\r\n')
          })
          const proxyPort = await new Promise<number>((resolve, reject) => {
            proxy!.on('error', reject)
            proxy!.listen(0, '127.0.0.1', () =>
              resolve((proxy!.address() as AddressInfo).port),
            )
          })

          const config: SandboxRuntimeConfig = {
            network: {
              allowedDomains: ['srt-test.local'],
              deniedDomains: [],
              httpProxyPort: proxyPort,
            },
            filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          }
          await SandboxManager.initialize(config)
          expect(SandboxManager.getProxyPort()).toBe(proxyPort)

          const wrapped = await SandboxManager.wrapWithSandbox(
            'curl -s --max-time 5 http://srt-test.local:8080/',
          )
          const result = await spawnAsync(wrapped, {
            shell: true,
            encoding: 'utf8',
            timeout: 10000,
          })

          expect(result.status).toBe(0)
          // Plain HTTP via proxy → absolute-form request line.
          expect(received).toContain('http://srt-test.local:8080/')
        } finally {
          await SandboxManager.reset()
          if (proxy) {
            await new Promise<void>(r => proxy!.close(() => r()))
          }
        }
      },
    )
  })

  describe('GIT_CONFIG_PARAMETERS', () => {
    const noGitSandbox = isWindows
      ? ' [SKIPPED: Windows]'
      : !Bun.which('git')
        ? ' [SKIPPED: no git]'
        : isLinux && !(bwrapCanNamespaceNetwork() && Bun.which('socat'))
          ? ' [SKIPPED: no network namespaces or socat]'
          : ''

    it('with a token: Basic pre-sent, and no credential helper for the proxy URL', () => {
      expect(
        generateProxyEnvVars(3128, 1080, undefined, 'tok').filter(v =>
          v.startsWith('GIT_CONFIG_PARAMETERS='),
        ),
      ).toEqual([
        `GIT_CONFIG_PARAMETERS='http.proxyAuthMethod=basic' 'credential.http://localhost:3128.helper='`,
      ])
    })

    it.skipIf(noGitSandbox !== '')(
      `git through the proxy keeps its credential helpers for the remote and runs none for the proxy${noGitSandbox}`,
      async () => {
        // After every successful request git approves the proxy credential,
        // which runs each configured helper's `store` on it. A Keychain
        // helper the sandbox denies prints `fatal: failed to store` each
        // time; a helper that can write keeps the session's token.
        let remote: Server | undefined
        const dir = realpathSync(mkdtempSync(join(tmpdir(), 'srt-git-cred-')))
        const log = join(dir, 'helper.log')
        try {
          const remoteAuth = `Basic ${Buffer.from('u:p').toString('base64')}`
          remote = createServer((req, res) => {
            if (req.headers.authorization !== remoteAuth) {
              res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="r"' })
            } else {
              res.writeHead(200, { 'Content-Type': 'text/plain' })
            }
            res.end()
          })
          const port = await new Promise<number>((resolve, reject) => {
            remote!.on('error', reject)
            remote!.listen(0, '127.0.0.1', () =>
              resolve((remote!.address() as AddressInfo).port),
            )
          })
          writeFileSync(
            join(dir, 'helper'),
            `#!/bin/sh\necho "$1 $(sed -n 's/^host=//p')" >> ${quote([log])}\n` +
              `[ "$1" = get ] && printf 'username=u\\npassword=p\\n'\nexit 0\n`,
            { mode: 0o755 },
          )
          writeFileSync(
            join(dir, 'gitconfig'),
            `[credential]\n\thelper = ${join(dir, 'helper')}\n`,
          )

          await SandboxManager.initialize({
            network: {
              allowedDomains: [`127.0.0.1:${port}`],
              deniedDomains: [],
            },
            filesystem: { denyRead: [], allowWrite: [dir], denyWrite: [] },
          })

          // NO_PROXY is cleared so the loopback remote is reached through
          // the proxy, the only way out of the sandbox's network.
          const wrapped = await SandboxManager.wrapWithSandbox(
            `NO_PROXY= no_proxy= GIT_CONFIG_NOSYSTEM=1 ` +
              `GIT_CONFIG_GLOBAL=${quote([join(dir, 'gitconfig')])} ` +
              `git ls-remote http://127.0.0.1:${port}/repo.git`,
          )
          // Run outside any repository, so no repository's own config adds
          // helpers.
          const result = await spawnAsync(wrapped, {
            shell: true,
            encoding: 'utf8',
            timeout: 20000,
            cwd: dir,
          })

          expect(result.status).toBe(0)
          expect(readFileSync(log, 'utf8')).toBe(
            `get 127.0.0.1:${port}\nstore 127.0.0.1:${port}\n`,
          )
        } finally {
          await SandboxManager.reset()
          if (remote) {
            await new Promise<void>(r => remote!.close(() => r()))
          }
          rmSync(dir, { recursive: true, force: true })
        }
      },
    )
  })

  describe('GIT_SSH_COMMAND', () => {
    const MUX_OFF = 'ssh -o ControlMaster=no -o ControlPath=none'
    const NC_SOCKS = `${MUX_OFF} -o ProxyCommand='nc -X 5 -x localhost:1080 %h %p'`

    /** The ssh variables `generateProxyEnvVars` emits on `os`, by name. */
    function sshVars(
      os: platform.Platform,
      ...args: Parameters<typeof generateProxyEnvVars>
    ): Record<string, string> {
      const spy = spyOn(platform, 'getPlatform').mockReturnValue(os)
      try {
        return Object.fromEntries(
          generateProxyEnvVars(...args)
            .filter(v => /^(GIT_SSH_COMMAND|SRT_SSH_PROXY_COMMAND)=/.test(v))
            .map(v => [
              v.slice(0, v.indexOf('=')),
              v.slice(v.indexOf('=') + 1),
            ]),
        )
      } finally {
        spy.mockRestore()
      }
    }

    it('macOS, one port for both protocols and a token: an authenticated CONNECT, the credential in a variable of its own', () => {
      for (const [encodedCommand, user] of [
        [undefined, 'srt'],
        ['Zm9v+/8=', 'srt.Zm9v+/8='],
      ] as const) {
        const basic = Buffer.from(`${user}:tok`).toString('base64')
        const vars = sshVars(
          'macos',
          3128,
          3128,
          undefined,
          'tok',
          false,
          encodedCommand,
        )
        expect(vars).toEqual({
          SRT_SSH_PROXY_COMMAND:
            'LC_ALL=C; no() { printf "sandbox proxy: %s\\n" "$*" >&2; exit 1; }; ' +
            'case $1 in ""|*[!A-Za-z0-9._:-]*) no bad host;; *:*) set -- "[$1]" "$2";; esac; ' +
            'case $2 in ""|*[!0-9]*) no bad port;; esac; ' +
            'exec 3<&0; ' +
            `{ printf "CONNECT %s HTTP/1.1\\r\\nHost: %s\\r\\nProxy-Authorization: Basic ${basic}\\r\\n\\r\\n" "$1:$2" "$1:$2"; exec /bin/cat <&3; } | ` +
            '/usr/bin/nc 127.0.0.1 3128 | ' +
            '{ read -r v why; while read -r v; do case $v in ""|?) break;; esac; done; ' +
            'case $why in "200 "*) exec /bin/cat;; esac; ' +
            'why=${why%?}; no "$1:$2: ${why:-no answer}"; } & ' +
            'exec >&-; wait $!',
          GIT_SSH_COMMAND: `${MUX_OFF} -o ProxyCommand="/bin/sh -c 'eval \\"\\\${SRT_SSH_PROXY_COMMAND:?unset, but GIT_SSH_COMMAND needs it}\\"' sh '%h' %p"`,
        })
        // What ends up in arguments names neither the token nor its encoding.
        expect(vars.GIT_SSH_COMMAND).not.toContain('tok')
        expect(vars.GIT_SSH_COMMAND).not.toContain(basic)
      }
    })

    it('macOS without a token, with a SOCKS port of its own, or without an HTTP port: nc over SOCKS, as before', () => {
      const cases: Array<Parameters<typeof generateProxyEnvVars>> = [
        [1080, 1080],
        [3128, 1080],
        [3128, 1080, undefined, 'tok'],
        [undefined, 1080, undefined, 'tok'],
      ]
      for (const args of cases) {
        expect(sshVars('macos', ...args)).toEqual({ GIT_SSH_COMMAND: NC_SOCKS })
      }
    })

    // The ports and the token are the manager's own, on any host: what macOS
    // would be given for them follows from those three alone.
    it.skipIf(isWindows)(
      'macOS: ssh leaves nc over SOCKS only for the listener nc cannot use, the one of the library',
      async () => {
        for (const [httpProxyPort, socksProxyPort] of [
          [undefined, undefined],
          [undefined, 41080],
          [43128, undefined],
          [43128, 41080],
        ]) {
          try {
            await SandboxManager.initialize({
              network: {
                allowedDomains: ['example.com'],
                deniedDomains: [],
                httpProxyPort,
                socksProxyPort,
              },
              filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
            })
            const socks = SandboxManager.getSocksProxyPort()!
            const vars = sshVars(
              'macos',
              SandboxManager.getProxyPort(),
              socks,
              undefined,
              SandboxManager.getProxyAuthToken(),
            )
            if (httpProxyPort === undefined && socksProxyPort === undefined) {
              expect(vars.SRT_SSH_PROXY_COMMAND).toContain(
                `| /usr/bin/nc 127.0.0.1 ${socks} |`,
              )
              expect(vars.GIT_SSH_COMMAND).toContain('SRT_SSH_PROXY_COMMAND')
            } else {
              expect(socks).toBe(socksProxyPort ?? socks)
              expect(vars).toEqual({
                GIT_SSH_COMMAND: `${MUX_OFF} -o ProxyCommand='nc -X 5 -x localhost:${socks} %h %p'`,
              })
            }
          } finally {
            await SandboxManager.reset()
          }
        }
      },
    )

    it('Linux: socat, unchanged', () => {
      expect(sshVars('linux', 3128, 1080)).toEqual({
        GIT_SSH_COMMAND: `${MUX_OFF} -o ProxyCommand='socat - PROXY:localhost:%h:%p,proxyport=3128'`,
      })
      expect(
        sshVars('linux', 3128, 1080, undefined, 'tok', false, 'Zm9v'),
      ).toEqual({
        GIT_SSH_COMMAND: `${MUX_OFF} -o ProxyCommand='socat - PROXY:localhost:%h:%p,proxyport=3128,proxyauth=srt.Zm9v:tok'`,
      })
      expect(sshVars('linux', undefined, 1080, undefined, 'tok')).toEqual({})
    })

    it('Windows, and no SOCKS port: not set', () => {
      expect(sshVars('windows', 3128, 3128, undefined, 'tok')).toEqual({})
      expect(sshVars('macos', 3128, undefined, undefined, 'tok')).toEqual({})
    })
  })
})
