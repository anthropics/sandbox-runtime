import { afterAll, afterEach, describe, expect, test } from 'bun:test'
import { spawn, spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import {
  closeSync,
  mkdtempSync,
  openSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import type { IncomingHttpHeaders, RequestListener } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import {
  type AddressInfo,
  connect,
  createServer,
  type Server,
  type Socket,
} from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import tls from 'node:tls'
import {
  createMitmCA,
  disposeMitmCA,
  generateCa,
  type MitmCA,
} from '../src/sandbox/mitm-ca.js'
import { mintLeafCert } from '../src/sandbox/mitm-leaf.js'
import { connectViaParentProxy } from '../src/sandbox/parent-proxy.js'
import { fakeDecider } from './helpers/fake-decider.js'

// SRT_TEST_PROXY runs these against a build, such as "node dist/srt-proxy.mjs".
const [PROGRAM, ...ENTRY] = process.env.SRT_TEST_PROXY?.split(' ') ?? [
  process.execPath,
  new URL('../src/proxy-main.ts', import.meta.url).pathname,
]
// The flag needs Bun 1.4.4 (docs/srt-proxy.md). CI runs this file on it apart.
const BUN_TOO_OLD =
  !process.env.SRT_TEST_PROXY && Bun.semver.order(Bun.version, '1.4.4') < 0
if (BUN_TOO_OLD)
  console.warn(
    `--parent-proxy tests are skipped: they need Bun 1.4.4 or later, and this is Bun ${Bun.version}`,
  )
const ARGS = [...ENTRY, '--listen', '127.0.0.1:0', '--decider-fd', '3']
// Never resolves, so a request that arrives went through the parent.
const HOST = 'api.invalid'
const MIB = 1 << 20

const dir = mkdtempSync(join(tmpdir(), 'srt-parent-'))
const tokenFile = join(dir, 'token')
const [session, trusted, stranger] = ['session', 'trusted', 'stranger'].map(
  cn => {
    const { certPem, keyPem } = generateCa({ cn })
    writeFileSync(join(dir, `${cn}.crt`), certPem)
    writeFileSync(join(dir, `${cn}.pem`), keyPem + certPem)
    return createMitmCA({ caCertPem: certPem, caKeyPem: keyPem })
  },
) as [MitmCA, MitmCA, MitmCA]

const cleanups: Array<() => unknown> = []
afterEach(() => cleanups.splice(0).forEach(cleanup => cleanup()))
afterAll(async () => {
  await Promise.all([session, trusted, stranger].map(disposeMitmCA))
  rmSync(dir, { recursive: true })
})

function identity(ca: MitmCA, name: string) {
  const { certPem, keyPem } = mintLeafCert(ca, name)
  return { cert: certPem, key: keyPem }
}

async function listen(server: Server): Promise<number> {
  await once(server.listen(0, '127.0.0.1'), 'listening')
  cleanups.push(() => server.close())
  return (server.address() as AddressInfo).port
}

async function until(done: () => boolean): Promise<void> {
  while (!done()) await sleep(10)
}

function head(line: string, headers = 'Connection: close\r\n'): string {
  return `${line} HTTP/1.1\r\nHost: ${HOST}\r\n${headers}\r\n`
}

function readAll(socket: Socket): Promise<string> {
  let text = ''
  socket.on('data', (chunk: Buffer) => (text += chunk.toString('latin1')))
  return new Promise(resolve => socket.once('close', () => resolve(text)))
}

/** Starts client -> srt-proxy -> parent -> upstream. */
async function setup({
  scheme = 'https',
  answer = '200 OK',
  answerAfterMs = 0,
  sendToken = true,
  token = 'first-token\n' as string | null,
  tokenPath = tokenFile,
  parentIdentity = identity(trusted, 'localhost'),
  upstreamIdentity = identity(trusted, HOST),
  serve = ((req, res) => res.end(`<${req.url}>`)) as RequestListener,
  url = '',
} = {}) {
  const requests: IncomingHttpHeaders[] = []
  const upstreamPort = await listen(
    createHttpsServer(upstreamIdentity, (req, res) => {
      requests.push(req.headers)
      serve(req, res)
    }),
  )
  const connects: string[] = []
  const tunnels = new Set<Socket>()
  const accept = (client: Socket): void => {
    tunnels.add(client)
    client.on('error', () => {}).once('close', () => tunnels.delete(client))
    client.once('data', async (request: Buffer) => {
      connects.push(request.toString())
      await sleep(answerAfterMs)
      client.write(`HTTP/1.1 ${answer}\r\n\r\n`)
      const upstream = connect(upstreamPort, '127.0.0.1')
      upstream.on('error', () => client.destroy())
      client.once('close', () => upstream.destroy())
      client.pipe(upstream).pipe(client)
    })
  }
  const parent =
    scheme === 'https'
      ? tls.createServer(parentIdentity, accept)
      : createServer(accept)
  url ||= `${scheme}://localhost:${await listen(parent)}`

  if (token === null) rmSync(tokenFile, { force: true })
  else writeFileSync(tokenFile, token)
  const caFd = openSync(join(dir, 'session.pem'), 'r')
  const child = spawn(
    PROGRAM!,
    [
      ...ARGS,
      '--ca-fd',
      '4',
      '--parent-proxy',
      url,
      ...(sendToken ? ['--parent-proxy-token-file', tokenPath] : []),
    ],
    {
      stdio: ['ignore', 'ignore', 'pipe', 'pipe', caFd],
      env: {
        ...process.env,
        NO_PROXY: '*',
        NODE_EXTRA_CA_CERTS: join(dir, 'trusted.crt'),
      },
    },
  )
  closeSync(caFd)
  cleanups.push(() => child.kill())
  const { streams } = fakeDecider([HOST, `127.0.0.1:${upstreamPort}`], frame =>
    frame.path === '/denied'
      ? { action: 'deny', status: 403, reason: 'no' }
      : { action: 'allow', cred: 'session-token', credential: 'host-secret' },
  )
  streams.input
    .pipe(child.stdio[3] as Socket)
    .on('error', () => {})
    .pipe(streams.output)
  let stderr = ''
  child.stderr!.on('data', chunk => (stderr += chunk))
  await until(() => stderr.includes('serving'))
  const proxy = new URL(`http://${/serving (\S+)/.exec(stderr)![1]}`)

  const open = async (host = HOST, port = 443): Promise<Socket> => {
    const socket = await connectViaParentProxy(proxy, host, port)
    const client = tls.connect({ socket, host, ca: session.certPem })
    cleanups.push(() => client.destroy())
    await once(client, 'secureConnect')
    return client.on('error', () => {})
  }
  const send = async (text = head('GET /')): Promise<string> => {
    const client = await open()
    client.write(text)
    return readAll(client)
  }
  return {
    open,
    send,
    proxy,
    parent,
    connects,
    tunnels,
    requests,
    upstreamPort,
    stderr: () => stderr,
  }
}

/** Writes until `to` stops taking more or has taken `most` bytes, and returns the count. */
async function fill(to: NodeJS.WritableStream, most: number): Promise<number> {
  let sent = 0
  while (sent < most) {
    sent += MIB
    const written = new Promise(resolve =>
      to.write(Buffer.alloc(MIB), () => resolve(true)),
    )
    if (!(await Promise.race([written, sleep(1000)]))) break
  }
  return sent
}

test.skipIf(!BUN_TOO_OLD || process.platform === 'win32')(
  'an older Bun refuses --parent-proxy',
  () => {
    const { status, stderr } = spawnSync(
      PROGRAM!,
      [...ARGS, '--parent-proxy', 'http://proxy.invalid'],
      { stdio: ['ignore', 'ignore', 'pipe', 'pipe'], encoding: 'utf8' },
    )
    expect(status).toBe(2)
    expect(stderr).toStartWith(
      `srt proxy: --parent-proxy needs Node, or Bun 1.4.4 or later (this is Bun ${Bun.version})`,
    )
  },
)

describe.skipIf(BUN_TOO_OLD || process.platform === 'win32')(
  'srt-proxy --parent-proxy',
  () => {
    test.each(['https', 'http'])(
      "an %s parent gets the token, and the upstream only the decider's credential",
      async scheme => {
        const s = await setup({ scheme })
        const forged =
          'Authorization: Bearer guest\r\nProxy-Authorization: Bearer guest\r\nConnection: close\r\n'
        expect(await s.send(head('GET /a', forged))).toContain('</a>')
        expect(s.connects).toEqual([
          `CONNECT ${HOST}:443 HTTP/1.1\r\nHost: ${HOST}:443\r\nProxy-Authorization: Bearer first-token\r\n\r\n`,
        ])
        expect(s.requests[0]!.authorization).toBe('Bearer host-secret')
        expect(JSON.stringify(s.requests)).not.toMatch(/guest|first-token/)
        await until(() => s.tunnels.size === 0)
      },
    )

    test('a denied request never reaches the parent', async () => {
      const s = await setup()
      expect(await s.send(head('GET /denied'))).toStartWith('HTTP/1.1 403')
      expect(s.connects).toEqual([])
    })

    test('the token is read for each tunnel, and a malformed one is not sent', async () => {
      const s = await setup()
      writeFileSync(tokenFile, 'one\r\nX-Injected: two')
      expect(await s.send()).toMatch(/^HTTP\/1.1 502[^]*token file/)
      expect(s.connects).toEqual([])
      writeFileSync(tokenFile, 'second-token')
      expect(await s.send()).toStartWith('HTTP/1.1 200')
      expect(s.connects[0]).toContain('Bearer second-token\r\n')
    })

    test.each([
      [null, "can't be read (ENOENT)"],
      ['two secrets', 'does not hold one token'],
    ])(
      'a token file that holds %p is warned about, and may be put right',
      async (token, problem) => {
        const s = await setup({ token })
        expect(s.stderr()).toMatch(/warning[^]*serving/)
        expect(s.stderr()).toContain(problem)
        const reply = await s.send()
        expect(reply).toStartWith('HTTP/1.1 502')
        expect(reply).toContain(problem)
        expect(reply + s.stderr()).not.toMatch(/secrets|srt-parent-/)
        writeFileSync(tokenFile, 'late-token')
        expect(await s.send()).toStartWith('HTTP/1.1 200')
      },
    )

    test('a token given in place of a path is not quoted', async () => {
      const tokenPath = 'secret'.repeat(1000)
      const s = await setup({ tokenPath })
      expect(s.stderr()).toMatch(/warning[^]*serving/)
      expect((await s.send()) + s.stderr()).not.toContain('secret')
    })

    test('a pipe in place of the token file is refused, not waited on', async () => {
      const tokenPath = join(dir, 'pipe')
      spawnSync('mkfifo', [tokenPath])
      const s = await setup({ tokenPath })
      expect(s.stderr()).toMatch(/warning[^]*not a regular file[^]*serving/)
      expect(await s.send()).toMatch(/^HTTP\/1.1 502 .*not a regular file/)
      rmSync(tokenPath)
      writeFileSync(tokenPath, 'late-token')
      expect(await s.send()).toStartWith('HTTP/1.1 200')
    })

    test('a parent elsewhere that is unreachable gets advice on the network', async () => {
      const s = await setup({
        url: 'http://parent.invalid:3128',
        sendToken: false,
      })
      expect(await s.send()).toMatch(/^HTTP\/1.1 502 .*company's proxy.*VPN/)
    }, 30_000)

    test.each([
      ['403 suspended: ask the help desk', 403, 'parent_refused'],
      ['403 unlisted: ask the help desk', 403, 'host_not_allowed'],
      ['407 unauthenticated', 403, 'parent_refused'],
      ['503 overloaded', 502, 'parent_unavailable'],
    ])(
      "the client is told of the parent's %p",
      async (answer, status, code) => {
        const s = await setup({ answer })
        const reply = await s.send()
        expect(reply).toStartWith(`HTTP/1.1 ${status}`)
        expect(reply).toContain(code)
        expect(reply.split('\r\n')[0]).toContain(answer)
        expect(reply.split('\r\n\r\n')[1]).toContain(answer)
        expect(s.requests).toEqual([])
      },
    )

    test('with the parent down, even a loopback upstream is not dialled', async () => {
      const s = await setup({
        upstreamIdentity: identity(trusted, '127.0.0.1'),
      })
      s.parent.close()
      const client = await s.open('127.0.0.1', s.upstreamPort)
      client.write(head('GET /').replace(HOST, `127.0.0.1:${s.upstreamPort}`))
      expect(await readAll(client)).toMatch(
        /^HTTP\/1.1 502 .*runs srt-proxy \(ECONNREFUSED\)/,
      )
      expect(s.requests).toEqual([])
    })

    test.each([
      ['closes', (socket: Socket) => socket.end()],
      ['resets', (socket: Socket) => socket.resetAndDestroy()],
      ['floods', (socket: Socket) => socket.write('x'.repeat(MIB))],
    ])(
      'a parent that answers and then %s is not called unreachable',
      async (_what, misbehave) => {
        const s = await setup({ scheme: 'http' })
        s.parent.removeAllListeners('connection')
        s.parent.on('connection', (socket: Socket) => {
          socket.on('error', () => {}).once('data', () => misbehave(socket))
          cleanups.push(() => socket.destroy())
        })
        const reply = await s.send()
        expect(reply).toMatch(
          /^HTTP\/1.1 502 the parent proxy did not open the tunnel/,
        )
        expect(reply).not.toContain('VPN')
      },
    )

    test('an https parent that resets before its handshake is not called unreachable', async () => {
      const server = createServer(socket => {
        socket
          .on('error', () => {})
          .once('data', () => socket.resetAndDestroy())
      })
      const s = await setup({
        url: `https://localhost:${await listen(server)}`,
      })
      const reply = await s.send()
      expect(reply).toMatch(
        /^HTTP\/1.1 502 the parent proxy did not open the tunnel \(ECONNRESET\)/,
      )
    })

    test('a request ends when nothing answers through its open tunnel', async () => {
      const s = await setup({ scheme: 'http' })
      let closed = false
      s.parent.removeAllListeners('connection')
      s.parent.on('connection', (socket: Socket) => {
        socket.on('error', () => {}).once('close', () => (closed = true))
        socket.once('data', () => {
          socket.write('HTTP/1.1 200 OK\r\n\r\n')
          socket.resume()
        })
      })
      const reply = await s.send()
      expect(reply).toMatch(
        /^HTTP\/1.1 502 api.invalid did not answer through the parent proxy within 30 seconds/,
      )
      expect(reply).toContain('parent_unavailable')
      await until(() => closed)
    }, 45_000)

    test.each(['http', 'https'])(
      'an %s URL sent without a CONNECT is refused',
      async scheme => {
        const s = await setup()
        const client = connect(Number(s.proxy.port), s.proxy.hostname)
        client.write(head(`GET ${scheme}://${HOST}/`))
        expect(await readAll(client)).toMatch(
          /^HTTP\/1.1 403[^]*tunnel_required/,
        )
      },
    )

    test.each([
      ['another authority', stranger, undefined],
      ['another name', trusted, 'other.invalid'],
    ])(
      'a certificate with %s gets no token or request',
      async (_what, ca, name) => {
        const outer = await setup({
          parentIdentity: identity(ca, name ?? 'localhost'),
        })
        expect(await outer.send()).toStartWith('HTTP/1.1 502')
        expect(outer.connects).toEqual([])
        const inner = await setup({
          upstreamIdentity: identity(ca, name ?? HOST),
        })
        expect(await inner.send()).toMatch(
          /^HTTP\/1.1 502[^]*parent proxy failed \(\w*(CERT|SIGNATURE)/,
        )
        expect(inner.requests).toEqual([])
      },
    )

    test('pipelined requests share one tunnel', async () => {
      const s = await setup({ answerAfterMs: 100 })
      expect(await s.send(head('GET /1', '') + head('GET /2'))).toMatch(
        /<\/1>[^]*<\/2>/,
      )
      expect(s.connects).toHaveLength(1)
    })

    test('a closed tunnel is replaced', async () => {
      const s = await setup({
        serve: (req, res) =>
          res.setHeader('Connection', 'close').end(`<${req.url}>`),
      })
      expect(await s.send(head('GET /1', '') + head('GET /2'))).toMatch(
        /<\/1>[^]*<\/2>/,
      )
      expect(s.connects).toHaveLength(2)
    })

    test('a tunnel that opens after its client left is closed unused', async () => {
      const s = await setup({ answerAfterMs: 500 })
      const client = await s.open()
      client.write(head('GET /'))
      await until(() => s.connects.length === 1)
      client.destroy()
      await until(() => s.tunnels.size === 0)
      expect(s.requests).toEqual([])
    })

    test('a queued request opens no tunnel once its client has left', async () => {
      const s = await setup({ serve: () => {} })
      const client = await s.open()
      client.write(head('GET /1', '') + head('GET /2', ''))
      await until(() => s.requests.length === 1)
      client.destroy()
      await sleep(1000)
      expect(s.tunnels.size).toBe(0)
    })

    test('an idle tunnel that the parent drops is not reused', async () => {
      const s = await setup()
      const client = await s.open()
      const reply = readAll(client)
      client.write(head('GET /1', ''))
      await once(client, 'data')
      await sleep(100)
      s.tunnels.forEach(tunnel => tunnel.end())
      await sleep(500)
      client.write(head('GET /2'))
      expect(await reply).toContain('</2>')
    })

    test('a 407 with no token configured does not blame a token', async () => {
      const s = await setup({ answer: '407 needs auth', sendToken: false })
      const reply = await s.send()
      expect(s.connects[0]).not.toContain('Proxy-Authorization')
      expect(reply).toMatch(/^HTTP\/1.1 403 .*srt-proxy has no token/)
      expect(reply).toContain('parent_refused')
    })

    test('a token that the parent echoes is masked', async () => {
      const s = await setup({ answer: '407 bad token first-token' })
      expect(await s.send()).toContain('(407 bad token ***)')
    })

    test('a stream that the parent cuts does not look complete', async () => {
      const s = await setup({ serve: (_req, res) => res.write('event') })
      const client = await s.open()
      client.write(head('GET /', ''))
      const reply = readAll(client)
      await once(client, 'data')
      s.tunnels.forEach(tunnel => tunnel.destroy())
      expect(await reply).toEndWith('event\r\n')
    })

    test.each(['https', 'http'])(
      'a refused upload is answered, though the %s parent then hangs up',
      async scheme => {
        const s = await setup({
          scheme,
          serve: (_req, res) => {
            for (const tunnel of s.tunnels) {
              const write = tunnel.write.bind(tunnel)
              tunnel.write = (chunk: Buffer) =>
                write(chunk, () => tunnel.destroy())
            }
            res.writeHead(413, { 'Content-Length': 0 }).end()
          },
        })
        // The hang-up races with the next write, so one try could miss it.
        for (let i = 0; i < 50; i++) {
          const client = await s.open()
          const reply = once(client, 'data')
          client.write(head('POST /', `Content-Length: ${16 * MIB}\r\n`))
          client.write(Buffer.alloc(16 * MIB))
          expect(String(await reply)).toStartWith('HTTP/1.1 413')
          client.destroy()
        }
      },
      30_000,
    )

    test.each(['https', 'http'])(
      'an answer cut short ends, though the %s parent has stopped reading the upload',
      async scheme => {
        const s = await setup({
          scheme,
          serve: async (_req, res) => {
            s.tunnels.forEach(tunnel => tunnel.unpipe().pause())
            // With no length, only the end of the answer says it is whole.
            res.useChunkedEncodingByDefault = false
            res.writeHead(413, { Connection: 'close' }).write('cut')
            await sleep(200)
            s.tunnels.forEach(tunnel => tunnel.end())
          },
        })
        const client = await s.open()
        const reply = readAll(client)
        client.write(head('POST /', `Content-Length: ${64 * MIB}\r\n`))
        client.write(Buffer.alloc(64 * MIB))
        expect(await reply).toMatch(/^HTTP\/1.1 413[^]*cut\r\n$/)
      },
    )

    test.each(['https', 'http'])(
      'a whole answer of no stated length stays whole, though the %s parent has stopped reading the upload',
      async scheme => {
        const s = await setup({
          scheme,
          serve: async (_req, res) => {
            s.tunnels.forEach(tunnel => tunnel.unpipe().pause())
            res.useChunkedEncodingByDefault = false
            res.writeHead(413, { Connection: 'close' })
            res.end('whole', () => res.socket!.end())
          },
        })
        const client = await s.open()
        let reply = ''
        client.on('data', (chunk: Buffer) => (reply += chunk.toString()))
        client.write(head('POST /', `Content-Length: ${64 * MIB}\r\n`))
        client.write(Buffer.alloc(64 * MIB))
        await until(() => reply.endsWith('whole\r\n0\r\n\r\n'))
        expect(reply).toStartWith('HTTP/1.1 413')
      },
    )

    test('large bodies arrive whole in both directions', async () => {
      const body = randomBytes(16 * MIB)
      const s = await setup({
        serve: async (req, res) => {
          const chunks: Buffer[] = []
          for await (const chunk of req) chunks.push(chunk)
          res.setHeader('Connection', 'close').end(Buffer.concat(chunks))
        },
      })
      const client = await s.open()
      client.write(
        head(
          'POST /',
          `Content-Length: ${body.length}\r\nConnection: close\r\n`,
        ),
      )
      client.write(body)
      const echoed = Buffer.from(await readAll(client), 'latin1').subarray(
        -body.length,
      )
      const sum = (bytes: Buffer) =>
        createHash('sha256').update(bytes).digest('hex')
      expect(sum(echoed)).toBe(sum(body))
    }, 20_000)

    test('a slow parent holds back an upload', async () => {
      const s = await setup({
        serve: () => s.tunnels.forEach(tunnel => tunnel.unpipe().pause()),
      })
      const client = await s.open()
      client.write(head('POST /', `Content-Length: ${256 * MIB}\r\n`))
      expect(await fill(client, 256 * MIB)).toBeLessThan(128 * MIB)
    }, 30_000)

    test('a slow client holds back a download', async () => {
      let sent: Promise<number> | undefined
      const s = await setup({
        serve: (_req, res) => void (sent = fill(res, 256 * MIB)),
      })
      const client = await s.open()
      client.pause().write(head('GET /'))
      await until(() => sent !== undefined)
      expect(await sent).toBeLessThan(128 * MIB)
    }, 30_000)

    const ADDRESS = '--parent-proxy needs http://<host:port> or https://'
    test.each([
      ['--parent-proxy=', ADDRESS],
      ['--parent-proxy proxy.invalid:3128', ADDRESS],
      ['--parent-proxy https://ana:hunter2@proxy.invalid', ADDRESS],
      ['--parent-proxy https://proxy.invalid/path', ADDRESS],
      ['--parent-proxy-token-file token', ADDRESS],
      [
        '--parent-proxy http://proxy.invalid --parent-proxy-token-file token',
        '--parent-proxy-token-file needs an https or loopback',
      ],
      ['--parent-proxy https://proxy.invalid', '--parent-proxy needs --ca-fd'],
    ])('%s stops the start', (flags, reason) => {
      const { status, stderr } = spawnSync(
        PROGRAM!,
        [...ARGS, ...flags.split(' ')],
        { stdio: ['ignore', 'ignore', 'pipe', 'pipe'], encoding: 'utf8' },
      )
      expect(status).toBe(2)
      expect(stderr).toStartWith(`srt proxy: ${reason}`)
      expect(stderr).not.toContain('hunter2')
    })
  },
)
