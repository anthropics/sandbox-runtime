/**
 * `srt proxy` argument handling, shared by the `srt` CLI and the
 * standalone proxy entry (proxy-main.ts). Kept free of anything that needs
 * files next to the bundle (vendor/, or package.json read at run time), so
 * it compiles into a single executable. The package manifest is a static
 * import, which a bundler embeds.
 */
import pkg from '../package.json' with { type: 'json' }
import { Command, InvalidArgumentError } from 'commander'
import { isIPv4, isIPv6 } from 'node:net'
import { stripBrackets } from './sandbox/parent-proxy.js'
import { type ParentTunnel, readToken } from './sandbox/parent-tunnel.js'
import {
  DEFAULT_CREDENTIAL_PLACEMENTS,
  openFdStreams,
  readPemFromFd,
  startProxyOnly,
} from './sandbox/proxy-only.js'

export async function runProxyCli(argv: string[]): Promise<void> {
  // `--version` anywhere on the command line prints one line and does nothing
  // else: no other option is parsed, so no descriptor is opened, nothing is
  // read or bound, and the process ends once the line is written.
  if (argv.includes('--version')) {
    process.stdout.write(`srt-proxy ${pkg.version}\n`)
    return
  }
  const program = new Command('srt-proxy')
    .description(
      'Run only the HTTP proxy, deciding every request through an external decider on inherited fds.',
    )
    .option(
      '--listen-fd <fd>',
      'accept connections on this inherited listening socket',
      parseFd,
    )
    .option(
      '--listen <host:port>',
      'listen on this loopback address instead (development); a non-loopback address needs --listen-any-interface',
    )
    .option(
      '--listen-any-interface',
      'let --listen bind a non-loopback address: the listener is unauthenticated and reachable from other hosts',
    )
    .option(
      '--decider-fd <fd>',
      'bidirectional decider stream (a socket)',
      parseFd,
    )
    .option(
      '--decider-in <fd>',
      'decider -> proxy stream (with --decider-out)',
      parseFd,
    )
    .option(
      '--decider-out <fd>',
      'proxy -> decider stream (with --decider-in)',
      parseFd,
    )
    .option('--lifeline-fd <fd>', 'shut down when this stream ends', parseFd)
    .option(
      '--ca-fd <fd>',
      'read the TLS-termination CA (key and certificate PEM) from this fd',
      parseFd,
    )
    .option(
      '--strip-response-header <name...>',
      'response headers never passed back',
    )
    .option(
      '--plaintext-header-set',
      'let allow verdicts set headers on plain-HTTP requests (cleartext)',
    )
    .option(
      '--parent-proxy <url>',
      'send every allowed request through this HTTP or HTTPS proxy, and none directly',
    )
    .option(
      '--parent-proxy-token-file <path>',
      'read a bearer token for --parent-proxy from this regular file, for each connection',
    )
    .option(
      '--basic-credential-class <name...>',
      'send credentials of these classes as HTTP Basic: their value is the base64 of user:password',
    )
    .option('-d, --debug', 'enable debug logging')
    .option(
      '--version',
      'print "srt-proxy <version>" and exit; every other option is ignored',
    )
    .exitOverride(err => {
      process.exit(err.exitCode === 0 ? 0 : 2)
    })
  program.parse(argv, { from: 'user' })
  const o = program.opts<Record<string, unknown>>()
  if (o.debug) process.env.SRT_DEBUG = 'true'
  // Diagnostics: with SRT_PROXY_REPORT_RSS_MS set to a positive integer N,
  // report the resident set size on stderr every N ms, for hosts that cannot
  // read another process's memory use.
  const rssEvery = Number(process.env.SRT_PROXY_REPORT_RSS_MS)
  if (Number.isInteger(rssEvery) && rssEvery > 0) {
    setInterval(() => {
      process.stderr.write(`srt-proxy rss ${process.memoryUsage().rss}\n`)
    }, rssEvery).unref()
  }
  const fail = (msg: string): never => {
    console.error(`srt proxy: ${msg}`)
    process.exit(2)
  }
  const inFd = (o.deciderFd ?? o.deciderIn) as number | undefined
  const outFd = (o.deciderFd ?? o.deciderOut) as number | undefined
  if (inFd === undefined || outFd === undefined)
    fail(
      'a decider is required (--decider-fd, or --decider-in and --decider-out)',
    )
  let listen: { fd: number } | { host: string; port: number }
  if (typeof o.listenFd === 'number') listen = { fd: o.listenFd }
  else if (typeof o.listen === 'string') {
    const i = o.listen.lastIndexOf(':')
    const rawHost = i < 0 ? '' : o.listen.slice(0, i)
    const host = /^\[.*\]$/.test(rawHost) ? rawHost.slice(1, -1) : rawHost
    const portText = o.listen.slice(i + 1)
    const port = Number(portText)
    if (i < 0 || !/^\d+$/.test(portText) || port > 65535)
      return fail(
        `--listen needs <host:port> with a port from 0 to 65535 (got ${JSON.stringify(o.listen)})`,
      )
    if (!isLoopbackHost(host)) {
      // The listener has no authentication of its own: an empty host binds
      // every interface, so only an explicit flag may leave loopback.
      if (o.listenAnyInterface !== true)
        return fail(
          `--listen ${JSON.stringify(o.listen)} is not a loopback address (127.0.0.0/8, [::1] or localhost); pass --listen-any-interface to bind it anyway`,
        )
      console.error(
        `srt proxy: warning: --listen-any-interface: the listener on ${o.listen} is reachable from other hosts and is unauthenticated`,
      )
    }
    listen = { host, port }
  } else return fail('--listen-fd (or --listen for development) is required')
  try {
    const p = startProxyOnly({
      listen,
      decider:
        inFd === outFd
          ? openFdStreams(inFd!)
          : {
              input: openFdStreams(inFd!).input,
              output: openFdStreams(outFd!).output,
            },
      caPem: typeof o.caFd === 'number' ? readPemFromFd(o.caFd) : undefined,
      lifeline:
        typeof o.lifelineFd === 'number'
          ? openFdStreams(o.lifelineFd).input
          : undefined,
      stripResponseHeaders: o.stripResponseHeader as string[] | undefined,
      plaintextHeaderSet: o.plaintextHeaderSet === true,
      credentialPlacements: [
        ...((o.basicCredentialClass as string[] | undefined) ?? []).map(
          name => ({ class: name, scheme: 'basic' as const }),
        ),
        ...DEFAULT_CREDENTIAL_PLACEMENTS,
      ],
      parentTunnel: parseParentTunnel(
        o.parentProxy as string | undefined,
        o.parentProxyTokenFile as string | undefined,
        typeof o.caFd === 'number',
      ),
      onClosed: why => {
        console.error(`srt proxy: stopped (${why})`)
        process.exit(why.startsWith('start failed') ? 1 : 0)
      },
    })
    process.once('SIGTERM', () => void p.close('SIGTERM'))
    await p.ready
    await warnOfBadTokenFile(o.parentProxyTokenFile as string | undefined)
    const a = 'fd' in listen ? null : p.listener.address()
    console.error(
      `srt proxy: serving ${a && typeof a !== 'string' ? `${a.address}:${a.port}` : `fd ${(listen as { fd: number }).fd}`}`,
    )
  } catch (e) {
    fail((e as Error).message)
  }
}

function parseParentTunnel(
  address: string | undefined,
  tokenFile: string | undefined,
  terminatesTls: boolean,
): ParentTunnel | undefined {
  if (address === undefined && tokenFile === undefined) return undefined
  const bun = process.versions.bun
  if (bun && bun.localeCompare('1.4.4', 'en', { numeric: true }) < 0)
    throw new Error(
      `--parent-proxy needs Node, or Bun 1.4.4 or later (this is Bun ${bun})`,
    )
  const url = address && URL.canParse(address) ? new URL(address) : undefined
  // The address isn't quoted, since a rejected one may hold a password.
  if (!url || !/^https?:$/.test(url.protocol) || url.href !== `${url.origin}/`)
    throw new Error(
      '--parent-proxy needs http://<host:port> or https://<host:port>, with no user or path',
    )
  if (
    tokenFile !== undefined &&
    url.protocol === 'http:' &&
    !isLoopbackHost(stripBrackets(url.hostname))
  )
    throw new Error(
      '--parent-proxy-token-file needs an https or loopback --parent-proxy, so that the token is not sent in cleartext',
    )
  if (!terminatesTls)
    throw new Error(
      '--parent-proxy needs --ca-fd, since only requests in a terminated tunnel go through the parent',
    )
  return { url, tokenFile }
}

/** Only a warning, since the host may write the file later. */
async function warnOfBadTokenFile(path: string | undefined): Promise<void> {
  if (path === undefined) return
  // The path isn't quoted, since a host may pass the token itself by mistake.
  await readToken(path).catch((err: Error) =>
    console.error(`srt proxy: warning: ${err.message}`),
  )
}

/** Whether a `--listen` host can only be reached from this machine. */
export function isLoopbackHost(host: string): boolean {
  if (host.toLowerCase() === 'localhost') return true
  if (isIPv4(host)) return host.startsWith('127.')
  return isIPv6(host) && /^(0{1,4}:){7}0{0,3}1$|^::0{0,3}1$/.test(host)
}

/**
 * Parse a descriptor option. parseInt would silently truncate a malformed
 * value to a different descriptor than the one spelled: 3abc and 3.9 both
 * become 3, and 0x3 becomes 0. A value that is not a plain non-negative
 * integer is a usage error instead, reported before any descriptor is
 * opened. The upper bound is the largest descriptor Node accepts.
 */
function parseFd(value: string): number {
  if (!/^\d+$/.test(value) || Number(value) > 2147483647) {
    throw new InvalidArgumentError(
      'must be a non-negative integer file descriptor.',
    )
  }
  return Number(value)
}
