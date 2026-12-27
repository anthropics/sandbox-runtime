/**
 * srt-proxy's `--parent-proxy`: the upstream leg of a terminated connection,
 * carried in a CONNECT tunnel through another proxy.
 *
 * The parent may enforce a policy of its own. So unlike the sandbox's
 * `parentProxy` (parent-proxy.ts), no host bypasses it, and the client is
 * told why it refused.
 */

import { constants } from 'node:fs'
import { open } from 'node:fs/promises'
import { Agent, type AgentOptions, type RequestOptions } from 'node:https'
import { connect, isIP, type Socket } from 'node:net'
import { addAbortSignal, Duplex } from 'node:stream'
import tls from 'node:tls'
import { isLoopbackAddress, isLoopbackName } from './address.js'
import { runsOnBun } from './emitted-connection.js'
import {
  ConnectRefusedError,
  openConnectTunnel,
  stripBrackets,
} from './parent-proxy.js'

export type ParentTunnel = {
  /** The parent's `http:` or `https:` origin. */
  url: URL
  /** Holds a bearer token for the parent. Read for each tunnel, so the host can renew it. */
  tokenFile?: string
}

/** A request failed on its way through the parent. The client is shown `message`. */
export class ParentTunnelError extends Error {
  constructor(
    message: string,
    /** Trying again won't help until a token or the parent's policy changes. */
    readonly refused: boolean,
    /** The parent said that the host isn't on its allowlist. */
    readonly unlisted = false,
  ) {
    super(message)
  }
}

/** Names a failure inside an open tunnel, such as an untrusted certificate, by its code alone. */
export function asParentTunnelError(
  err: NodeJS.ErrnoException,
): ParentTunnelError {
  if (err instanceof ParentTunnelError) return err
  return new ParentTunnelError(
    `the connection through the parent proxy failed (${err.code ?? 'no answer'})`,
    false,
  )
}

/** How long a host may take over its TLS handshake once its tunnel is open. */
const HANDSHAKE_TIMEOUT_MS = 30_000

/** An agent whose every socket reaches its request's host through the parent. */
export class ParentTunnelAgent extends Agent {
  private readonly closed = new AbortController()

  constructor(
    private readonly parent: ParentTunnel,
    options: AgentOptions,
  ) {
    super(options)
  }

  // A destroyed agent still opens a socket for a request in its queue.
  override destroy(): void {
    super.destroy()
    this.closed.abort()
  }

  // The socket is returned before its tunnel is open. An agent doesn't count
  // one that arrives by callback until then, so it would exceed maxSockets
  // and miss destroy().
  override createConnection(options: RequestOptions): Duplex {
    const opening = openTunnel(
      this.parent,
      options.host!,
      Number(options.port),
      this.closed.signal,
    )
    const whenOpen = (use: (tunnel: Socket) => void): void =>
      void opening.then(use, () => {})
    // Write errors are left to the tunnel's 'error' listener below.
    const carrier = new Duplex({
      read: () => whenOpen(tunnel => tunnel.resume()),
      write: (chunk: Buffer, _encoding, done) =>
        whenOpen(tunnel => tunnel.write(chunk, () => done())),
      final: done => whenOpen(tunnel => tunnel.end(() => done())),
    })
    const socket = super.createConnection({
      ...options,
      socket: carrier,
    } as RequestOptions)!
    if (runsOnBun()) holdWritesUntilDrained(socket, carrier)
    const fail = (err: Error): void => void socket.destroy(err)
    carrier.on('error', fail)
    opening.then(tunnel => {
      // The CONNECT's own time limit ended with the parent's 200.
      const overdue = setTimeout(
        () =>
          fail(
            new ParentTunnelError(
              `${options.host} did not answer through the parent proxy within ${HANDSHAKE_TIMEOUT_MS / 1000} seconds`,
              false,
            ),
          ),
        HANDSHAKE_TIMEOUT_MS,
      )
      for (const settled of ['secureConnect', 'close'])
        socket.once(settled, () => clearTimeout(overdue))
      tunnel.setKeepAlive(true, 1000)
      holdWriteErrorUntilRead(tunnel)
      tunnel.on('data', (chunk: Buffer) => {
        if (!carrier.push(chunk)) tunnel.pause()
      })
      // Answering a close_notify fails if the parent has closed already. That
      // must not discard what a slow client has yet to read.
      tunnel.on('error', err => {
        const failOnceRead = (): void => {
          if (socket.readableLength + carrier.readableLength === 0) fail(err)
        }
        socket.on('data', () => setImmediate(failOnceRead))
        failOnceRead()
      })
      // A parent that has stopped reading the upload would hold off 'close'.
      // This is an error, so that an answer it cut short does not look whole.
      tunnel.once('end', () => {
        if (tunnel.writableLength > 0)
          tunnel.destroy(
            Object.assign(new Error('closed mid-request'), {
              code: 'ECONNRESET',
            }),
          )
      })
      tunnel.once('close', () => tunnel.errored || carrier.push(null))
    }, fail)
    // Without a close_notify, Bun would leave the ended socket in the pool.
    socket.once('end', () => setImmediate(() => socket.destroy()))
    socket.once('close', () => whenOpen(tunnel => tunnel.destroy()))
    return socket
  }
}

/**
 * Bun's TLS over a stream calls a write done however full that stream is, so
 * a slow parent would make the proxy hold a whole upload.
 */
function holdWritesUntilDrained(socket: Duplex, carrier: Duplex): void {
  const write = socket._write.bind(socket)
  socket._writev = undefined
  socket._write = (chunk, encoding, done) =>
    write(chunk, encoding, err => {
      if (err || !carrier.writableNeedDrain) done(err)
      else carrier.once('drain', done)
    })
}

/**
 * A failed write closes a socket with its input unread. That would lose the
 * answer of an upstream that refuses an upload and hangs up.
 */
export function holdWriteErrorUntilRead(tunnel: Socket): void {
  const write = tunnel._write.bind(tunnel)
  const destroy = tunnel.destroy.bind(tunnel)
  let held: Error | undefined
  let pendingWrite: ((err?: Error | null) => void) | undefined
  let release: (() => void) | undefined
  const finishPendingWrite = (err?: Error | null): void => {
    const done = pendingWrite
    pendingWrite = undefined
    done?.(err)
  }
  const hold = (err: Error): void => {
    if (held) return
    held = err
    release = () => {
      release = undefined
      finishPendingWrite(err)
      if (!tunnel.destroyed) destroy(err)
    }
    tunnel.prependOnceListener('end', release)
  }
  tunnel._writev = undefined
  tunnel._write = (chunk, encoding, done) => {
    if (held) {
      pendingWrite = done
      return
    }
    let settled = false
    const settle = (err?: Error | null): void => {
      if (settled) return
      settled = true
      if (pendingWrite === settle) pendingWrite = undefined
      done(err)
    }
    pendingWrite = settle
    write(chunk, encoding, err => {
      if (settled) return
      if (!err || !tunnel.readable) settle(err)
      else hold(err)
    })
  }
  tunnel.destroy = ((err?: Error) => {
    // Bun's plain-TCP drain and error paths call destroy(err) directly after
    // invoking the write callback (or on native write errors while a write is
    // still in flight), which would otherwise close the socket before its
    // unread reply is delivered.
    if (
      err &&
      tunnel.readable &&
      (err === held || (err as NodeJS.ErrnoException).syscall === 'write')
    ) {
      hold(err)
      return tunnel
    }
    if (release) {
      tunnel.off('end', release)
      release = undefined
    }
    const result = destroy(err)
    if (held) finishPendingWrite(err ?? held)
    return result
  }) as Socket['destroy']
}

/** Network failures, as opposed to those of TLS, which a VPN wouldn't fix. */
const UNREACHABLE =
  /^(ECONN\w+|EPIPE|E(HOST|NET)\w+|ENOTFOUND|EAI_AGAIN|ESERVFAIL|ETIMED?OUT)$/

async function openTunnel(
  { url, tokenFile }: ParentTunnel,
  destHost: string,
  destPort: number,
  signal: AbortSignal,
): Promise<Socket> {
  const token = tokenFile === undefined ? undefined : await readToken(tokenFile)
  const secure = url.protocol === 'https:'
  const host = stripBrackets(url.hostname)
  const port = Number(url.port) || (secure ? 443 : 80)
  let reached = false
  try {
    signal.throwIfAborted()
    return await openConnectTunnel({
      destHost,
      destPort,
      authHeader: token && `Bearer ${token}`,
      readyEvent: secure ? 'secureConnect' : 'connect',
      // Called on the module object, as node:https does, so that a check an
      // embedder adds to tls.connect covers this hop too.
      dial: () =>
        addAbortSignal(
          signal,
          secure
            ? tls.connect({
                host,
                port,
                ...(isIP(host) ? {} : { servername: host }),
              })
            : connect(port, host),
        )
          .setNoDelay()
          .once('connect', () => (reached = true)),
    })
  } catch (err) {
    if (err instanceof ConnectRefusedError)
      throw refusal(
        token ? err.statusLine.split(token).join('***') : err.statusLine,
        token !== undefined,
      )
    const { code, message } = err as NodeJS.ErrnoException
    if (code !== undefined && !UNREACHABLE.test(code))
      throw new ParentTunnelError(
        `could not connect to the parent proxy (${code})`,
        false,
      )
    if (reached)
      throw new ParentTunnelError(
        `the parent proxy did not open the tunnel (${code ?? message})`,
        false,
      )
    throw new ParentTunnelError(
      isLoopbackName(host) || isLoopbackAddress(host)
        ? `can't reach the parent proxy on the machine that runs srt-proxy (${code ?? 'no answer'}). Check that it is running`
        : `can't reach your company's proxy (${code ?? 'no answer'}). Check your network or VPN`,
      false,
    )
  }
}

function refusal(statusLine: string, sentToken: boolean): ParentTunnelError {
  const status = /^HTTP\/1\.[01] ([ -~]{3,300})/.exec(statusLine)?.[1]
  if (status?.startsWith('407'))
    return new ParentTunnelError(
      sentToken
        ? `the parent proxy refused this machine's proxy token (${status}). Signing in to the site won't help: ask whoever runs that proxy for a new token`
        : `the parent proxy asks for authentication (${status}), and srt-proxy has no token for it. Signing in to the site won't help: ask whoever runs srt-proxy`,
      true,
    )
  const text = `the parent proxy refused the connection (${status ?? 'not HTTP'})`
  return status?.startsWith('403')
    ? new ParentTunnelError(
        `${text}. Signing in to the site won't help`,
        true,
        /^403 unlisted\b/.test(status),
      )
    : new ParentTunnelError(text, false)
}

/** Rejects with what is wrong with the file. Never quotes what it holds. */
export async function readToken(path: string): Promise<string> {
  const bad = (problem: string): never => {
    throw new ParentTunnelError(
      `the parent proxy's token file ${problem}`,
      false,
    )
  }
  const unreadable = (err: NodeJS.ErrnoException): never =>
    bad(`can't be read (${err.code})`)
  // Opening or reading a pipe could otherwise wait forever. Windows has no such flag.
  const flags = constants.O_RDONLY | (constants.O_NONBLOCK ?? 0)
  const file = await open(path, flags).catch(unreadable)
  try {
    if (!(await file.stat()).isFile()) bad('is not a regular file')
    const token = (await file.readFile('latin1').catch(unreadable)).trim()
    if (!/^[!-~]+$/.test(token)) bad('does not hold one token')
    return token
  } finally {
    await file.close()
  }
}
