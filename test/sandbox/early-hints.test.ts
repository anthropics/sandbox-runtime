import { describe, expect, beforeAll, afterAll } from 'bun:test'
import {
  SERVES_EMITTED_CONNECTIONS,
  testWithTls,
} from '../helpers/emitted-connections.js'
import {
  createServer,
  connect,
  type AddressInfo,
  type Server,
  type Socket,
} from 'node:net'
import type { LookupFunction } from 'node:net'
import {
  createServer as createTlsServer,
  connect as tlsConnect,
} from 'node:tls'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'
import { createMitmCA } from '../../src/sandbox/mitm-ca.js'
import { mintLeafCert } from '../../src/sandbox/mitm-leaf.js'

const FIXTURE_DIR = join(import.meta.dir, '..', 'fixtures', 'tls-terminate')
const CA_CERT = join(FIXTURE_DIR, 'ca.crt')
const CA_KEY = join(FIXTURE_DIR, 'ca.key')
const CA_PEM = readFileSync(CA_CERT, 'utf8')

const TLS_UPSTREAM_NAME = 'early-hints.test'

/**
 * Fake upstream speaking raw bytes: an interim 103 head, then the final
 * 200. The 103 carries headers that must not be relayed with it — one
 * named by its Connection header, a Content-Length (an interim head has
 * no body), and a Set-Cookie the proxy is configured to strip from
 * responses — alongside the Link hint that must reach the client.
 */
function answer(socket: Socket): void {
  let buf = ''
  socket.on('error', () => {})
  socket.on('data', chunk => {
    buf += chunk.toString('latin1')
    if (!buf.includes('\r\n\r\n')) return
    buf = ''
    socket.write(
      'HTTP/1.1 103 Early Hints\r\n' +
        'Link: </style.css>; rel=preload; as=style\r\n' +
        'Connection: X-Hop\r\n' +
        'X-Hop: 1\r\n' +
        'Content-Length: 5\r\n' +
        'Set-Cookie: hint=1\r\n' +
        '\r\n' +
        'HTTP/1.1 200 OK\r\n' +
        'Content-Length: 2\r\n' +
        'Set-Cookie: final=1\r\n' +
        '\r\n' +
        'ok',
    )
  })
}

/** Send one request head, read the reply until the connection closes. */
function exchange(socket: Socket, head: string): Promise<string> {
  return new Promise(resolve => {
    let raw = ''
    socket.on('data', chunk => (raw += chunk.toString('latin1')))
    socket.on('error', () => {})
    socket.on('close', () => resolve(raw))
    socket.write(head)
  })
}

describe('103 Early Hints from the upstream', () => {
  // Every case runs a TLS-terminating proxy: skipped where none can run.
  const test = testWithTls
  const ca = createMitmCA({ caCertPath: CA_CERT, caKeyPath: CA_KEY })
  const lookup = ((_hostname, options, callback) => {
    if (typeof options === 'object' && options.all)
      callback(null, [{ address: '127.0.0.1', family: 4 }])
    else callback(null, '127.0.0.1', 4)
  }) as LookupFunction
  let plainUpstream: Server
  let tlsUpstream: Server
  let proxy: Server
  let plainPort: number
  let tlsPort: number
  let proxyPort: number

  const listen = async (server: Server): Promise<number> => {
    await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
    return (server.address() as AddressInfo).port
  }

  beforeAll(async () => {
    plainUpstream = createServer(answer)
    plainPort = await listen(plainUpstream)
    const leaf = mintLeafCert(ca, TLS_UPSTREAM_NAME)
    const leafOnly = leaf.certPem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----\r?\n?/,
    )![0]
    tlsUpstream = createTlsServer(
      { cert: leafOnly, key: leaf.keyPem, ALPNProtocols: ['http/1.1'] },
      answer,
    )
    tlsUpstream.on('tlsClientError', () => {})
    tlsPort = await listen(tlsUpstream)
    proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA: SERVES_EMITTED_CONNECTIONS ? ca : undefined,
      tlsTerminateUpstreamCA: CA_PEM,
      lookupFor: () => lookup,
      stripResponseHeaders: ['set-cookie'],
    })
    proxyPort = await listen(proxy)
  })

  afterAll(async () => {
    await new Promise<void>(r => proxy.close(() => r()))
    await new Promise<void>(r => plainUpstream.close(() => r()))
    await new Promise<void>(r => tlsUpstream.close(() => r()))
  })

  function plainGet(httpVersion = '1.1'): Promise<string> {
    const authority = `127.0.0.1:${plainPort}`
    const socket = connect(proxyPort, '127.0.0.1')
    return exchange(
      socket,
      `GET http://${authority}/ HTTP/${httpVersion}\r\nHost: ${authority}\r\nConnection: close\r\n\r\n`,
    )
  }

  function tlsGet(): Promise<string> {
    const authority = `${TLS_UPSTREAM_NAME}:${tlsPort}`
    return new Promise((resolve, reject) => {
      const raw = connect(proxyPort, '127.0.0.1', () => {
        raw.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`)
      })
      raw.once('error', reject)
      raw.once('data', () => {
        const tls = tlsConnect(
          { socket: raw, ca: CA_PEM, servername: TLS_UPSTREAM_NAME },
          () =>
            resolve(
              exchange(
                tls,
                `GET / HTTP/1.1\r\nHost: ${authority}\r\nConnection: close\r\n\r\n`,
              ),
            ),
        )
        tls.once('error', reject)
      })
    })
  }

  for (const [name, get] of [
    ['plain HTTP', plainGet],
    ['TLS-terminated', tlsGet],
  ] as const) {
    test(`${name}: the 103 head reaches the client ahead of the 200`, async () => {
      const raw = await get()
      const hintsAt = raw.indexOf('HTTP/1.1 103')
      const finalAt = raw.indexOf('HTTP/1.1 200')
      expect(hintsAt).toBe(0)
      expect(finalAt).toBeGreaterThan(hintsAt)
      const hints = raw.slice(hintsAt, finalAt).toLowerCase()
      expect(hints).toContain('link: </style.css>; rel=preload; as=style')
      // Hop-by-hop, framing and stripped response headers stay behind.
      expect(hints).not.toContain('x-hop')
      expect(hints).not.toContain('content-length')
      expect(hints).not.toContain('set-cookie')
      expect(raw.toLowerCase()).not.toContain('set-cookie')
      expect(raw.endsWith('ok')).toBe(true)
    })
  }

  test('plain HTTP: an HTTP/1.0 client is sent no 103, only the 200', async () => {
    const raw = await plainGet('1.0')
    expect(raw.startsWith('HTTP/1.1 200')).toBe(true)
    expect(raw).not.toContain('103')
    expect(raw.endsWith('ok')).toBe(true)
  })
})
