import { describe, test, expect, beforeAll, afterAll } from 'bun:test'
import { describeWithTls } from '../helpers/emitted-connections.js'
import { readFileSync } from 'node:fs'
import { createServer as createHttpServer, type Server } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import { connect, type LookupFunction, type Socket } from 'node:net'
import { type AddressInfo } from 'node:net'
import { connect as tlsConnect } from 'node:tls'
import { join } from 'node:path'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'
import { createMitmCA } from '../../src/sandbox/mitm-ca.js'
import { mintLeafCert } from '../../src/sandbox/mitm-leaf.js'
import { resolveParentProxy } from '../../src/sandbox/parent-proxy.js'

/**
 * End-to-end: client -> SRT HTTP proxy -> parent HTTP proxy -> origin.
 * The parent proxy records every CONNECT it receives so we can assert SRT
 * chained through it rather than dialing the origin directly.
 */
describe('parent-proxy: HTTP CONNECT tunnelling', () => {
  let origin: Server
  let originPort: number
  let parent: Server
  let parentPort: number
  let srt: Server
  let srtPort: number
  const parentConnects: string[] = []

  beforeAll(async () => {
    // Origin: plain HTTP server that responds with a marker body.
    origin = createHttpServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end('hello-from-origin')
    })
    await new Promise<void>(r => origin.listen(0, '127.0.0.1', r))
    originPort = (origin.address() as AddressInfo).port

    // Parent proxy: handles CONNECT by dialing the requested host:port and
    // piping. Records each CONNECT target.
    parent = createHttpServer()
    parent.on('connect', (req, clientSock) => {
      parentConnects.push(req.url!)
      const [h, p] = req.url!.split(':')
      const up = connect(Number(p), h, () => {
        clientSock.write('HTTP/1.1 200 OK\r\n\r\n')
        up.pipe(clientSock)
        clientSock.pipe(up)
      })
      up.on('error', () => clientSock.destroy())
    })
    await new Promise<void>(r => parent.listen(0, '127.0.0.1', r))
    parentPort = (parent.address() as AddressInfo).port

    // SRT proxy configured with the parent.
    srt = createHttpProxyServer({
      filter: () => true,
      parentProxy: resolveParentProxy({
        http: `http://127.0.0.1:${parentPort}`,
        // Deliberately NOT putting 127.0.0.1 in noProxy — we want to test
        // that the always-bypass-loopback rule works. But for this test we
        // need to tunnel to 127.0.0.1, so use a noProxy that excludes nothing
        // and reach origin via a name that isn't loopback-special-cased.
        // Simpler: just test that the CONNECT goes to the parent by using a
        // hostname alias. We'll use 'localtest.me' style by targeting the
        // literal IP but as a string the bypass check won't treat as loopback
        // — actually it will. So instead: put noProxy empty and connect to
        // 127.0.0.1, and assert it BYPASSES (direct). Then use a second test
        // for the tunnel path with a non-loopback target.
        noProxy: '',
      }),
    })
    await new Promise<void>(r => srt.listen(0, '127.0.0.1', () => r()))
    srtPort = (srt.address() as AddressInfo).port
  })

  afterAll(async () => {
    await Promise.all([
      new Promise<void>(r => origin.close(() => r())),
      new Promise<void>(r => parent.close(() => r())),
      new Promise<void>(r => srt.close(() => r())),
    ])
  })

  test('loopback destination bypasses parent proxy', async () => {
    parentConnects.length = 0
    const body = await connectAndGet(srtPort, '127.0.0.1', originPort, '/')
    expect(body).toContain('hello-from-origin')
    // Parent should NOT have seen this — loopback always bypasses.
    expect(parentConnects).toEqual([])
  })

  test('non-loopback destination tunnels through parent', async () => {
    // Spin up a second SRT proxy whose parentProxy has noProxy empty, and
    // hit a non-loopback hostname that resolves to the origin. We fake this
    // by having the parent proxy rewrite the CONNECT target to our origin.
    parentConnects.length = 0

    const rewritingParent = createHttpServer()
    rewritingParent.on('connect', (req, clientSock) => {
      parentConnects.push(req.url!)
      // Ignore requested target; always connect to our local origin.
      const up = connect(originPort, '127.0.0.1', () => {
        clientSock.write('HTTP/1.1 200 OK\r\n\r\n')
        up.pipe(clientSock)
        clientSock.pipe(up)
      })
      up.on('error', () => clientSock.destroy())
    })
    await new Promise<void>(r => rewritingParent.listen(0, '127.0.0.1', r))
    const rpPort = (rewritingParent.address() as AddressInfo).port

    const srt2 = createHttpProxyServer({
      filter: () => true,
      parentProxy: resolveParentProxy({
        http: `http://127.0.0.1:${rpPort}`,
        noProxy: '',
      }),
    })
    await new Promise<void>(r => srt2.listen(0, '127.0.0.1', () => r()))
    const srt2Port = (srt2.address() as AddressInfo).port

    try {
      const body = await connectAndGet(srt2Port, 'upstream.example', 80, '/')
      expect(body).toContain('hello-from-origin')
      expect(parentConnects).toEqual(['upstream.example:80'])
    } finally {
      await new Promise<void>(r => srt2.close(() => r()))
      await new Promise<void>(r => rewritingParent.close(() => r()))
    }
  })
})

// Issue #868: TLS termination must not bypass parentProxy. The parent
// rewrites the CONNECT target to a local HTTPS origin, so success proves
// the terminated upstream leg chained through it instead of resolving and
// dialing upstream.example directly.
//
// The client is an in-process Node TLS request, not system curl: Windows
// Schannel curl cannot verify the fixture CA without --ssl-no-revoke, and
// the revocation check it then skips is not what this test is about.
describeWithTls('parent-proxy: TLS-terminated upstream leg', () => {
  type Setup = {
    srtPort: number
    upstreamPort: number
    caPem: string
    connects: string[]
    authHeaders: Array<string | undefined>
    close: () => Promise<void>
  }

  async function setup(options: {
    noProxy: string
    parentCredentials?: string
    parentAnswer?: string
    directLookup?: boolean
  }): Promise<Setup> {
    const fixtureDir = join(import.meta.dir, '..', 'fixtures', 'tls-terminate')
    const caCert = join(fixtureDir, 'ca.crt')
    const caPem = readFileSync(caCert, 'utf8')
    const ca = createMitmCA({
      caCertPath: caCert,
      caKeyPath: join(fixtureDir, 'ca.key'),
    })
    const leaf = mintLeafCert(ca, 'upstream.example')
    const leafOnly = leaf.certPem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----\r?\n?/,
    )![0]
    const upstream = createHttpsServer(
      { cert: leafOnly, key: leaf.keyPem },
      (_req, res) => res.end('hello-through-parent'),
    )
    await new Promise<void>(r => upstream.listen(0, '127.0.0.1', r))
    const upstreamPort = (upstream.address() as AddressInfo).port

    const connects: string[] = []
    const authHeaders: Array<string | undefined> = []
    const parent = createHttpServer()
    parent.on('connect', (req, clientSock) => {
      connects.push(req.url!)
      authHeaders.push(req.headers['proxy-authorization'])
      if (options.parentAnswer) {
        clientSock.end(`HTTP/1.1 ${options.parentAnswer}\r\n\r\n`)
        return
      }
      const up = connect(upstreamPort, '127.0.0.1', () => {
        clientSock.write('HTTP/1.1 200 OK\r\n\r\n')
        up.pipe(clientSock)
        clientSock.pipe(up)
      })
      up.on('error', () => clientSock.destroy())
    })
    await new Promise<void>(r => parent.listen(0, '127.0.0.1', r))
    const parentPort = (parent.address() as AddressInfo).port

    // Direct dials resolve upstream.example to the local origin, so the
    // NO_PROXY case can succeed without the parent.
    const lookup = ((_hostname, opts, callback) => {
      if (typeof opts === 'object' && opts.all)
        callback(null, [{ address: '127.0.0.1', family: 4 }])
      else callback(null, '127.0.0.1', 4)
    }) as LookupFunction

    const srt = createHttpProxyServer({
      filter: () => true,
      mitmCA: ca,
      tlsTerminateUpstreamCA: caPem,
      lookupFor: options.directLookup ? () => lookup : undefined,
      parentProxy: resolveParentProxy({
        https: `http://${options.parentCredentials ?? ''}127.0.0.1:${parentPort}`,
        noProxy: options.noProxy,
      }),
    })
    await new Promise<void>(r => srt.listen(0, '127.0.0.1', () => r()))
    const srtPort = (srt.address() as AddressInfo).port

    return {
      srtPort,
      upstreamPort,
      caPem,
      connects,
      authHeaders,
      close: async () => {
        await Promise.all([
          new Promise<void>(r => srt.close(() => r())),
          new Promise<void>(r => parent.close(() => r())),
          new Promise<void>(r => upstream.close(() => r())),
        ])
      },
    }
  }

  test('terminated HTTPS CONNECTs through parentProxy with its credentials', async () => {
    const s = await setup({
      noProxy: '',
      parentCredentials: 'proxy-user:proxy-pass@',
    })
    try {
      const reply = await httpsGetThroughProxy(s)
      expect(reply).toContain('hello-through-parent')
      expect(s.connects).toEqual([`upstream.example:${s.upstreamPort}`])
      expect(s.authHeaders).toEqual([
        `Basic ${Buffer.from('proxy-user:proxy-pass').toString('base64')}`,
      ])
    } finally {
      await s.close()
    }
  })

  test('NO_PROXY host dials directly and never reaches the parent', async () => {
    const s = await setup({
      noProxy: 'upstream.example',
      parentCredentials: 'proxy-user:proxy-pass@',
      directLookup: true,
    })
    try {
      const reply = await httpsGetThroughProxy(s)
      expect(reply).toContain('hello-through-parent')
      expect(s.connects).toEqual([])
      expect(s.authHeaders).toEqual([])
    } finally {
      await s.close()
    }
  })

  test('a parent 407 with no credential configured says so plainly', async () => {
    const s = await setup({
      noProxy: '',
      parentAnswer: '407 Proxy Authentication Required',
    })
    try {
      const reply = await httpsGetThroughProxy(s)
      expect(s.connects).toEqual([`upstream.example:${s.upstreamPort}`])
      expect(s.authHeaders).toEqual([undefined])
      expect(reply).toContain('no proxy credential is configured for it')
      expect(reply).not.toContain('srt-proxy has no token')
    } finally {
      await s.close()
    }
  })

  /** CONNECT to SRT, TLS with the fixture CA, then one GET. Returns raw reply. */
  function httpsGetThroughProxy(s: Setup): Promise<string> {
    const authority = `upstream.example:${s.upstreamPort}`
    return new Promise((resolve, reject) => {
      const raw = connect(s.srtPort, '127.0.0.1', () => {
        raw.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`)
      })
      const timer = setTimeout(
        () => reject(new Error('timed out waiting for reply')),
        10_000,
      )
      raw.once('error', err => {
        clearTimeout(timer)
        reject(err)
      })
      raw.once('data', chunk => {
        const status = chunk.toString().split('\r\n')[0]
        if (!status.includes(' 200 ')) {
          clearTimeout(timer)
          raw.destroy()
          return reject(new Error(`CONNECT failed: ${status}`))
        }
        const tls = tlsConnect(
          { socket: raw, ca: s.caPem, servername: 'upstream.example' },
          () => {
            tls.write(
              'GET /hello HTTP/1.1\r\nHost: upstream.example\r\n' +
                'Connection: close\r\n\r\n',
            )
          },
        )
        let reply = ''
        tls.setEncoding('utf8')
        tls.on('data', c => (reply += c))
        tls.on('error', err => {
          clearTimeout(timer)
          reject(err)
        })
        tls.on('close', () => {
          clearTimeout(timer)
          resolve(reply)
        })
      })
    })
  }
})

/** Issue CONNECT to proxyPort, then GET path over the tunnel. Returns body. */
function connectAndGet(
  proxyPort: number,
  destHost: string,
  destPort: number,
  path: string,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock: Socket = connect(proxyPort, '127.0.0.1', () => {
      sock.write(
        `CONNECT ${destHost}:${destPort} HTTP/1.1\r\n` +
          `Host: ${destHost}:${destPort}\r\n\r\n`,
      )
    })
    let phase: 'connect' | 'body' = 'connect'
    let buf = ''
    sock.on('data', chunk => {
      buf += chunk.toString()
      if (phase === 'connect') {
        const i = buf.indexOf('\r\n\r\n')
        if (i === -1) return
        const status = buf.slice(0, buf.indexOf('\r\n'))
        if (!status.includes(' 200 ')) {
          return reject(new Error(`CONNECT failed: ${status}`))
        }
        buf = buf.slice(i + 4)
        phase = 'body'
        sock.write(
          `GET ${path} HTTP/1.1\r\nHost: ${destHost}\r\nConnection: close\r\n\r\n`,
        )
      }
    })
    sock.on('end', () => resolve(buf))
    sock.on('error', reject)
  })
}
