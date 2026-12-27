import { afterEach, describe, expect, test } from 'bun:test'
import {
  connect,
  createServer as createNetServer,
  type Server,
  type Socket,
} from 'node:net'
import type { Duplex } from 'node:stream'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'

const HOST = '127.0.0.1'
const PAYLOAD_SIZE = 256 * 1024
const CONNECT_RESPONSE = 'HTTP/1.1 200 Connection Established\r\n\r\n'

const servers: Server[] = []
const sockets: Socket[] = []

afterEach(() => {
  for (const socket of sockets) socket.destroy()
  sockets.length = 0
  for (const server of servers) server.close()
  servers.length = 0
})

function listen(server: Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, HOST, () => {
      const address = server.address()
      if (address === null || typeof address !== 'object') {
        reject(new Error('server has no port'))
        return
      }
      resolve(address.port)
    })
  })
}

describe('CONNECT tunnel response flush', () => {
  test('the origin ending preserves every queued response byte', async () => {
    // Origin writes a body then closes. pipe() calls socket.end() on 'end';
    // the buggy destroy() ran on the following 'close'.
    const origin = createNetServer(socket => {
      socket.on('error', () => {})
      socket.end(Buffer.alloc(PAYLOAD_SIZE, 0x61))
    })
    servers.push(origin)
    const originPort = await listen(origin)

    // Capture the proxy-side client socket in the filter, and record the
    // writableEnded state at every destroy() call.
    const destroyStates: boolean[] = []
    let captured: Socket | Duplex | undefined
    const proxy = createHttpProxyServer({
      filter: (_port, _host, socket) => {
        captured = socket
        const originalDestroy = socket.destroy.bind(socket)
        socket.destroy = ((...args: Parameters<Duplex['destroy']>) => {
          destroyStates.push(socket.writableEnded)
          return originalDestroy(...args)
        }) as Duplex['destroy']
        return true
      },
    })
    servers.push(proxy)
    const proxyPort = await listen(proxy)

    const client = connect(proxyPort, HOST)
    sockets.push(client)
    client.on('error', () => {})
    client.write(
      `CONNECT ${HOST}:${originPort} HTTP/1.1\r\n` +
        `Host: ${HOST}:${originPort}\r\n\r\n`,
    )

    const received = await new Promise<Buffer>((resolve, reject) => {
      const chunks: Buffer[] = []
      const timer = setTimeout(
        () => reject(new Error('timed out waiting for the tunnel to close')),
        3_000,
      )
      client.on('data', chunk => chunks.push(Buffer.from(chunk)))
      client.once('close', () => {
        clearTimeout(timer)
        resolve(Buffer.concat(chunks))
      })
    })

    expect(captured).toBeDefined()
    expect(destroyStates).not.toContain(true)
    const marker = Buffer.from(CONNECT_RESPONSE)
    const markerIndex = received.indexOf(marker)
    expect(markerIndex).toBeGreaterThanOrEqual(0)
    const payload = received.subarray(markerIndex + marker.length)
    expect(payload.length).toBe(PAYLOAD_SIZE)
    expect(payload).toEqual(Buffer.alloc(PAYLOAD_SIZE, 0x61))
  })

  test('an origin reset destroys a socket that was not cleanly ended', async () => {
    const origin = createNetServer(socket => {
      socket.on('error', () => {})
      socket.resetAndDestroy()
    })
    servers.push(origin)
    const originPort = await listen(origin)

    const destroyStates: boolean[] = []
    let resolveDestroyed!: (value: void | PromiseLike<void>) => void
    const destroyed = new Promise<void>(resolve => {
      resolveDestroyed = resolve
    })
    const proxy = createHttpProxyServer({
      filter: (_port, _host, socket) => {
        const originalDestroy = socket.destroy.bind(socket)
        socket.destroy = ((...args: Parameters<Duplex['destroy']>) => {
          destroyStates.push(socket.writableEnded)
          resolveDestroyed()
          return originalDestroy(...args)
        }) as Duplex['destroy']
        return true
      },
    })
    servers.push(proxy)
    const proxyPort = await listen(proxy)

    const client = connect(proxyPort, HOST)
    sockets.push(client)
    client.on('error', () => {})
    client.write(
      `CONNECT ${HOST}:${originPort} HTTP/1.1\r\n` +
        `Host: ${HOST}:${originPort}\r\n\r\n`,
    )

    await Promise.race([
      destroyed,
      new Promise<never>((_, reject) =>
        setTimeout(
          () => reject(new Error('timed out waiting for proxy socket destroy')),
          3_000,
        ),
      ),
    ])

    expect(destroyStates).toContain(false)
  })
})
