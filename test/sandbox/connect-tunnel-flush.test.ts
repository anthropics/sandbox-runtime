import { afterEach, describe, expect, test } from 'bun:test'
import {
  connect,
  createServer as createNetServer,
  type Server,
  type Socket,
} from 'node:net'
import type { Duplex } from 'node:stream'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'

/**
 * Regression for issue #877: a CONNECT tunnel used to drop the tail of a
 * response when the origin closed first. `upstream.pipe(socket)` had already
 * called `socket.end()` (so its writable buffer still held queued bytes), and
 * `upstream.on('close', () => socket.destroy())` discarded those bytes.
 *
 * The test drives a CONNECT through the proxy and checks that, once the
 * origin has ended the response, the proxy-side client socket is not
 * destroyed — its buffered bytes must be allowed to drain to the client.
 */

const HOST = '127.0.0.1'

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
  test('the origin closing does not destroy an already-ended client socket', async () => {
    // Origin writes a body then closes. pipe() calls socket.end() on 'end';
    // the buggy destroy() ran on the following 'close'.
    const origin = createNetServer(socket => {
      socket.on('error', () => {})
      socket.end(Buffer.alloc(256 * 1024, 0x61))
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
    client.resume()

    client.write(
      `CONNECT ${HOST}:${originPort} HTTP/1.1\r\n` +
        `Host: ${HOST}:${originPort}\r\n\r\n`,
    )

    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error('timed out waiting for the tunnel to close')),
        3_000,
      )
      client.once('close', () => {
        clearTimeout(timer)
        resolve()
      })
    })

    expect(captured).toBeDefined()
    // The proxy-side socket must have been ended by pipe() (writableEnded
    // true), and must never have been destroyed while in that state.
    expect(destroyStates).not.toContain(true)
  })
})
