import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { quote } from '../../src/utils/shell-quote.js'
import { bwrapCanNamespaceNetwork } from '../helpers/bwrap-namespace.js'
import { isLinux } from '../helpers/platform.js'
import { spawnAsync } from '../helpers/spawn.js'

/**
 * A request and its reply each go out in two small writes, and the one that is
 * second must not wait for the first to be acknowledged: with Nagle's algorithm
 * on at any hop it does, for a delayed ACK of 40 ms or more.
 *
 * These rows run the built CLI, in Node and in this runtime: Bun turns the
 * algorithm off on a socket by itself, and Node does not.
 */
const CLI_PATH = join(process.cwd(), 'dist', 'cli.js')
const RUNTIMES = [
  ['node', 'node'],
  ['bun', process.execPath],
] as const

/** Prints the median round trip in ms, through each of the proxy's protocols. */
const CLIENT = `
import base64, os, socket, statistics, sys, time, urllib.parse
port = int(sys.argv[1])
def read(s, n):
    got = b''
    while len(got) < n:
        chunk = s.recv(n - len(got))
        assert chunk, 'closed after %r' % got
        got += chunk
    return got
for name in ('HTTP_PROXY', 'FTP_PROXY'):
    to = urllib.parse.urlparse(os.environ[name])
    user = urllib.parse.unquote(to.username).encode()
    password = to.password.encode()
    s = socket.create_connection((to.hostname, to.port))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if to.scheme == 'http':
        basic = base64.b64encode(user + b':' + password)
        s.sendall(b'CONNECT localhost:%d HTTP/1.1\\r\\nProxy-Authorization: Basic %s\\r\\n\\r\\n' % (port, basic))
        head = b''
        while not head.endswith(b'\\r\\n\\r\\n'):
            head += read(s, 1)
        assert b' 200 ' in head, head
    else:
        s.sendall(b'\\5\\1\\2')
        read(s, 2)
        s.sendall(b'\\1%c%b%c%b' % (len(user), user, len(password), password))
        assert read(s, 2)[1] == 0
        s.sendall(b'\\5\\1\\0\\3\\x09localhost' + port.to_bytes(2, 'big'))
        assert read(s, 10)[1] == 0
    trips = []
    for _ in range(21):
        began = time.monotonic()
        s.sendall(b'q')
        time.sleep(0.002)
        s.sendall(b'q')
        read(s, 2)
        trips.append((time.monotonic() - began) * 1000)
    print(name, statistics.median(trips))
`

describe.if(isLinux && bwrapCanNamespaceNetwork()).each(RUNTIMES)(
  'small round trips out of the Linux sandbox, the proxy in %s',
  (_, runtime) => {
    const dir = mkdtempSync(join(tmpdir(), 'round-trips-'))
    const origin = createServer(socket => {
      let got = 0
      socket.setNoDelay()
      socket.on('error', () => {})
      socket.on('data', chunk => {
        got += chunk.length
        if (got < 2) return
        got = 0
        socket.write('a')
        setTimeout(() => socket.write('a'), 2)
      })
    })

    beforeAll(
      () => new Promise<void>(done => origin.listen(0, 'localhost', done)),
    )

    afterAll(() => {
      origin.close()
      rmSync(dir, { recursive: true, force: true })
    })

    it('wait for no delayed ACK', async () => {
      const settings = join(dir, 'settings.json')
      writeFileSync(
        settings,
        JSON.stringify({
          network: { allowedDomains: ['localhost'], deniedDomains: [] },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        }),
      )
      const { port } = origin.address() as AddressInfo
      const command = quote(['python3', '-c', CLIENT, String(port)])
      const { stdout, stderr } = await spawnAsync(
        runtime,
        [CLI_PATH, '-s', settings, '-c', command],
        { timeout: 30_000 },
      )
      const trips = stdout
        .trim()
        .split('\n')
        .map(line => line.split(' '))
      expect(trips.map(([name]) => name).join(), stderr).toBe(
        'HTTP_PROXY,FTP_PROXY',
      )
      for (const [name, ms] of trips) {
        expect(Number(ms), name).toBeLessThan(35)
      }
    }, 40_000)
  },
)
