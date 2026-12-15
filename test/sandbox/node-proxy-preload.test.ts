import { afterAll, beforeAll, expect, it } from 'bun:test'
import { execFile } from 'node:child_process'
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type RequestListener } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import type { AddressInfo, Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'
import { createMitmCA } from '../../src/sandbox/mitm-ca.js'
import { mintLeafCert } from '../../src/sandbox/mitm-leaf.js'
import { writeNodeProxyPreload } from '../../src/sandbox/node-proxy-preload.js'

const FIXTURES = join(import.meta.dir, '..', 'fixtures', 'tls-terminate')
const CA_CERT = join(FIXTURES, 'ca.crt')

// Whatever Node runs the test acts as one without the setting.
const OLDER = `
Object.defineProperty(process, 'allowedNodeEnvironmentFlags', { value: new Set() })
process.env.NODE_USE_ENV_PROXY = '1'
`
const GETS = `
const get = url => new Promise((done, fail) =>
  require(url.split(':')[0]).get(url, r => done(r.resume().statusCode)).on('error', fail))
const tries = process.argv.slice(1).flatMap(url => [get(url), fetch(url).then(r => r.status)])
Promise.all(tries.map(t => t.catch(() => 'failed'))).then(all => console.log(all.join()))
`

const folder = mkdtempSync(join(tmpdir(), 'srt-node-proxy-'))
const asked: string[] = []
const answer: RequestListener = (_, response) => response.end()
const leaf = mintLeafCert(
  createMitmCA({ caCertPath: CA_CERT, caKeyPath: join(FIXTURES, 'ca.key') }),
  'allowed.invalid',
)
const servers: Server[] = [
  createServer(answer),
  createHttpsServer({ cert: leaf.certPem, key: leaf.keyPem }, answer),
  createHttpProxyServer({
    proxyAuthToken: 'token',
    filter: (_, host) => asked.push(host) > 0 && host === 'allowed.invalid',
    lookupFor: () => (_, __, done) =>
      done(null, [{ address: '127.0.0.1', family: 4 }]),
  }),
]

beforeAll(async () => {
  writeFileSync(join(folder, 'older.cjs'), OLDER)
  for (const server of servers) {
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  }
})

afterAll(() => {
  for (const server of servers) server.close()
  rmSync(folder, { recursive: true, force: true })
})

it('sends fetch, http and https through the proxy, but for NO_PROXY', async () => {
  const [http, https, proxy] = servers.map(
    server => (server.address() as AddressInfo).port,
  )
  const { stdout } = await promisify(execFile)(
    'node',
    [
      '-e',
      GETS,
      `http://allowed.invalid:${http}/`,
      `https://allowed.invalid:${https}/`,
      `https://refused.invalid:${https}/`,
      `http://127.0.0.1:${http}/`,
    ],
    {
      env: {
        PATH: process.env.PATH,
        HTTPS_PROXY: `http://srt:token@localhost:${proxy}`,
        NO_PROXY: 'localhost,127.0.0.0/8',
        NODE_EXTRA_CA_CERTS: CA_CERT,
        NODE_OPTIONS: `--require ${JSON.stringify(join(folder, 'older.cjs'))} --require ${JSON.stringify(writeNodeProxyPreload(folder))}`,
      },
    },
  )
  expect(stdout).toBe('200,200,200,200,failed,failed,200,200\n')
  expect(asked.sort()).toEqual([
    ...Array(4).fill('allowed.invalid'),
    ...Array(2).fill('refused.invalid'),
  ])
})

it.each([
  { HTTPS_PROXY: '127.0.0.1:8080' },
  { HTTPS_PROXY: 'http://localhost:1', NO_PROXY: '10.0.0.0/33' },
])('starts the program under %p', async env => {
  const { stdout } = await promisify(execFile)(
    'node',
    [
      ...['-r', join(folder, 'older.cjs'), '-r', writeNodeProxyPreload(folder)],
      ...['-p', '1'],
    ],
    { env: { PATH: process.env.PATH, ...env } },
  )
  expect(stdout).toBe('1\n')
})

it('writes through no link', () => {
  const linked = mkdtempSync(join(folder, 'linked-'))
  writeFileSync(join(linked, 'target'), 'kept')
  symlinkSync('target', join(linked, '.node-proxy.cjs'))
  writeNodeProxyPreload(linked)
  expect(readFileSync(join(linked, 'target'), 'utf8')).toBe('kept')
})
