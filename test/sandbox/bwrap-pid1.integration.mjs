import assert from 'node:assert/strict'
import { execFile, spawnSync } from 'node:child_process'
import { createServer } from 'node:http'
import { promisify } from 'node:util'
import {
  mkdtempSync,
  readFileSync,
  readlinkSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'

const helper = process.env.SRT_TEST_APPLY_SECCOMP
const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const cli = join(root, 'dist/cli.js')

test('bwrap PID 1 mode preserves mount, PID and seccomp isolation', () => {
  assert.ok(helper, 'Set SRT_TEST_APPLY_SECCOMP to the freshly built helper')
  const scratch = mkdtempSync(join(tmpdir(), 'srt-pid1-test-'))
  const settings = join(scratch, 'settings.json')
  const denied = join(scratch, 'read-only')
  try {
    writeFileSync(denied, 'original')
    const config = {
      network: { allowedDomains: [], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [scratch], denyWrite: [denied] },
      seccomp: { applyPath: resolve(helper), bwrapPid1: true },
    }
    const run = (command, cfg = config) => {
      writeFileSync(settings, JSON.stringify(cfg))
      return spawnSync(
        process.execPath,
        [cli, '--settings', settings, '-c', command],
        {
          encoding: 'utf8',
          timeout: 15000,
        },
      )
    }
    const program = join(scratch, 'probe.mjs')
    writeFileSync(
      program,
      `
import assert from 'node:assert/strict'
import { openSync, readFileSync, readlinkSync, writeFileSync } from 'node:fs'
import { createConnection } from 'node:net'
import { execFile, spawnSync } from 'node:child_process'
import { createServer } from 'node:http'
import { promisify } from 'node:util'
for (const namespace of ['pid', 'mnt', 'net']) {
  assert.notEqual(readlinkSync('/proc/self/ns/' + namespace),
    ${JSON.stringify(
      Object.fromEntries(
        ['pid', 'mnt', 'net'].map(ns => [
          ns,
          readlinkSync('/proc/self/ns/' + ns),
        ]),
      ),
    )}[namespace])
}
assert.equal(readFileSync('/proc/1/comm', 'utf8').trim(), 'apply-seccomp')
assert.throws(() => openSync('/proc/1/mem', 'r'), { code: 'EACCES' })
assert.match(readFileSync('/proc/self/status', 'utf8'), /^NoNewPrivs:\\s+1$/m)
assert.match(readFileSync('/proc/self/status', 'utf8'), /^Seccomp:\\s+2$/m)
assert.throws(() => writeFileSync(${JSON.stringify(denied)}, 'changed'),
  { code: 'EROFS' })
writeFileSync(${JSON.stringify(join(scratch, 'allowed'))}, 'written')
assert.notEqual(spawnSync('/usr/bin/unshare', ['--user', '/usr/bin/true']).status, 0)
const socket = createConnection(${JSON.stringify(join(scratch, 'unused.sock'))})
const socketError = await new Promise((resolve, reject) => {
  socket.once('error', resolve)
  socket.once('connect', () => reject(new Error('unexpected Unix connection')))
})
assert.equal(socketError.code, 'EPERM')
console.log('isolation verified')
`,
    )
    const result = run(`exec "${process.execPath}" "${program}"`)
    assert.equal(result.status, 0, result.stderr)
    assert.match(result.stdout, /isolation verified/)
    assert.equal(readFileSync(denied, 'utf8'), 'original')
    assert.equal(readFileSync(join(scratch, 'allowed'), 'utf8'), 'written')

    assert.equal(run('exit 23').status, 23)

    const unfiltered = run('echo UNEXPECTED_EXECUTION', {
      ...config,
      network: { ...config.network, allowAllUnixSockets: true },
    })
    assert.notEqual(unfiltered.status, 0)
    assert.match(unfiltered.stderr, /both seccomp filters/)
    assert.doesNotMatch(unfiltered.stdout, /UNEXPECTED_EXECUTION/)

    const wrongContext = spawnSync(helper, ['--bwrap-pid1', '/usr/bin/true'], {
      encoding: 'utf8',
      timeout: 15000,
    })
    assert.notEqual(wrongContext.status, 0)
    assert.match(wrongContext.stderr, /requires isolated \/proc/)
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
})

test('bwrap PID 1 relays HTTP and SOCKS through the local policy proxy', async () => {
  assert.ok(helper, 'Set SRT_TEST_APPLY_SECCOMP to the freshly built helper')
  const scratch = mkdtempSync(join(tmpdir(), 'srt-pid1-proxy-'))
  const settings = join(scratch, 'settings.json')
  const script = join(scratch, 'client.mjs')
  const denied = join(scratch, 'read-only')
  const upload = join(scratch, 'upload')
  const payload = 'local-only\n'.repeat(12000)
  const requests = []
  const uploads = []
  const upstream = createServer(async (request, response) => {
    requests.push(request.url)
    const chunks = []
    for await (const chunk of request) chunks.push(chunk)
    if (request.method === 'POST')
      uploads.push(Buffer.concat(chunks).toString())
    response.end(payload)
  })
  try {
    await new Promise((resolve, reject) => {
      upstream.once('error', reject)
      upstream.listen(0, '127.0.0.1', resolve)
    })
    const { port } = upstream.address()
    const namespaces = Object.fromEntries(
      ['pid', 'mnt', 'net'].map(ns => [
        ns,
        readlinkSync('/proc/self/ns/' + ns),
      ]),
    )
    writeFileSync(denied, 'original')
    writeFileSync(upload, payload)
    writeFileSync(
      settings,
      JSON.stringify({
        network: {
          allowedDomains: [`127.0.0.1:${port}`],
          deniedDomains: ['127.0.0.2'],
          strictAllowlist: true,
        },
        filesystem: {
          denyRead: [],
          allowWrite: [scratch],
          denyWrite: [denied],
        },
        seccomp: { applyPath: resolve(helper), bwrapPid1: true },
      }),
    )
    writeFileSync(
      script,
      `
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { openSync, readFileSync, readdirSync, readlinkSync, writeFileSync } from 'node:fs'
import { createConnection } from 'node:net'
import { promisify } from 'node:util'

const run = promisify(execFile)
const curl = (proxy, host, path, extra = []) => run('/usr/bin/curl', [
  '--noproxy', '', '--proxy', proxy, '--silent', '--show-error',
  '--max-time', '5', ...extra, 'http://' + host + ':${port}' + path,
], { maxBuffer: 256 * 1024 })
const http = process.env.HTTP_PROXY
assert.equal(new URL(http).port, '3128')
const socks = http.replace(/^http:/, 'socks5h:').replace(/:3128$/, ':1080')
const [httpResult, socksResult] = await Promise.all([
  curl(http, '127.0.0.1', '/http'),
  curl(socks, '127.0.0.1', '/socks'),
])
assert.equal(httpResult.stdout, 'local-only\\n'.repeat(12000))
assert.equal(socksResult.stdout, httpResult.stdout)
const posted = await curl(http, '127.0.0.1', '/upload',
  ['--data-binary', ${JSON.stringify('@' + upload)}])
assert.equal(posted.stdout, httpResult.stdout)
const deniedHttp = await curl(http, '127.0.0.2', '/denied',
  ['--output', '/dev/null', '--write-out', '%{http_code}'])
assert.equal(deniedHttp.stdout, '403')
await assert.rejects(curl(socks, '127.0.0.2', '/denied'), { code: 97 })
await assert.rejects(curl('', '127.0.0.1', '/direct'))
for (const ns of ['pid', 'mnt', 'net']) {
  assert.notEqual(readlinkSync('/proc/self/ns/' + ns), ${JSON.stringify(namespaces)}[ns])
}
assert.deepEqual(readdirSync('/proc').filter(name => /^\\d+$/.test(name)).map(Number),
  [1, process.pid])
assert.equal(readFileSync('/proc/1/comm', 'utf8').trim(), 'apply-seccomp')
assert.throws(() => openSync('/proc/1/mem', 'r'), { code: 'EACCES' })
assert.throws(() => readdirSync('/proc/1/fd'), { code: 'EACCES' })
assert.throws(() => writeFileSync(${JSON.stringify(denied)}, 'changed'), { code: 'EROFS' })
assert.match(readFileSync('/proc/self/status', 'utf8'), /^NoNewPrivs:\\s+1$/m)
assert.match(readFileSync('/proc/self/status', 'utf8'), /^Seccomp:\\s+2$/m)
const socket = createConnection(${JSON.stringify(join(scratch, 'unused.sock'))})
const socketError = await new Promise((resolve, reject) => {
  socket.once('error', resolve)
  socket.once('connect', () => reject(new Error('unexpected Unix connection')))
})
assert.equal(socketError.code, 'EPERM')
console.log('HTTP and SOCKS policy and isolation verified')
`,
    )
    const { stdout } = await promisify(execFile)(
      process.execPath,
      [
        cli,
        '--settings',
        settings,
        '-c',
        `exec "${process.execPath}" "${script}"`,
      ],
      { timeout: 20000 },
    )
    assert.match(stdout, /HTTP and SOCKS policy and isolation verified/)
    assert.deepEqual(requests.sort(), ['/http', '/socks', '/upload'])
    assert.deepEqual(uploads, [payload])
    assert.equal(readFileSync(denied, 'utf8'), 'original')
  } finally {
    upstream.closeAllConnections()
    await new Promise(resolve => upstream.close(resolve))
    rmSync(scratch, { recursive: true, force: true })
  }
})
