import { afterEach, beforeEach, describe, expect, it } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
  symlinkSync,
} from 'node:fs'
import { createServer, type Server } from 'node:net'
import { join } from 'node:path'
import {
  wrapCommandWithSandboxMacOS,
  type MacOSSandboxParams,
} from '../../src/sandbox/macos-sandbox-utils.js'
import { quote } from '../../src/utils/shell-quote.js'
import { isMacOS } from '../helpers/platform.js'

const TRIES = `
const { connect, createServer } = require('net')
const { spawnSync } = require('child_process')
const ownSocket = process.env.TMPDIR + '/s' + process.pid
const works = start => new Promise(done => {
  const socket = start()
  socket.on('error', () => done(false))
  socket.on('connect', () => done(true))
  socket.on('listening', () => done(true))
})
const runs = (program, ...args) => spawnSync(program, args).status === 0
Promise.all(Object.entries({
  ps: runs('/bin/ps', '-p', String(process.pid)),
  'signal 0': runs('/bin/kill', '-0', process.argv[2]),
  terminal: runs('/usr/bin/script', '-q', '/dev/null', '/usr/bin/true'),
  'own socket': works(() => createServer().listen(ownSocket)).then(bound => bound && works(() => connect(ownSocket))),
  'other socket': works(() => connect('socket')),
  port: works(() => createServer().listen(0)),
  'name lookup': works(() => connect('/var/run/mDNSResponder')),
}).map(async ([name, result]) => await result && name)).then(names => {
  console.log(JSON.stringify(names.filter(Boolean)))
  process.exit()
})
`

function wrap(command: string, params: Partial<MacOSSandboxParams>): string {
  return wrapCommandWithSandboxMacOS({
    command,
    needsNetworkRestriction: true,
    readConfig: undefined,
    writeConfig: undefined,
    ...params,
  })
}

const denyingWrites = (
  denyWithinAllow: string[],
): Partial<MacOSSandboxParams> => ({
  allowByDefault: true,
  writeConfig: { allowOnly: ['/'], denyWithinAllow, allowByDefault: true },
})

describe('allowByDefault with restrictions of its own', () => {
  it.each<Partial<MacOSSandboxParams>>([
    { writeConfig: { allowOnly: [], denyWithinAllow: [] } },
    { unsetEnvVars: ['TOKEN'] },
  ])('keeps the default profile under %p', params => {
    const wrapped = wrap('true', { allowByDefault: true, ...params })
    expect(wrapped).toContain('(deny default')
    expect(wrapped).not.toContain('(allow default)')
  })
})

describe.if(isMacOS)('macOS allowByDefault', () => {
  let folder: string
  let server: Server
  beforeEach(() => {
    // A socket's path must be short.
    folder = mkdtempSync('/private/tmp/net-')
    writeFileSync(join(folder, 'tries.cjs'), TRIES)
    server = createServer().listen(join(folder, 'socket'))
  })
  afterEach(() => {
    server.close()
    rmSync(folder, { recursive: true })
  })

  const onThisMac = ['ps', 'signal 0', 'terminal', 'own socket']
  it.each<[Partial<MacOSSandboxParams>, string[]]>([
    [{}, []],
    [{ allowByDefault: true }, onThisMac],
    [denyingWrites([]), onThisMac],
    [
      {
        allowByDefault: true,
        allowLocalBinding: true,
        allowUnixSockets: ['/private/tmp/'],
      },
      [...onThisMac, 'other socket', 'port'],
    ],
  ])('under %p a command can use %p', (params, expected) => {
    const command = quote([process.execPath, 'tries.cjs', `${process.pid}`])
    const { stdout } = spawnSync(wrap(command, params), {
      shell: true,
      encoding: 'utf8',
      cwd: folder,
    })
    expect(JSON.parse(stdout)).toEqual(expected)
  })

  it('writes files, but neither writes nor replaces a denyWrite path', () => {
    const kept = join(folder, 'kept')
    const own = join(folder, 'own')
    writeFileSync(kept, 'kept')
    const command = `echo x > ${own}; cp ${own} ${kept}; mv -f ${own} ${kept}`
    spawnSync(wrap(command, { ...denyingWrites([kept]) }), {
      shell: true,
    })
    expect(readFileSync(kept, 'utf8')).toBe('kept')
    expect(existsSync(own)).toBe(true)
  })

  it.each([
    ['a linked folder', 'existing'],
    ['a linked folder', 'absent'],
  ])('keeps a denyWrite path through %s, the file %s', (_, state) => {
    const real = join(folder, 'real')
    mkdirSync(real)
    symlinkSync(real, join(folder, 'link'))
    if (state === 'existing') {
      writeFileSync(join(real, 'kept'), 'kept')
    }
    const command = `echo x > ${real}/kept`
    spawnSync(
      wrap(command, {
        ...denyingWrites([join(folder, 'link', 'kept')]),
      }),
      { shell: true },
    )
    expect(
      existsSync(join(real, 'kept'))
        ? readFileSync(join(real, 'kept'), 'utf8')
        : 'absent',
    ).toBe(state === 'existing' ? 'kept' : 'absent')
  })

  it('keeps what a dangling denyWrite link leads to', () => {
    symlinkSync(join(folder, 'target'), join(folder, 'link'))
    spawnSync(
      wrap(`echo x > ${folder}/target`, {
        ...denyingWrites([join(folder, 'link')]),
      }),
      { shell: true },
    )
    expect(existsSync(join(folder, 'target'))).toBe(false)
  })

  it('moves neither a denyWrite folder nor what it holds', () => {
    const pinned = join(folder, 'pinned')
    mkdirSync(pinned)
    writeFileSync(join(pinned, 'file'), '')
    const command = `mv ${pinned}/file ${folder}/file; mv ${pinned} ${folder}/moved`
    spawnSync(wrap(command, { ...denyingWrites([pinned]) }), {
      shell: true,
    })
    expect(existsSync(join(pinned, 'file'))).toBe(true)
  })

  it('keeps what a denyWrite pattern matches, and writes a shell startup file', () => {
    const command = `cd ${folder}; echo x > a.pem; echo x > .bashrc`
    spawnSync(wrap(command, denyingWrites([`${folder}/*.pem`])), {
      shell: true,
      cwd: folder,
    })
    expect(existsSync(join(folder, 'a.pem'))).toBe(false)
    expect(existsSync(join(folder, '.bashrc'))).toBe(true)
  })

  it.each([
    'cat kept',
    'ln kept b; cat b',
    'mv kept b; cat b',
    'cp -c kept b; cat b',
  ])('keeps a denyRead path from %p', command => {
    writeFileSync(join(folder, 'kept'), 'secret')
    const { stdout } = spawnSync(
      wrap(`${command}; echo ran`, {
        ...denyingWrites([]),
        readConfig: { denyOnly: [join(folder, 'kept')] },
      }),
      { shell: true, encoding: 'utf8', cwd: folder },
    )
    expect(stdout).toBe('ran\n')
  })

  it('has Node use the proxy', () => {
    const command = 'echo $NODE_USE_ENV_PROXY'
    const { stdout } = spawnSync(wrap(command, { allowByDefault: true }), {
      shell: true,
      encoding: 'utf8',
    })
    expect(stdout).toBe('1\n')
  })

  it('runs under the outer sandbox when it is in one', () => {
    const before = process.env.SANDBOX_RUNTIME
    process.env.SANDBOX_RUNTIME = '1'
    try {
      const inner = wrap('echo started', { allowByDefault: true })
      const { stdout } = spawnSync(wrap(inner, { allowByDefault: true }), {
        shell: true,
        encoding: 'utf8',
      })
      expect(stdout).toBe('started\n')
    } finally {
      if (before === undefined) delete process.env.SANDBOX_RUNTIME
      else process.env.SANDBOX_RUNTIME = before
    }
  })
})
