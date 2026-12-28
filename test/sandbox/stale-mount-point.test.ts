import { describe, it, expect, beforeEach, afterEach } from 'bun:test'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  rmdirSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { spawn, spawnSync } from 'node:child_process'
import { basename, join } from 'node:path'
import { tmpdir } from 'node:os'
import {
  wrapCommandWithSandboxLinux,
  cleanupBwrapMountPoints,
} from '../../src/sandbox/linux-sandbox-utils.js'
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'
import { isLinux } from '../helpers/platform.js'
import { countMounts, lastMountAt } from '../helpers/bwrap-argv.js'
import {
  bwrapCanNamespace,
  bwrapCanNamespaceNetwork,
} from '../helpers/bwrap-namespace.js'

/** Echoed first by every command that runs for real, so an assertion about
 *  what the command did cannot pass on a sandbox that never started. */
const BOOTED = 'BOOTED'

function run(
  command: string,
  cwd?: string,
): { status: number | null; stdout: string } {
  const r = spawnSync(command, {
    shell: true,
    encoding: 'utf8',
    timeout: 15000,
    cwd,
  })
  return { status: r.status, stdout: `${r.stdout}${r.stderr}` }
}

/**
 * A denyWrite path that does not exist gets `--ro-bind /dev/null <path>`, and
 * bwrap creates the mount point for it on the host: an empty file, mode 0444.
 * The wrapping process removes it after the command, from a set it keeps in
 * memory. A file that only looks like one is not in that set, and is not the
 * process's to remove: it may be the caller's own, or the mount point of
 * another process's sandbox that is still running, whose deny goes with it.
 */
describe.if(isLinux)('A file at a write-deny path', () => {
  const BWRAP_CAN_NAMESPACE = bwrapCanNamespace()
  let BASE: string
  let AREA: string // allowed write area
  let LOCK: string // the denyWrite path

  beforeEach(() => {
    BASE = realpathSync(mkdtempSync(join(tmpdir(), 'stale-mount-point-')))
    AREA = join(BASE, 'area')
    LOCK = join(AREA, 'repo', '.git', 'config.lock')
    mkdirSync(join(AREA, 'repo', '.git'), { recursive: true })
  })

  afterEach(() => {
    cleanupBwrapMountPoints({ force: true })
    rmSync(BASE, { recursive: true, force: true })
  })

  async function wrap(command = 'true'): Promise<string> {
    return wrapCommandWithSandboxLinux({
      command,
      needsNetworkRestriction: false,
      readConfig: { denyOnly: [] },
      writeConfig: { allowOnly: [AREA], denyWithinAllow: [LOCK] },
    })
  }

  // The chmod, so that it is the bind that refuses and not the file's mode.
  const WRITE = (): string =>
    `echo ${BOOTED}; chmod u+w ${LOCK}; echo x >> ${LOCK}; echo rc=$?`

  const FILES: Array<[string, number, string]> = [
    ['empty and read-only, like a mount point bwrap made', 0o444, ''],
    ['empty, with write bits', 0o644, ''],
    ['read-only, with content', 0o444, 'x'],
  ]

  function plant(mode: number, content: string): void {
    writeFileSync(LOCK, content)
    chmodSync(LOCK, mode)
  }

  it.each(FILES)(
    'is bound onto itself and is not among what the clean-up removes: %s',
    async (_what, mode, content) => {
      plant(mode, content)

      const command = await wrap()

      expect(lastMountAt(command, LOCK)).toBe(`--ro-bind ${LOCK} ${LOCK}`)
      expect(countMounts(command, '--ro-bind', '/dev/null', LOCK)).toBe(0)
      cleanupBwrapMountPoints()
      expect(existsSync(LOCK)).toBe(true)
      cleanupBwrapMountPoints({ force: true })
      expect(existsSync(LOCK)).toBe(true)
    },
  )

  it.if(bwrapCanNamespaceNetwork() && Bun.which('socat') !== null).each(FILES)(
    'cannot be written in the sandbox, and is as it was after the clean-up and after reset(): %s',
    async (_what, mode, content) => {
      plant(mode, content)
      await SandboxManager.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [AREA], denyWrite: [LOCK] },
      })
      try {
        const write = run(await SandboxManager.wrapWithSandbox(WRITE()))
        expect(write.stdout).toContain(BOOTED)
        expect(write.stdout).toMatch(/rc=[1-9]/)
        SandboxManager.cleanupAfterCommand()
        expect(readFileSync(LOCK, 'utf8')).toBe(content)
      } finally {
        await SandboxManager.reset()
      }
      expect(readFileSync(LOCK, 'utf8')).toBe(content)
      expect(lstatSync(LOCK).mode & 0o777).toBe(mode)
    },
  )

  it.if(BWRAP_CAN_NAMESPACE)(
    'is removed when this process had it made, though a later wrap found it there',
    async () => {
      expect(run(await wrap(`echo ${BOOTED}`)).stdout).toContain(BOOTED)
      expect(existsSync(LOCK)).toBe(true)

      expect(lastMountAt(await wrap(), LOCK)).toBe(`--ro-bind ${LOCK} ${LOCK}`)

      cleanupBwrapMountPoints()
      // Unlinking it now would detach the second sandbox's bind.
      expect(existsSync(LOCK)).toBe(true)
      cleanupBwrapMountPoints()
      expect(existsSync(LOCK)).toBe(false)
    },
  )

  // A real leftover, not a hand-made one: a process wraps a command against
  // the absent path, runs it, and is killed before it can clean up.
  it.if(BWRAP_CAN_NAMESPACE)(
    'stays when a killed process left it, and the next command starts with the path still denied',
    async () => {
      const script = join(BASE, 'killed-wrapper.ts')
      writeFileSync(
        script,
        [
          `import { spawn, spawnSync } from 'node:child_process'`,
          `import { wrapCommandWithSandboxLinux } from ${JSON.stringify(
            join(import.meta.dir, '../../src/sandbox/linux-sandbox-utils.ts'),
          )}`,
          `const command = await wrapCommandWithSandboxLinux({`,
          `  command: 'true',`,
          `  needsNetworkRestriction: false,`,
          `  readConfig: { denyOnly: [] },`,
          `  writeConfig: { allowOnly: [${JSON.stringify(AREA)}], denyWithinAllow: [${JSON.stringify(LOCK)}] },`,
          `})`,
          `const r = spawnSync(command, { shell: true, timeout: 15000 })`,
          `if (r.status !== 0) process.exit(3)`,
          `process.kill(process.pid, 'SIGKILL')`,
        ].join('\n'),
      )
      const killed = spawnSync(process.execPath, [script], {
        encoding: 'utf8',
        timeout: 30000,
      })
      expect(killed.signal).toBe('SIGKILL')
      expect(lstatSync(LOCK).isFile()).toBe(true)

      const command = await wrap(WRITE())
      expect(lastMountAt(command, LOCK)).toBe(`--ro-bind ${LOCK} ${LOCK}`)
      const after = run(command)
      expect(after.stdout).toContain(BOOTED)
      expect(after.stdout).toMatch(/rc=[1-9]/)
      cleanupBwrapMountPoints()
      expect(lstatSync(LOCK).size).toBe(0)
    },
  )

  async function waitForFile(p: string): Promise<void> {
    const deadline = Date.now() + 10000
    while (!existsSync(p)) {
      if (Date.now() > deadline) {
        throw new Error(`Timed out waiting for ${p}`)
      }
      await new Promise(r => setTimeout(r, 20))
    }
  }

  it.if(BWRAP_CAN_NAMESPACE).each([
    ['normal cleanup', 'normal'],
    ['forced cleanup', 'force'],
    ['process exit cleanup', 'exit'],
  ] as const)(
    'keeps another process’s file deny intact across %s and removes the placeholder once both finish',
    async (_label, mode) => {
      const modulePath = join(
        import.meta.dir,
        '../../src/sandbox/linux-sandbox-utils.ts',
      )
      const gateA = join(BASE, `gate-a-${mode}`)
      const stopA = join(BASE, `stop-a-${mode}`)
      const doneA = join(BASE, `done-a-${mode}`)
      const gateB = join(BASE, `gate-b-${mode}`)
      const stopB = join(BASE, `stop-b-${mode}`)

      const cleanupLine =
        mode === 'exit'
          ? ''
          : `cleanupBwrapMountPoints(${mode === 'force' ? '{ force: true }' : ''})`

      const scriptA = join(BASE, `proc-a-${mode}.ts`)
      writeFileSync(
        scriptA,
        [
          `import { spawnSync } from 'node:child_process'`,
          `import { writeFileSync } from 'node:fs'`,
          `import { wrapCommandWithSandboxLinux, cleanupBwrapMountPoints } from ${JSON.stringify(modulePath)}`,
          `const command = await wrapCommandWithSandboxLinux({`,
          `  command: ${JSON.stringify(`echo ready > ${gateA}; until [ -e ${stopA} ]; do sleep 0.02; done`)},`,
          `  needsNetworkRestriction: false,`,
          `  readConfig: { denyOnly: [] },`,
          `  writeConfig: { allowOnly: [${JSON.stringify(AREA)}, ${JSON.stringify(BASE)}], denyWithinAllow: [${JSON.stringify(LOCK)}] },`,
          `})`,
          `const r = spawnSync(command, { shell: true, timeout: 15000 })`,
          `if (r.status !== 0) process.exit(3)`,
          cleanupLine,
          `writeFileSync(${JSON.stringify(doneA)}, '')`,
        ].join('\n'),
      )

      const scriptB = join(BASE, `proc-b-${mode}.ts`)
      writeFileSync(
        scriptB,
        [
          `import { spawnSync } from 'node:child_process'`,
          `import { wrapCommandWithSandboxLinux, cleanupBwrapMountPoints } from ${JSON.stringify(modulePath)}`,
          `const command = await wrapCommandWithSandboxLinux({`,
          `  command: ${JSON.stringify(`echo ready > ${gateB}; until [ -e ${stopB} ]; do sleep 0.02; done; ${WRITE()}`)},`,
          `  needsNetworkRestriction: false,`,
          `  readConfig: { denyOnly: [] },`,
          `  writeConfig: { allowOnly: [${JSON.stringify(AREA)}, ${JSON.stringify(BASE)}], denyWithinAllow: [${JSON.stringify(LOCK)}] },`,
          `})`,
          `const r = spawnSync(command, { shell: true, encoding: 'utf8', timeout: 15000 })`,
          `process.stdout.write(r.stdout + r.stderr)`,
          `cleanupBwrapMountPoints()`,
          `process.exit(r.status ?? 1)`,
        ].join('\n'),
      )

      const procA = spawn(process.execPath, [scriptA], {
        env: { ...process.env, TMPDIR: BASE },
      })
      const exitA = new Promise<number | null>(resolve =>
        procA.on('exit', code => resolve(code)),
      )
      let procB: ReturnType<typeof spawn> | undefined

      try {
        await waitForFile(gateA)
        expect(existsSync(LOCK)).toBe(true)

        procB = spawn(process.execPath, [scriptB], {
          env: { ...process.env, TMPDIR: BASE },
        })
        let outB = ''
        procB.stdout?.on('data', chunk => {
          outB += String(chunk)
        })
        procB.stderr?.on('data', chunk => {
          outB += String(chunk)
        })
        const exitB = new Promise<number | null>(resolve =>
          procB!.on('exit', code => resolve(code)),
        )

        await waitForFile(gateB)
        writeFileSync(stopA, '')
        await waitForFile(doneA)
        expect(await exitA).toBe(0)

        // Process A has cleaned up and exited, but Process B is still running.
        expect(existsSync(LOCK)).toBe(true)

        writeFileSync(stopB, '')
        expect(await exitB).toBe(0)
        expect(outB).toContain(BOOTED)
        expect(outB).toMatch(/rc=[1-9]/)
        expect(existsSync(LOCK)).toBe(false)
      } finally {
        if (procA.exitCode === null && procA.signalCode === null) procA.kill()
        if (procB && procB.exitCode === null && procB.signalCode === null) {
          procB.kill()
        }
      }
    },
    20000,
  )

  it.if(BWRAP_CAN_NAMESPACE)(
    'keeps another process’s file deny intact when both processes plan before either spawns bwrap',
    async () => {
      const modulePath = join(
        import.meta.dir,
        '../../src/sandbox/linux-sandbox-utils.ts',
      )
      const plannedB = join(BASE, 'sim-planned-b')
      const startB = join(BASE, 'sim-start-b')
      const doneA = join(BASE, 'sim-done-a')

      const scriptA = join(BASE, 'sim-proc-a.ts')
      writeFileSync(
        scriptA,
        [
          `import { spawnSync } from 'node:child_process'`,
          `import { existsSync, writeFileSync } from 'node:fs'`,
          `import { wrapCommandWithSandboxLinux, cleanupBwrapMountPoints } from ${JSON.stringify(modulePath)}`,
          `const command = await wrapCommandWithSandboxLinux({`,
          `  command: 'true',`,
          `  needsNetworkRestriction: false,`,
          `  readConfig: { denyOnly: [] },`,
          `  writeConfig: { allowOnly: [${JSON.stringify(AREA)}], denyWithinAllow: [${JSON.stringify(LOCK)}] },`,
          `})`,
          `while (!existsSync(${JSON.stringify(plannedB)})) await new Promise(r => setTimeout(r, 20))`,
          `const r = spawnSync(command, { shell: true, timeout: 15000 })`,
          `if (r.status !== 0) process.exit(3)`,
          `cleanupBwrapMountPoints()`,
          `writeFileSync(${JSON.stringify(doneA)}, '')`,
        ].join('\n'),
      )

      const scriptB = join(BASE, 'sim-proc-b.ts')
      writeFileSync(
        scriptB,
        [
          `import { spawnSync } from 'node:child_process'`,
          `import { existsSync, writeFileSync } from 'node:fs'`,
          `import { wrapCommandWithSandboxLinux, cleanupBwrapMountPoints } from ${JSON.stringify(modulePath)}`,
          `const command = await wrapCommandWithSandboxLinux({`,
          `  command: ${JSON.stringify(WRITE())},`,
          `  needsNetworkRestriction: false,`,
          `  readConfig: { denyOnly: [] },`,
          `  writeConfig: { allowOnly: [${JSON.stringify(AREA)}], denyWithinAllow: [${JSON.stringify(LOCK)}] },`,
          `})`,
          `writeFileSync(${JSON.stringify(plannedB)}, '')`,
          `while (!existsSync(${JSON.stringify(startB)})) await new Promise(r => setTimeout(r, 20))`,
          `const r = spawnSync(command, { shell: true, encoding: 'utf8', timeout: 15000 })`,
          `process.stdout.write(r.stdout + r.stderr)`,
          `cleanupBwrapMountPoints()`,
          `process.exit(r.status ?? 1)`,
        ].join('\n'),
      )

      const procA = spawn(process.execPath, [scriptA], {
        env: { ...process.env, TMPDIR: BASE },
      })
      const exitA = new Promise<number | null>(resolve =>
        procA.on('exit', code => resolve(code)),
      )
      const procB = spawn(process.execPath, [scriptB], {
        env: { ...process.env, TMPDIR: BASE },
      })
      let outB = ''
      procB.stdout?.on('data', chunk => {
        outB += String(chunk)
      })
      procB.stderr?.on('data', chunk => {
        outB += String(chunk)
      })
      const exitB = new Promise<number | null>(resolve =>
        procB.on('exit', code => resolve(code)),
      )

      try {
        await waitForFile(doneA)
        expect(await exitA).toBe(0)
        // A already finished and ran cleanup while B had planned LOCK.
        expect(existsSync(LOCK)).toBe(true)

        writeFileSync(startB, '')
        expect(await exitB).toBe(0)
        expect(outB).toContain(BOOTED)
        expect(outB).toMatch(/rc=[1-9]/)
        expect(existsSync(LOCK)).toBe(false)
      } finally {
        if (procA.exitCode === null && procA.signalCode === null) procA.kill()
        if (procB.exitCode === null && procB.signalCode === null) procB.kill()
      }
    },
    20000,
  )

  it.if(BWRAP_CAN_NAMESPACE)(
    'keeps another process’s directory placeholder intact when both overlap and cleans it up after both exit',
    async () => {
      const modulePath = join(
        import.meta.dir,
        '../../src/sandbox/linux-sandbox-utils.ts',
      )
      const missingDir = join(AREA, 'repo', '.claude')
      const nestedDeny = join(missingDir, 'settings.json')
      const gateA = join(BASE, 'dir-gate-a')
      const stopA = join(BASE, 'dir-stop-a')
      const doneA = join(BASE, 'dir-done-a')
      const gateB = join(BASE, 'dir-gate-b')
      const stopB = join(BASE, 'dir-stop-b')

      const scriptA = join(BASE, 'dir-proc-a.ts')
      writeFileSync(
        scriptA,
        [
          `import { spawnSync } from 'node:child_process'`,
          `import { writeFileSync } from 'node:fs'`,
          `import { wrapCommandWithSandboxLinux, cleanupBwrapMountPoints } from ${JSON.stringify(modulePath)}`,
          `const command = await wrapCommandWithSandboxLinux({`,
          `  command: ${JSON.stringify(`echo ready > ${gateA}; until [ -e ${stopA} ]; do sleep 0.02; done`)},`,
          `  needsNetworkRestriction: false,`,
          `  readConfig: { denyOnly: [] },`,
          `  writeConfig: { allowOnly: [${JSON.stringify(AREA)}, ${JSON.stringify(BASE)}], denyWithinAllow: [${JSON.stringify(nestedDeny)}] },`,
          `})`,
          `const r = spawnSync(command, { shell: true, timeout: 15000 })`,
          `if (r.status !== 0) process.exit(3)`,
          `cleanupBwrapMountPoints()`,
          `writeFileSync(${JSON.stringify(doneA)}, '')`,
        ].join('\n'),
      )

      const scriptB = join(BASE, 'dir-proc-b.ts')
      writeFileSync(
        scriptB,
        [
          `import { spawnSync } from 'node:child_process'`,
          `import { wrapCommandWithSandboxLinux, cleanupBwrapMountPoints } from ${JSON.stringify(modulePath)}`,
          `const command = await wrapCommandWithSandboxLinux({`,
          `  command: ${JSON.stringify(`echo ready > ${gateB}; until [ -e ${stopB} ]; do sleep 0.02; done; echo ${BOOTED}; mkdir -p ${missingDir} 2>&1; echo PWNED > ${nestedDeny} 2>&1; echo rc=$?`)},`,
          `  needsNetworkRestriction: false,`,
          `  readConfig: { denyOnly: [] },`,
          `  writeConfig: { allowOnly: [${JSON.stringify(AREA)}, ${JSON.stringify(BASE)}], denyWithinAllow: [${JSON.stringify(nestedDeny)}] },`,
          `})`,
          `const r = spawnSync(command, { shell: true, encoding: 'utf8', timeout: 15000 })`,
          `process.stdout.write(r.stdout + r.stderr)`,
          `cleanupBwrapMountPoints()`,
          `process.exit(r.status ?? 1)`,
        ].join('\n'),
      )

      const procA = spawn(process.execPath, [scriptA], {
        env: { ...process.env, TMPDIR: BASE },
      })
      const exitA = new Promise<number | null>(resolve =>
        procA.on('exit', code => resolve(code)),
      )
      let procB: ReturnType<typeof spawn> | undefined

      try {
        await waitForFile(gateA)
        expect(existsSync(missingDir)).toBe(true)

        procB = spawn(process.execPath, [scriptB], {
          env: { ...process.env, TMPDIR: BASE },
        })
        let outB = ''
        procB.stdout?.on('data', chunk => {
          outB += String(chunk)
        })
        procB.stderr?.on('data', chunk => {
          outB += String(chunk)
        })
        const exitB = new Promise<number | null>(resolve =>
          procB!.on('exit', code => resolve(code)),
        )

        await waitForFile(gateB)
        writeFileSync(stopA, '')
        await waitForFile(doneA)
        expect(await exitA).toBe(0)

        writeFileSync(stopB, '')
        expect(await exitB).toBe(0)
        expect(outB).toContain(BOOTED)
        expect(outB).toMatch(/rc=[1-9]/)
        expect(existsSync(nestedDeny)).toBe(false)
        expect(existsSync(missingDir)).toBe(false)
      } finally {
        if (procA.exitCode === null && procA.signalCode === null) procA.kill()
        if (procB && procB.exitCode === null && procB.signalCode === null) {
          procB.kill()
        }
      }
    },
    20000,
  )
})

/**
 * A denyWrite path whose first MISSING component is an intermediate directory
 * is blocked by binding a read-only empty directory over that component. Both
 * ends of that bind are host state this library owns: the destination bwrap
 * creates, and the source it is bound from.
 */
describe.if(isLinux)(
  'Mount points for deny paths that do not exist yet',
  () => {
    const BWRAP_CAN_NAMESPACE = bwrapCanNamespace()
    let BASE: string
    let AREA: string // allowed write area
    let PROJ: string // a project with no .claude/, so two mandatory denies
    //                  (.claude/commands, .claude/agents) are absent under it
    let DOT_CLAUDE: string // the destination both of them land on

    const savedCwd = process.cwd()
    const savedTmpdir = process.env.TMPDIR
    const SENTINEL = 'srt-524-written-through-the-source'

    beforeEach(() => {
      // Drop any source a previous test file left cached in the module.
      cleanupBwrapMountPoints({ force: true })
      BASE = realpathSync(mkdtempSync(join(tmpdir(), 'deny-placeholder-')))
      AREA = join(BASE, 'area')
      PROJ = join(AREA, 'proj')
      DOT_CLAUDE = join(PROJ, '.claude')
      mkdirSync(PROJ, { recursive: true })
      process.chdir(PROJ)
      // The sources are minted under os.tmpdir(), which is read from the
      // environment per call. Point it at BASE, so counting the sources this
      // file makes cannot see another test file's, a sandboxed session running
      // on the machine, or an earlier failed run's.
      process.env.TMPDIR = BASE
    })

    afterEach(() => {
      process.chdir(savedCwd)
      cleanupBwrapMountPoints({ force: true })
      if (savedTmpdir === undefined) delete process.env.TMPDIR
      else process.env.TMPDIR = savedTmpdir
      // Takes away whatever a test planted under BASE, impostors included.
      rmSync(BASE, { recursive: true, force: true })
    })

    async function wrap(
      denyPaths: string[] = [],
      command = 'echo hello',
    ): Promise<string> {
      return wrapCommandWithSandboxLinux({
        command,
        needsNetworkRestriction: false,
        readConfig: { denyOnly: [] },
        writeConfig: { allowOnly: [AREA], denyWithinAllow: denyPaths },
      })
    }

    /**
     * Like wrap(), but with the temp dir the sources are minted under writable
     * too: the shape a host $TMPDIR inside a default write path produces
     * (/tmp/claude is one, and it is the value this library stamps on
     * sandboxed children).
     */
    async function wrapWithWritableTempDir(
      command = 'echo hello',
    ): Promise<string> {
      return wrapCommandWithSandboxLinux({
        command,
        needsNetworkRestriction: false,
        readConfig: { denyOnly: [] },
        writeConfig: { allowOnly: [AREA, BASE], denyWithinAllow: [] },
      })
    }

    /**
     * The empty directory the LAST mount at `dest` binds from, or undefined
     * when that mount is not a placeholder of this kind. lastMountAt reads
     * whole argv words, so a destination the wrapper shell-quotes, or a
     * profile that went to the argument file, is refused outright instead of
     * reported as "nothing bound there".
     */
    function placeholderSourceAt(
      command: string,
      dest: string,
    ): string | undefined {
      const [flag, source] = lastMountAt(command, dest)?.split(' ') ?? []
      return flag === '--ro-bind' && source?.includes('/claude-empty-')
        ? source
        : undefined
    }

    function emptySourceDirs(): string[] {
      return readdirSync(tmpdir()).filter(n => n.startsWith('claude-empty-'))
    }

    it('binds one source for every empty-directory mount point, and takes it away with them', async () => {
      // A source per bind left two directories behind under the temp dir on
      // every command: only the destination was ever tracked.
      const sources: string[] = []
      for (let i = 0; i < 3; i++) {
        const command = await wrap()
        const source = placeholderSourceAt(command, DOT_CLAUDE)
        expect(source).toBeDefined()
        // .claude/commands and .claude/agents share the missing component
        // <cwd>/.claude: one destination, one bind, one source.
        expect(countMounts(command, '--ro-bind', source!, DOT_CLAUDE)).toBe(1)
        sources.push(source!)
      }
      expect(new Set(sources).size).toBe(1)
      expect(emptySourceDirs()).toEqual([basename(sources[0]!)])

      cleanupBwrapMountPoints({ force: true })
      expect(emptySourceDirs()).toEqual([])

      // A wrap after the cleanup makes a new one rather than binding a path
      // that is no longer there.
      const source = placeholderSourceAt(await wrap(), DOT_CLAUDE)
      expect(source).toBeDefined()
      expect(source).not.toBe(sources[0])
      expect(existsSync(source!)).toBe(true)
    })

    it('emits one placeholder per destination, as a directory when the kinds collide', async () => {
      // denyWrite names the missing <cwd>/.claude itself, which asks for a
      // /dev/null placeholder, while the mandatory <cwd>/.claude/commands asks
      // for a directory at the same destination.
      const command = await wrap([DOT_CLAUDE])

      const source = placeholderSourceAt(command, DOT_CLAUDE)
      expect(source).toBeDefined()
      // One bind of the directory form, and no /dev/null one anywhere: the
      // last mount at the destination being the directory form is not on its
      // own enough, an earlier /dev/null bind there is the abort.
      expect(countMounts(command, '--ro-bind', source!, DOT_CLAUDE)).toBe(1)
      expect(countMounts(command, '--ro-bind', '/dev/null', DOT_CLAUDE)).toBe(0)
    })

    it.skipIf(!BWRAP_CAN_NAMESPACE)(
      'starts the sandbox when a deny and a mandatory deny share one missing component',
      async () => {
        // Two binds at one destination made bwrap refuse to start with
        // "Can't mkdir <dest>: Not a directory".
        const started = run(await wrap([DOT_CLAUDE], `echo ${BOOTED}`), PROJ)
        expect(started.stdout).not.toMatch(/Not a directory/)
        expect(started.status).toBe(0)
        expect(started.stdout).toContain(BOOTED)

        // That run left the mount point on the host. Without taking it away
        // the next wrap sees an existing path and emits no placeholder at all,
        // so the deny below would not be the one this test is about.
        cleanupBwrapMountPoints({ force: true })
        expect(existsSync(DOT_CLAUDE)).toBe(false)

        const denyCommand = await wrap(
          [DOT_CLAUDE],
          `echo ${BOOTED}; mkdir -p ${join(DOT_CLAUDE, 'commands')}; echo rc=$?`,
        )
        const source = placeholderSourceAt(denyCommand, DOT_CLAUDE)
        expect(source).toBeDefined()
        expect(countMounts(denyCommand, '--ro-bind', source!, DOT_CLAUDE)).toBe(
          1,
        )

        // The deny still holds, and nothing is left on the host.
        const denied = run(denyCommand, PROJ)
        expect(denied.stdout).toContain(BOOTED)
        expect(denied.stdout).toMatch(/rc=[1-9]/)
        cleanupBwrapMountPoints({ force: true })
        expect(existsSync(DOT_CLAUDE)).toBe(false)
      },
    )

    it('reuses the source while it is still our own empty directory', async () => {
      const first = placeholderSourceAt(await wrap(), DOT_CLAUDE)
      expect(first).toBeDefined()
      expect(placeholderSourceAt(await wrap(), DOT_CLAUDE)).toBe(first!)
    })

    // The source sits under the system temp dir, which sandboxed commands
    // commonly can write, and bwrap resolves a bind source on the host —
    // reusing a path that has become something else would publish it at the
    // placeholder's destination.
    it.each([
      [
        'it has been swapped for a symlink',
        (p: string) => {
          const decoy = join(BASE, 'decoy')
          mkdirSync(decoy, { recursive: true })
          writeFileSync(join(decoy, 'secret.txt'), 'x\n')
          rmdirSync(p)
          symlinkSync(decoy, p)
        },
      ],
      [
        'something has been written into it',
        (p: string) => writeFileSync(join(p, 'planted'), ''),
      ],
      ['its mode has been widened', (p: string) => chmodSync(p, 0o755)],
    ])('makes a fresh source when %s', async (_what, tamper) => {
      const first = placeholderSourceAt(await wrap(), DOT_CLAUDE)!
      tamper(first)

      const command = await wrap()
      const second = placeholderSourceAt(command, DOT_CLAUDE)!
      expect(second).not.toBe(first)
      // Neither bound over the destination nor pinned: nothing in this wrap
      // reaches the path that is no longer ours.
      expect(countMounts(command, '--ro-bind', first, DOT_CLAUDE)).toBe(0)
      expect(countMounts(command, '--ro-bind', first, first)).toBe(0)
      expect(lstatSync(second).isSymbolicLink()).toBe(false)
      expect(readdirSync(second)).toEqual([])

      // What was there is left exactly as found: it is not ours any more.
      cleanupBwrapMountPoints({ force: true })
      expect(existsSync(first)).toBe(true)
    })

    it('keeps one source under a umask that clears the owner write bit', async () => {
      // mkdtemp asks for 0700 and the umask applies, so under `umask 0200` the
      // directory it makes is 0500. A revalidation that insists on exactly
      // 0700 rejects the directory the same call has just made, and every
      // placeholder mints another one that nothing will remove.
      const script = join(BASE, 'umask-wrapper.ts')
      writeFileSync(
        script,
        [
          `import { wrapCommandWithSandboxLinux } from ${JSON.stringify(
            join(import.meta.dir, '../../src/sandbox/linux-sandbox-utils.ts'),
          )}`,
          `process.umask(0o200)`,
          `for (let i = 0; i < 2; i++) {`,
          `  console.log(`,
          `    await wrapCommandWithSandboxLinux({`,
          `      command: 'true',`,
          `      needsNetworkRestriction: false,`,
          `      readConfig: { denyOnly: [] },`,
          `      writeConfig: { allowOnly: [${JSON.stringify(AREA)}], denyWithinAllow: [] },`,
          `    }),`,
          `  )`,
          `}`,
        ].join('\n'),
      )
      const wrapped = spawnSync(process.execPath, [script], {
        encoding: 'utf8',
        timeout: 30000,
        cwd: PROJ,
        env: { ...process.env, TMPDIR: BASE },
      })
      expect(wrapped.status).toBe(0)

      const [first, second] = wrapped.stdout
        .split('\n')
        .filter(line => line.includes('--ro-bind'))
        .map(line => placeholderSourceAt(line, DOT_CLAUDE))
      expect(first).toBeDefined()
      expect(second).toBe(first!)
    })

    it('pins the source read-only, after every other mount', async () => {
      const command = await wrap()
      const source = placeholderSourceAt(command, DOT_CLAUDE)!

      // Last, like the masked-file store's own pin, so nothing emitted after
      // it can put a writable mount back over the source — neither on the
      // source nor on a directory above it, which the scan below is for.
      // countMounts reads argv words and refuses a command whose profile went
      // to the argument file, so that scan cannot pass for free on one.
      const pin = `--ro-bind ${source} ${source}`
      expect(countMounts(command, '--ro-bind', source, source)).toBe(1)
      const after = command.slice(command.lastIndexOf(pin) + pin.length)
      expect(after).not.toMatch(/--ro-bind |--bind |--dev-bind |--tmpfs /)
    })

    it.skipIf(!BWRAP_CAN_NAMESPACE)(
      'refuses a write into the source from inside the sandbox, so nothing reaches the denied destination',
      async () => {
        // With the temp dir writable, the source and the DENIED destination
        // are the same directory: a write to the source would appear at the
        // deny, in this sandbox and in every concurrent one sharing it.
        const source = placeholderSourceAt(
          await wrapWithWritableTempDir(),
          DOT_CLAUDE,
        )!
        const planted = join(source, 'commands')
        const command = await wrapWithWritableTempDir(
          `echo ${BOOTED}; ` +
            `mkdir -p ${planted} 2>&1; echo "mkdir rc=$?"; ` +
            `echo ${SENTINEL} > ${join(planted, 'x.md')} 2>&1; ` +
            `cat ${join(DOT_CLAUDE, 'commands', 'x.md')} 2>&1`,
        )
        expect(placeholderSourceAt(command, DOT_CLAUDE)).toBe(source)
        expect(countMounts(command, '--ro-bind', source, DOT_CLAUDE)).toBe(1)

        const attempt = run(command, PROJ)
        expect(attempt.stdout).toContain(BOOTED)
        expect(attempt.stdout).toMatch(/mkdir rc=[1-9]/)
        expect(attempt.stdout).not.toContain(SENTINEL)
        expect(readdirSync(source)).toEqual([])
      },
    )
  },
)
