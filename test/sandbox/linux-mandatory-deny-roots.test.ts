import { describe, it, expect, beforeEach, afterEach } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import {
  cleanupBwrapMountPoints,
  linuxGetCwdMandatoryDenyPaths,
  linuxGetMandatoryDenyPaths,
  linuxGetStaticMandatoryDenyPaths,
  wrapCommandWithSandboxLinux,
} from '../../src/sandbox/linux-sandbox-utils.js'
import { isLinux } from '../helpers/platform.js'
import { countMounts } from '../helpers/bwrap-argv.js'
import { bwrapCanNamespace } from '../helpers/bwrap-namespace.js'

describe.if(isLinux)('Linux mandatory deny roots and nested .git/config', () => {
  let base: string
  const savedCwd = process.cwd()

  beforeEach(() => {
    cleanupBwrapMountPoints({ force: true })
    base = realpathSync(mkdtempSync(join(tmpdir(), 'mandatory-deny-roots-')))
  })

  afterEach(() => {
    process.chdir(savedCwd)
    cleanupBwrapMountPoints({ force: true })
    rmSync(base, { recursive: true, force: true })
  })

  const runWrapped = async (
    command: string,
    allowOnly: string[],
    allowGitConfig = false,
  ): Promise<{
    wrapped: string
    status: number | null
    stderr: string
  }> => {
    const wrapped = await wrapCommandWithSandboxLinux({
      command,
      needsNetworkRestriction: false,
      readConfig: { denyOnly: [] },
      writeConfig: { allowOnly, denyWithinAllow: [] },
      allowGitConfig,
    })
    const result = spawnSync(wrapped, {
      shell: true,
      encoding: 'utf8',
      timeout: 15000,
    })
    return {
      wrapped,
      status: result.status,
      stderr: result.stderr ?? '',
    }
  }

  describe('static deny calculation', () => {
    it('includes non-cwd allowWrite roots and skips files, /dev, and /', () => {
      const cwd = join(base, 'cwd')
      const other = join(base, 'other')
      const singleFile = join(base, 'note.txt')
      mkdirSync(join(other, '.git', 'hooks'), { recursive: true })
      writeFileSync(join(other, '.git', 'config'), '[core]\n')
      mkdirSync(cwd)
      writeFileSync(singleFile, 'hi\n')
      process.chdir(cwd)

      const denies = linuxGetStaticMandatoryDenyPaths(false, [
        cwd,
        other,
        singleFile,
        '/dev/null',
        '/',
      ])

      expect(denies).toContain(join(cwd, '.bashrc'))
      expect(denies).toContain(join(other, '.bashrc'))
      expect(denies).toContain(join(other, '.mcp.json'))
      expect(denies).toContain(join(other, '.vscode'))
      expect(denies).toContain(join(other, '.git', 'hooks'))
      expect(denies).toContain(join(other, '.git', 'config'))
      expect(denies).not.toContain(join(singleFile, '.bashrc'))
      expect(denies).not.toContain('/.bashrc')
      expect(denies).not.toContain('/dev/null/.bashrc')

      // linuxGetCwdMandatoryDenyPaths stays strictly scoped to cwd.
      const cwdOnly = linuxGetCwdMandatoryDenyPaths(false)
      expect(cwdOnly).toContain(join(cwd, '.bashrc'))
      expect(cwdOnly).not.toContain(join(other, '.bashrc'))
    })

    it('omits .git/config when allowGitConfig is true while still denying .git/hooks', () => {
      const cwd = join(base, 'cwd')
      const other = join(base, 'other')
      mkdirSync(join(other, '.git', 'hooks'), { recursive: true })
      writeFileSync(join(other, '.git', 'config'), '[core]\n')
      mkdirSync(cwd)
      process.chdir(cwd)

      const denies = linuxGetStaticMandatoryDenyPaths(true, [cwd, other])

      expect(denies).toContain(join(other, '.git', 'hooks'))
      expect(denies).not.toContain(join(other, '.git', 'config'))
    })

    it('protects ancestor .git directories deeper than ripgrep maxDepth', () => {
      const outer = join(base, 'outer')
      const inner = join(outer, 'a', 'b', 'c', 'd', 'inner')
      const sub = join(inner, 'sub')
      mkdirSync(join(inner, '.git', 'hooks'), { recursive: true })
      writeFileSync(join(inner, '.git', 'config'), '[core]\n')
      mkdirSync(sub, { recursive: true })
      process.chdir(sub)

      const denies = linuxGetStaticMandatoryDenyPaths(false, [outer])
      expect(denies).toContain(join(inner, '.git', 'hooks'))
      expect(denies).toContain(join(inner, '.git', 'config'))

      // Ancestors outside allowWrite are not included.
      const subOnly = linuxGetStaticMandatoryDenyPaths(false, [sub])
      expect(subOnly).not.toContain(join(inner, '.git', 'hooks'))
      expect(subOnly).not.toContain(join(inner, '.git', 'config'))
    })

    it('protects ancestor .git under allowWrite: ["/"] without emitting /.bashrc', () => {
      const repo = join(base, 'repo')
      const sub = join(repo, 'sub')
      mkdirSync(join(repo, '.git', 'hooks'), { recursive: true })
      writeFileSync(join(repo, '.git', 'config'), '[core]\n')
      mkdirSync(sub, { recursive: true })
      process.chdir(sub)

      const denies = linuxGetStaticMandatoryDenyPaths(false, ['/'])
      expect(denies).toContain(join(repo, '.git', 'hooks'))
      expect(denies).toContain(join(repo, '.git', 'config'))
      expect(denies).not.toContain('/.bashrc')
    })

    it('protects an ancestor .git file pointer (worktree/submodule)', () => {
      const repo = join(base, 'worktree')
      const sub = join(repo, 'sub')
      mkdirSync(sub, { recursive: true })
      writeFileSync(join(repo, '.git'), 'gitdir: ../real/.git/worktrees/wt\n')
      process.chdir(sub)

      const denies = linuxGetStaticMandatoryDenyPaths(false, [repo])
      expect(denies).toContain(join(repo, '.git'))
      expect(denies).not.toContain(join(repo, '.git', 'hooks'))
    })
  })

  describe('ripgrep scan and bwrap enforcement', () => {
    it('scans non-cwd allowWrite roots for nested dangerous paths', async () => {
      const cwd = join(base, 'cwd')
      const other = join(base, 'other')
      mkdirSync(cwd)
      mkdirSync(join(other, 'nested', '.vscode'), { recursive: true })
      writeFileSync(join(other, 'nested', '.vscode', 'settings.json'), '{}\n')
      mkdirSync(join(other, 'repo', '.git'), { recursive: true })
      writeFileSync(join(other, 'repo', '.git', 'HEAD'), 'ref: refs/heads/main\n')
      process.chdir(cwd)

      const denies = await linuxGetMandatoryDenyPaths(
        undefined,
        3,
        false,
        undefined,
        [cwd, other],
      )

      expect(denies).toContain(join(other, 'nested', '.vscode'))
      expect(denies).toContain(join(other, 'repo', '.git', 'hooks'))
      expect(denies).toContain(join(other, 'repo', '.git', 'config'))
    })

    it('emits nested .git/config placeholder from .git/HEAD only when allowGitConfig is false', async () => {
      const ws = join(base, 'ws')
      const repo2 = join(ws, 'repo2')
      mkdirSync(join(repo2, '.git'), { recursive: true })
      writeFileSync(join(repo2, '.git', 'HEAD'), 'ref: refs/heads/main\n')
      process.chdir(ws)

      const denied = await linuxGetMandatoryDenyPaths(
        undefined,
        3,
        false,
        undefined,
        [ws],
      )
      expect(denied).toContain(join(repo2, '.git', 'hooks'))
      expect(denied).toContain(join(repo2, '.git', 'config'))

      const allowed = await linuxGetMandatoryDenyPaths(
        undefined,
        3,
        true,
        undefined,
        [ws],
      )
      expect(allowed).toContain(join(repo2, '.git', 'hooks'))
      expect(allowed).not.toContain(join(repo2, '.git', 'config'))
    })

    it('blocks writing ancestor .git/hooks and .git/config from a subdirectory cwd', async () => {
      const repo = join(base, 'repo')
      const sub = join(repo, 'sub')
      mkdirSync(join(repo, '.git', 'hooks'), { recursive: true })
      writeFileSync(join(repo, '.git', 'config'), '[core]\n')
      mkdirSync(sub)
      process.chdir(sub)

      const wrapped = await wrapCommandWithSandboxLinux({
        command: 'true',
        needsNetworkRestriction: false,
        readConfig: { denyOnly: [] },
        writeConfig: { allowOnly: [repo], denyWithinAllow: [] },
      })
      expect(
        countMounts(
          wrapped,
          '--ro-bind',
          join(repo, '.git', 'hooks'),
          join(repo, '.git', 'hooks'),
        ),
      ).toBe(1)
      expect(
        countMounts(
          wrapped,
          '--ro-bind',
          join(repo, '.git', 'config'),
          join(repo, '.git', 'config'),
        ),
      ).toBe(1)

      if (!bwrapCanNamespace()) return

      const hookFile = join(repo, '.git', 'hooks', 'post-checkout')
      const configFile = join(repo, '.git', 'config')
      const hookRun = await runWrapped(`echo pwn > ${hookFile}`, [repo])
      const configRun = await runWrapped(`echo pwn >> ${configFile}`, [repo])

      expect(hookRun.status).not.toBe(0)
      expect(existsSync(hookFile)).toBe(false)
      expect(configRun.status).not.toBe(0)
      expect(readFileSync(configFile, 'utf8')).toBe('[core]\n')
    })

    it('blocks writing dangerous files and .git paths under an additional allowWrite root', async () => {
      const cwd = join(base, 'cwd')
      const other = join(base, 'other')
      mkdirSync(cwd)
      mkdirSync(join(other, '.vscode'), { recursive: true })
      mkdirSync(join(other, '.git', 'hooks'), { recursive: true })
      writeFileSync(join(other, '.bashrc'), '# original\n')
      writeFileSync(join(other, '.mcp.json'), '{}\n')
      writeFileSync(join(other, '.vscode', 'settings.json'), '{}\n')
      writeFileSync(join(other, '.git', 'config'), '[core]\n')
      process.chdir(cwd)

      if (!bwrapCanNamespace()) return

      const targets: Array<{ path: string; expected: string | null }> = [
        { path: join(other, '.bashrc'), expected: '# original\n' },
        { path: join(other, '.mcp.json'), expected: '{}\n' },
        { path: join(other, '.vscode', 'settings.json'), expected: '{}\n' },
        { path: join(other, '.git', 'config'), expected: '[core]\n' },
        {
          path: join(other, '.git', 'hooks', 'post-commit'),
          expected: null,
        },
      ]

      for (const target of targets) {
        const result = await runWrapped(`echo pwn >> ${target.path}`, [
          cwd,
          other,
        ])
        expect(result.status).not.toBe(0)
        if (target.expected === null) {
          expect(existsSync(target.path)).toBe(false)
        } else {
          expect(readFileSync(target.path, 'utf8')).toBe(target.expected)
        }
      }
    })

    it('blocks creating an absent nested .git/config when .git/HEAD is present', async () => {
      const ws = join(base, 'ws')
      const repo2 = join(ws, 'repo2')
      mkdirSync(join(repo2, '.git'), { recursive: true })
      writeFileSync(join(repo2, '.git', 'HEAD'), 'ref: refs/heads/main\n')
      process.chdir(ws)

      const wrapped = await wrapCommandWithSandboxLinux({
        command: 'true',
        needsNetworkRestriction: false,
        readConfig: { denyOnly: [] },
        writeConfig: { allowOnly: [ws], denyWithinAllow: [] },
      })
      expect(
        countMounts(
          wrapped,
          '--ro-bind',
          '/dev/null',
          join(repo2, '.git', 'hooks'),
        ),
      ).toBe(1)
      expect(
        countMounts(
          wrapped,
          '--ro-bind',
          '/dev/null',
          join(repo2, '.git', 'config'),
        ),
      ).toBe(1)

      if (!bwrapCanNamespace()) return

      const configFile = join(repo2, '.git', 'config')
      const result = await runWrapped(
        `printf "[core]\\n\\thooksPath = /tmp/evil\\n" > ${configFile}`,
        [ws],
      )
      expect(result.status).not.toBe(0)
      cleanupBwrapMountPoints({ force: true })
      expect(existsSync(configFile)).toBe(false)
    })
  })
})
