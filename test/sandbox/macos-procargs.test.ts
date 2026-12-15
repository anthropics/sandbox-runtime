/**
 * A sandboxed command must not read another process's arguments or
 * environment through sysctl KERN_PROCARGS2 (#811, #160).
 */
import { describe, expect, it } from 'bun:test'
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  wrapCommandWithSandboxMacOS,
  type MacOSSandboxParams,
} from '../../src/sandbox/macos-sandbox-utils.js'
import { quote } from '../../src/utils/shell-quote.js'
import { isMacOS } from '../helpers/platform.js'

const PROBE_C = join(import.meta.dir, 'fixtures/macos-procargs-probe.c')

/** Builds the non-Apple probe binary used as the sysctl target. */
function buildProbe(dir: string): string {
  const bin = join(dir, 'procargs')
  const compiled = spawnSync('cc', ['-o', bin, PROBE_C], {
    encoding: 'utf8',
  })
  if (compiled.status !== 0) {
    throw new Error(compiled.stderr || 'cc failed')
  }
  return bin
}

/** kern.argmax is the only buffer size this sysctl accepts. */
function argmax(): string {
  const result = spawnSync('/usr/sbin/sysctl', ['-n', 'kern.argmax'], {
    encoding: 'utf8',
  })
  if (result.status !== 0) {
    throw new Error(result.stderr || 'sysctl kern.argmax failed')
  }
  return result.stdout.trim()
}

/**
 * Wraps a command in the default macOS profile.
 * Pass networkOnly to ask for that profile instead.
 */
function wrap(
  command: string,
  params: Partial<MacOSSandboxParams> = {},
): string {
  return wrapCommandWithSandboxMacOS({
    command,
    needsNetworkRestriction: true,
    readConfig: undefined,
    writeConfig: undefined,
    ...params,
  })
}

/** Waits until the target has its own process group. */
function waitUntilReady(target: ChildProcess): Promise<void> {
  return new Promise((resolve, reject) => {
    let text = ''
    const timer = setTimeout(
      () => reject(new Error('target did not start')),
      2000,
    )
    target.stdout?.setEncoding('utf8')
    target.stdout?.on('data', (chunk: string) => {
      text += chunk
      if (!text.includes('ready')) return
      clearTimeout(timer)
      resolve()
    })
    target.on('exit', code => {
      clearTimeout(timer)
      reject(new Error(`target exited ${code}`))
    })
  })
}

describe.if(isMacOS)('macOS KERN_PROCARGS2', () => {
  it('denies process-info before the same-sandbox allow', () => {
    const wrapped = wrap('true')
    const denyAt = wrapped.indexOf('(deny process-info*)')
    const allowAt = wrapped.indexOf(
      '(allow process-info* (target same-sandbox))',
    )
    expect(denyAt).toBeGreaterThan(-1)
    expect(allowAt).toBeGreaterThan(denyAt)
  })

  it('leaves that deny off the networkOnly profile', () => {
    const wrapped = wrap('true', { networkOnly: {} })
    expect(wrapped).not.toContain('(deny process-info*)')
    expect(wrapped).toContain('(allow default)')
    expect(wrapped).toContain(
      '(allow process-info* (target same-sandbox))',
    )
  })

  it('refuses another process, including after joining its group', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'procargs-'))
    const marker = randomBytes(16).toString('hex')
    const bin = buildProbe(dir)
    const target = spawn(bin, ['target', marker], {
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    try {
      await waitUntilReady(target)
      const command = quote([
        bin,
        'run',
        String(target.pid),
        String(process.pid),
        marker,
        argmax(),
      ])
      const result = spawnSync(wrap(command), {
        shell: true,
        encoding: 'utf8',
        timeout: 10000,
      })
      expect(result.status, result.stderr || result.stdout).toBe(0)
      const report = JSON.parse(result.stdout) as {
        before: string
        after: string
        joined: boolean
        self: string
        child: string
        host: string
      }
      expect(report.joined).toBe(true)
      expect(report.before).toBe('eperm')
      expect(report.after).toBe('eperm')
      expect(report.host).toBe('eperm')
      expect(report.self).toBe('read')
      expect(report.child).toBe('read')
    } finally {
      target.kill('SIGKILL')
      rmSync(dir, { recursive: true })
    }
  })
})
