import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { wrapCommandWithSandboxMacOS } from '../../src/sandbox/macos-sandbox-utils.js'
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'
import type { FsReadRestrictionConfig } from '../../src/sandbox/sandbox-schemas.js'
import { loadConfigFromString } from '../../src/utils/config-loader.js'
import { quote } from '../../src/utils/shell-quote.js'
import { isMacOS, isWindows } from '../helpers/platform.js'

const settings = (flag: unknown) =>
  JSON.stringify({
    network: { allowedDomains: [], deniedDomains: [] },
    filesystem: {
      denyRead: ['/private/blocked'],
      allowWrite: [],
      denyWrite: [],
      denyExecOnReadDeny: flag,
    },
  })

it('parses the opt-in from JSON and rejects string booleans', () => {
  expect(
    loadConfigFromString(settings(true))?.filesystem.denyExecOnReadDeny,
  ).toBe(true)
  expect(
    loadConfigFromString(settings(false))?.filesystem.denyExecOnReadDeny,
  ).toBe(false)
  expect(loadConfigFromString(settings('false'))).toBeNull()
})

function wrap(readConfig: FsReadRestrictionConfig, command = 'true') {
  return wrapCommandWithSandboxMacOS({
    command,
    binShell: '/bin/bash',
    needsNetworkRestriction: false,
    readConfig,
    writeConfig: { allowOnly: [], denyWithinAllow: [] },
  })
}

const operations = 'file-read* process-exec file-map-executable'

describe.if(!isWindows)('macOS read and execution rules (#844)', () => {
  const policy = {
    denyOnly: ['/data', '/data/public/private'],
    allowWithinDeny: ['/data/public'],
  }

  it('keeps the default profile and adds no grants without a deny', () => {
    expect(wrap(policy)).toBe(wrap({ ...policy, denyExecOnReadDeny: false }))
    expect(wrap(policy)).not.toContain(operations)
    const noDenies = { ...policy, denyOnly: [] }
    expect(wrap(noDenies)).toBe(wrap({ ...noDenies, denyExecOnReadDeny: true }))
  })

  it('uses one set of filters for the deny, exception and nested deny', () => {
    const profile = wrap({ ...policy, denyExecOnReadDeny: true })
    const parts = profile.split(operations)
    expect(parts.length - 1).toBe(3)
    expect(parts.join('file-read*')).toBe(wrap(policy))
  })
})

describe.if(isMacOS)('macOS execution of read-denied files', () => {
  let root: string
  let allowed: string
  let tool: string
  let library: string

  beforeAll(() => {
    root = mkdtempSync(join(realpathSync(tmpdir()), 'srt-exec-'))
    allowed = join(root, 'allowed')
    mkdirSync(allowed)
    tool = join(allowed, 'fixture')
    library = join(allowed, 'fixture.dylib')
    // macOS can kill a relocated system binary even outside the sandbox.
    // Build a tiny executable with an observable success marker instead.
    execFileSync('/usr/bin/clang', ['-x', 'c', '-', '-o', tool], {
      input: `
        #include <dlfcn.h>
        #include <stdio.h>
        int main(int argc, char **argv) {
          if (argc > 1 && !dlopen(argv[1], RTLD_NOW)) {
            fprintf(stderr, "%s", dlerror());
            return 42;
          }
          puts("ran");
        }
      `,
    })
    execFileSync(
      '/usr/bin/clang',
      ['-dynamiclib', '-x', 'c', '-', '-o', library],
      {
        input: 'int fixture(void) { return 1; }',
      },
    )
    symlinkSync(tool, join(root, 'alias'))
  })

  afterAll(() => {
    rmSync(root, { recursive: true, force: true })
  })

  function run(
    readConfig: FsReadRestrictionConfig,
    binary = tool,
    ...args: string[]
  ) {
    const result = spawnSync(wrap(readConfig, quote([binary, ...args])), {
      shell: true,
      encoding: 'utf8',
      timeout: 10_000,
    })
    expect(result.error).toBeUndefined()
    expect(result.signal).toBeNull()
    return result
  }

  it('blocks the named file and its alias only when opted in', () => {
    const policy = { denyOnly: [tool] }
    expect(run(policy, '/bin/cat', tool).status).toBe(1)
    expect(run(policy).stdout).toBe('ran\n')
    expect(run(policy, join(root, 'alias')).stdout).toBe('ran\n')
    const strict = { ...policy, denyExecOnReadDeny: true }
    expect(run(strict, '/bin/cat', tool).status).toBe(1)
    expect(run(strict).status).toBe(126)
    expect(run(strict, join(root, 'alias')).status).toBe(126)
  })

  it('applies the same policy to a child launched by another program', () => {
    const policy = { denyOnly: [tool] }
    const runChild = (denyExecOnReadDeny: boolean) =>
      run({ ...policy, denyExecOnReadDeny }, '/usr/bin/env', tool)
    expect(runChild(false).stdout).toBe('ran\n')
    expect(runChild(true).status).toBe(126)
  })

  it('honors a directory exception and more specific literal and glob denies', () => {
    const blocked = { denyOnly: [root], denyExecOnReadDeny: true }
    expect(run(blocked).status).toBe(126)
    const permitted = { ...blocked, allowWithinDeny: [allowed] }
    expect(run(permitted).stdout).toBe('ran\n')
    for (const path of [tool, join(allowed, 'fix*')]) {
      expect(run({ ...permitted, denyOnly: [root, path] }).status).toBe(126)
    }
  })

  it('loads the test library through a read exception and blocks a nested library deny', () => {
    const config = {
      denyOnly: [root],
      allowWithinDeny: [allowed],
      denyExecOnReadDeny: true,
    }
    expect(run(config, tool, library).stdout).toBe('ran\n')
    const denied = { ...config, denyOnly: [root, library] }
    expect(run(denied, tool, library).status).toBe(42)
  })

  it('preserves a credential deny even if the caller re-allows the same path', () => {
    const policy = {
      denyOnly: [tool],
      allowWithinDeny: [tool],
      denyExecOnReadDeny: true,
    }
    expect(run(policy).stdout).toBe('ran\n')
    expect(run({ ...policy, credentialDenyOnly: [tool] }).status).toBe(126)
  })

  it('propagates the session flag and respects a per-command override and disabled filesystem', async () => {
    const config = loadConfigFromString(settings(true))!
    await SandboxManager.reset()
    try {
      await SandboxManager.initialize(config)
      expect(SandboxManager.getFsReadConfig().denyExecOnReadDeny).toBe(true)
      expect(await SandboxManager.wrapWithSandbox('true')).toContain(operations)
      const overrides = { denyRead: [tool], allowWrite: [], denyWrite: [] }
      const profile = (options: Partial<typeof config.filesystem>) =>
        SandboxManager.wrapWithSandbox('true', undefined, {
          filesystem: { ...overrides, ...options },
        })
      expect(await profile({})).toContain(operations)
      expect(await profile({ denyExecOnReadDeny: false })).not.toContain(
        operations,
      )
      expect(await profile({ disabled: true })).not.toContain(operations)
    } finally {
      await SandboxManager.reset()
    }
  })
})
