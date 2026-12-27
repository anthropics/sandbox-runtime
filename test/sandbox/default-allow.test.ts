import { afterEach, beforeEach, describe, expect, it } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { SandboxRuntimeConfigSchema } from '../../src/sandbox/sandbox-config.js'
import type { SandboxRuntimeConfig } from '../../src/sandbox/sandbox-config.js'
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'
import { isLinux, isMacOS } from '../helpers/platform.js'

const lists = { denyRead: [], allowWrite: [], denyWrite: [] }
const network = { allowedDomains: [], deniedDomains: [] }

describe('the default keys', () => {
  it('leave a config without them as it is', () => {
    const config = { network, filesystem: { ...lists, disabled: true } }
    expect(SandboxRuntimeConfigSchema.parse({ ...config, git: {} })).toEqual({
      ...config,
      git: { safeDirectories: [] },
    })
  })

  it.each([
    [{ default: 'deny' }, true],
    [{ default: 'allow' }, false],
    [{ default: 'allow', network: { ...network, default: 'deny' } }, isMacOS],
    [{ network: { ...network, default: 'allow' } }, false],
    [{ default: 'yes' }, false],
  ])('take %j: %p', (keys, valid) => {
    expect(
      SandboxRuntimeConfigSchema.safeParse({
        network,
        filesystem: lists,
        ...keys,
      }).success,
    ).toBe(valid)
  })
})

describe.if(isLinux || isMacOS)('writes', () => {
  let folder: string
  beforeEach(() => {
    folder = realpathSync(mkdtempSync(join(tmpdir(), 'default-')))
    writeFileSync(join(folder, 'kept'), 'secret')
  })
  afterEach(async () => {
    await SandboxManager.reset()
    rmSync(folder, { recursive: true })
  })

  async function run(
    command: string,
    config: Partial<SandboxRuntimeConfig>,
    perCall?: Partial<SandboxRuntimeConfig>,
  ): Promise<string> {
    await SandboxManager.initialize({ network, filesystem: lists, ...config })
    const wrapped = await SandboxManager.wrapWithSandbox(
      command,
      undefined,
      perCall,
    )
    return spawnSync(wrapped, { shell: true, encoding: 'utf8' }).stdout
  }

  const networkOnly = {
    default: 'allow',
    network: { ...network, default: 'deny' },
  } as const
  it.each<
    [boolean, Partial<SandboxRuntimeConfig>, Partial<SandboxRuntimeConfig>]
  >([
    [false, {}, {}],
    [true, { filesystem: { ...lists, default: 'allow' } }, {}],
    [
      false,
      { filesystem: { ...lists, default: 'allow', disabled: false } },
      {},
    ],
    [
      false,
      { filesystem: { ...lists, default: 'allow' } },
      { filesystem: lists },
    ],
    [isMacOS, networkOnly, {}],
    [false, { ...networkOnly, filesystem: { ...lists, default: 'deny' } }, {}],
    [false, { default: 'allow' }, {}],
  ])('are open (%p) under %j, per call %j', async (open, config, perCall) => {
    await run(`touch ${folder}/new`, config, perCall)
    expect(existsSync(join(folder, 'new'))).toBe(open)
  })

  it('keep to the deny lists under "allow"', async () => {
    const kept = [join(folder, 'kept')]
    const stdout = await run(
      `cat ${kept}; rm -f ${kept}; touch ${folder}/new; echo ran`,
      {
        filesystem: {
          ...lists,
          default: 'allow',
          denyRead: kept,
          denyWrite: kept,
        },
      },
    )
    expect(stdout).toBe('ran\n')
    expect(existsSync(join(folder, 'kept'))).toBe(true)
    expect(existsSync(join(folder, 'new'))).toBe(true)
  })
})
