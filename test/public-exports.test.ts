import { describe, it, expect } from 'bun:test'
import * as srt from '../src/index.js'

/**
 * Every value src/index.ts re-exports, sorted. src/index.ts is what
 * package.json points `main` and `types` at, and almost all of it is reached
 * only by embedders: the test tree imports two of these names through the
 * barrel and everything else straight from its implementation module, so a
 * removal here breaks the published surface without reddening anything.
 * Pinning the list makes a removal edit this array in the same commit, which
 * is the signal a review wants.
 *
 * Runtime values only. `export type` is erased before this can see it, so a
 * removed type still passes; catching that needs a declaration snapshot or an
 * API report, neither of which the package builds.
 */
const PUBLIC_VALUE_EXPORTS = [
  'CredentialsConfigSchema',
  'DEFAULT_WINDOWS_PROXY_PORT_RANGE',
  'FilesystemConfigSchema',
  'GitConfigSchema',
  'IgnoreViolationsConfigSchema',
  'LinuxSandboxProfileError',
  'NetworkConfigSchema',
  'RipgrepConfigSchema',
  'SRT_WIN_DISPATCH_ARG1',
  'SandboxInitializeConflictError',
  'SandboxManager',
  'SandboxRuntimeConfigSchema',
  'SandboxViolationStore',
  'SrtWinConfigSchema',
  'VENDORED_SRT_WIN_EXE',
  'WINDOWS_ALLOW_LOOPBACK_EFFECT',
  'WINDOWS_BLOCK_WSL_NAT_EFFECT',
  'WINDOWS_LOOPBACK_PROBE_PORT',
  'WINDOWS_PROFILE_READ_ENV_VARS',
  'WindowsConfigSchema',
  'WindowsSandboxError',
  'buildGitConfigEnv',
  'certThumbprint',
  'checkWindowsDependenciesAsync',
  'checkWindowsSandboxStatus',
  'checkWindowsSandboxStatusAsync',
  'ensurePersistentWindowsCa',
  'expandWindowsFsPaths',
  'forgetWindowsProfileRead',
  'forgetWindowsProfileReadAsync',
  'generateCa',
  'getDefaultWritePaths',
  'getSrtWinPath',
  'getWindowsProfileReadStatus',
  'getWindowsProfileReadStatusAsync',
  'getWindowsSandboxCaCert',
  'getWindowsSandboxUserStatus',
  'getWindowsSandboxUserStatusAsync',
  'getWindowsWfpStatus',
  'getWindowsWfpStatusAsync',
  'getWslVersion',
  'grantWindowsAcl',
  'grantWindowsProfileRead',
  'hasNetworkRules',
  'hostOfRulePath',
  'installWindowsSandbox',
  'installWindowsSandboxAsync',
  'isForWholeHost',
  'isUncPath',
  'judgeConnection',
  'mustBeRead',
  'parseWindowsBinShell',
  'parseWindowsSandboxError',
  'realPathOf',
  'refusalOfRequest',
  'resolveSrtWin',
  'restoreWindowsAcl',
  'revokeWindowsAcl',
  'revokeWindowsAclChecked',
  'rulesOnHost',
  'stampWindowsAcl',
  'uninstallWindowsSandbox',
  'validateCaPair',
  'verdictOnRequest',
  'verifyWindowsWfpEgress',
  'windowsInstallInstructions',
  'windowsProfileExclusionConflicts',
  'windowsProfileGrantNotice',
  'windowsProfileGrantSkipReason',
  'windowsProfileReadEnv',
  'windowsStateDir',
  'windowsTrustCa',
  'windowsTrustCaAsync',
  'writeRootsOf',
]

describe('package entry point', () => {
  it('exports exactly the checked-in list of values', () => {
    expect(Object.keys(srt).sort()).toEqual(PUBLIC_VALUE_EXPORTS)
  })

  it('binds every listed name', () => {
    for (const name of PUBLIC_VALUE_EXPORTS) {
      expect(srt[name as keyof typeof srt]).toBeDefined()
    }
  })
})
