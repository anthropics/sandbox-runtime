// Library exports
export {
  SandboxManager,
  SandboxInitializeConflictError,
  WindowsAclReleaseError,
} from './sandbox/sandbox-manager.js'
export type { WindowsProfileReadWarning } from './sandbox/sandbox-manager.js'
export type {
  WrapWithSandboxOptions,
  SandboxInitializeOptions,
} from './sandbox/sandbox-manager.js'
export { SandboxViolationStore } from './sandbox/sandbox-violation-store.js'

// Configuration types and schemas
export type {
  SandboxRuntimeConfig,
  NetworkConfig,
  FilesystemConfig,
  FilesystemPathEntry,
  CredentialsConfig,
  CredentialFileConfig,
  CredentialEnvVarConfig,
  CredentialMode,
  IgnoreViolationsConfig,
} from './sandbox/sandbox-config.js'

export {
  SandboxRuntimeConfigSchema,
  NetworkConfigSchema,
  FilesystemConfigSchema,
  CredentialsConfigSchema,
  IgnoreViolationsConfigSchema,
  RipgrepConfigSchema,
} from './sandbox/sandbox-config.js'

// Schema types and utilities
export type {
  SandboxAskCallback,
  FsReadRestrictionConfig,
  FsWriteRestrictionConfig,
  CredentialRestrictionConfig,
  NetworkRestrictionConfig,
  NetworkHostPattern,
} from './sandbox/sandbox-schemas.js'

// Per-request filter
export type {
  FilterRequestCallback,
  RequestDecision,
  RequestInfo,
  MutateForwardedHeaders,
} from './sandbox/request-filter.js'

// Network rules on requests
export {
  hasNetworkRules,
  hostOfRulePath,
  isForWholeHost,
  judgeConnection,
  mustBeRead,
  refusalOfRequest,
  rulesOnHost,
  verdictOnRequest,
  type HostRule,
  type HostRules,
  type NetworkGrant,
  type NetworkRestriction,
  type NetworkRuleLists,
  type NetworkRules,
  type RuleCallbacks,
  type RuleQuestion,
  type RuleVerdict,
} from './sandbox/network-rules.js'

// Platform-specific utilities
export type { SandboxViolationEvent } from './sandbox/macos-sandbox-utils.js'
export {
  type SandboxDependencyCheck,
  LinuxSandboxProfileError,
  type LinuxSandboxProfileErrorCode,
} from './sandbox/linux-sandbox-utils.js'

// Windows install/status API
export {
  WindowsSandboxError,
  getSrtWinPath,
  resolveSrtWin,
  VENDORED_SRT_WIN_EXE,
  checkWindowsSandboxStatus,
  checkWindowsSandboxStatusAsync,
  getWindowsWfpStatus,
  getWindowsWfpStatusAsync,
  verifyWindowsWfpEgress,
  getWindowsSandboxUserStatus,
  getWindowsSandboxUserStatusAsync,
  getWindowsSandboxCaCert,
  windowsTrustCa,
  windowsTrustCaAsync,
  ensurePersistentWindowsCa,
  windowsStateDir,
  installWindowsSandbox,
  installWindowsSandboxAsync,
  checkWindowsDependenciesAsync,
  uninstallWindowsSandbox,
  windowsInstallInstructions,
  stampWindowsAcl,
  restoreWindowsAcl,
  grantWindowsAcl,
  revokeWindowsAcl,
  revokeWindowsAclChecked,
  grantWindowsProfileRead,
  forgetWindowsProfileRead,
  forgetWindowsProfileReadAsync,
  getWindowsProfileReadStatus,
  getWindowsProfileReadStatusAsync,
  windowsProfileReadEnv,
  windowsProfileExclusionConflicts,
  windowsProfileGrantSkipReason,
  windowsProfileGrantNotice,
  WINDOWS_PROFILE_READ_ENV_VARS,
  expandWindowsFsPaths,
  buildGitConfigEnv,
  parseWindowsBinShell,
  parseWindowsSandboxError,
  isUncPath,
  DEFAULT_WINDOWS_PROXY_PORT_RANGE,
  WINDOWS_ALLOW_LOOPBACK_EFFECT,
  WINDOWS_LOOPBACK_PROBE_PORT,
  SRT_WIN_DISPATCH_ARG1,
} from './sandbox/windows-sandbox-utils.js'
export type {
  WindowsSandboxErrorCode,
  WindowsSandboxStatus,
  WindowsBinShell,
  MappedDriveCwdError,
  SeclogonDisabledError,
  WindowsSeclogonState,
  WindowsInstallOptions,
  WindowsInstallResult,
  WindowsWfpStatus,
  WindowsAclStampOptions,
  WindowsAclGrantOptions,
  WindowsAclAceOutcome,
  WindowsWfpProbeOutcome,
  WindowsWfpResidual,
  WindowsAclRevokeResult,
  WindowsAclRecoveryReport,
  WindowsProfileGrantState,
  WindowsProfileGrantStatus,
  WindowsProfileGrantPath,
  WindowsProfileGrantOptions,
  WindowsProfileForgetResult,
  WindowsProfileGrantResult,
  WindowsProfileGrantItem,
  WindowsInstallProfileGrant,
  WindowsProfileExclusionConflict,
  WindowsWfpStatusResult,
  WindowsWfpVerifyResult,
  WindowsSandboxUserStatus,
  WindowsPersistentCa,
  SrtWinSpawn,
} from './sandbox/windows-sandbox-utils.js'

// Windows MXC BaseContainer backend, named by `windows.backend`:
// commands start through SandboxManager.spawnSandboxed().
export type {
  MxcProbeOutput,
  MxcProcessHandle,
  MxcRequest,
  MxcSdk,
  MxcUiCapabilities,
  WindowsBackendSelection,
} from './sandbox/mxc-sandbox-utils.js'
export type {
  CheckDependenciesOptions,
  SandboxedProcess,
  SpawnSandboxedOptions,
} from './sandbox/sandbox-manager.js'

// TLS-termination CA generation/validation (mitm-ca.ts). Embedders that
// manage CA persistence themselves (rather than relying on the Windows
// persistent-CA default) use these to generate and validate a pair.
export {
  generateCa,
  validateCaPair,
  certThumbprint,
} from './sandbox/mitm-ca.js'
export type { GeneratedCa, CaPairValidation } from './sandbox/mitm-ca.js'
export type {
  WindowsConfig,
  SrtWinConfig,
  GitConfig,
} from './sandbox/sandbox-config.js'
export {
  WindowsConfigSchema,
  SrtWinConfigSchema,
  GitConfigSchema,
} from './sandbox/sandbox-config.js'

// Utility functions
export { getDefaultWritePaths } from './sandbox/sandbox-utils.js'
export { writeRootsOf } from './sandbox/path-entries.js'
// Where the library takes a path to be: for a caller that judges paths itself.
export { realPathOf } from './utils/real-path.js'

// Platform utilities
export { getWslVersion } from './utils/platform.js'
export type { Platform } from './utils/platform.js'
