// Filesystem restriction configs (internal structures built from permission rules)

/**
 * Read restriction config using a "deny then allow-back" pattern.
 *
 * Semantics:
 * - `undefined` = no restrictions (allow all reads)
 * - `{denyOnly: []}` = no restrictions (empty deny list = allow all reads)
 * - `{denyOnly: [...paths]}` = deny reads from these paths, allow all others
 * - `{denyOnly: [...paths], allowWithinDeny: [...paths]}` = deny reads from
 *   denyOnly paths, but re-allow reads within allowWithinDeny paths.
 *   Most-specific entry wins: an allowWithinDeny path re-opens the denied
 *   region it sits inside, while a denyOnly entry that is itself more
 *   specific than the allow it lands in — a literal nested under an
 *   allowed directory, or a glob such as `**\/.env` matching files inside
 *   one — stays denied.
 *
 * This is maximally permissive by default - only explicitly denied paths are blocked.
 *
 * A `literal…` list holds MORE entries for the list it is named after: the
 * paths the caller marked `{ path, literal: true }`, names that no backend
 * expands or compiles. The key is absent when there are none. Whatever reads
 * `denyOnly` to learn what is denied has to read `literalDenyOnly` too.
 */
export interface FsReadRestrictionConfig {
  denyOnly: string[]
  allowWithinDeny?: string[]
  literalDenyOnly?: string[]
  literalAllowWithinDeny?: string[]
  /**
   * The `denyOnly` entries that come from `credentials.files`. Their only
   * exceptions are the `ownAllowWithinDeny` paths. Absent when there are none.
   */
  credentialDenyOnly?: string[]
  /**
   * The `allowWithinDeny` entries the library adds for files of its own that
   * a command is pointed at. Absent when there are none.
   */
  ownAllowWithinDeny?: string[]
  /**
   * The `denyOnly` entries that stand for a directory a glob expansion could
   * not list. Nothing is bound back beneath one — neither an
   * `allowWithinDeny` path nor an allowed write path — because what the
   * pattern matches under such a path was never found and would come back
   * unmasked. Linux only: the other backends match globs natively.
   */
  unlistableDenyDirs?: string[]
}

/**
 * Write restriction config using an "allow-only" pattern.
 *
 * Semantics:
 * - `undefined` = no restrictions (allow all writes)
 * - `{allowOnly: [], denyWithinAllow: []}` = maximally restrictive (deny ALL writes)
 * - `{allowOnly: [...paths], denyWithinAllow: [...]}` = allow writes only to these paths,
 *   with exceptions for denyWithinAllow
 *
 * This is maximally restrictive by default - only explicitly allowed paths are writable.
 * Note: Empty `allowOnly` means NO paths are writable (unlike read's empty denyOnly).
 *
 * A `literal…` list holds MORE entries for the list it is named after, as in
 * {@link FsReadRestrictionConfig}: what the command may write is `allowOnly`
 * and `literalAllowOnly` together.
 */
export interface FsWriteRestrictionConfig {
  allowOnly: string[]
  literalAllowOnly?: string[]
  denyWithinAllow: string[]
  literalDenyWithinAllow?: string[]
  /** `allowOnly` is the root, and only the caller's own denies apply. */
  allowByDefault?: true
}

/**
 * Credential restriction config (internal structure built from the
 * `credentials` config section).
 *
 * - `denyReadPaths`: paths to merge into the read-deny set
 *   (FsReadRestrictionConfig.denyOnly), unioned with caller-supplied denyRead.
 * - `unsetEnvVars`: environment variable names to unset inside the sandbox.
 * - `setEnvVars`: environment variables to set inside the sandbox to a
 *   sentinel value (overrides the inherited real value).
 * - `maskedFileBinds`: (realPath → fakePath) pairs for whole-file masking;
 *   the platform layer binds fakePath over realPath read-only so the
 *   sandbox reads a sentinel instead of the real bytes (Linux only —
 *   macOS and Windows degrade these to read denies).
 * - `maskedFileStoreDir`: host directory holding the fake files. The
 *   Linux layer ro-binds it over itself so the sandbox cannot tamper
 *   with the bind sources regardless of allowWrite.
 * - `degradeToDenyPaths`: the subset of `denyReadPaths` that the library
 *   resolved itself — a masked file whose extract pattern matched nothing
 *   under `onExtractNoMatch: "deny"`. Each names one file that was opened,
 *   so backends must apply it literally rather than as a pattern.
 */
export interface CredentialRestrictionConfig {
  denyReadPaths: string[]
  unsetEnvVars: string[]
  setEnvVars: Record<string, string>
  maskedFileBinds: Array<{ realPath: string; fakePath: string }>
  maskedFileStoreDir: string | undefined
  degradeToDenyPaths: string[]
}

/**
 * Network restriction config (internal structure built from permission rules).
 *
 * This uses an "allow-only" pattern (like write restrictions):
 * - `allowedHosts` = hosts that are explicitly allowed
 * - `deniedHosts` = hosts that are explicitly denied (checked first, before allowedHosts)
 *
 * Semantics:
 * - `undefined` allowedHosts = no allowlist configured
 * - `{allowedHosts: [], deniedHosts: []}` = allowlist configured with zero entries
 * - `{allowedHosts: [...], deniedHosts: [...]}` = apply allow/deny rules
 *
 * Note: Empty `allowedHosts` means no host matches an allow rule (unlike
 * read's empty denyOnly). Whether an unmatched host is denied outright
 * depends on what else may decide it: deniedHosts are checked first and deny
 * unconditionally; a host matching neither list is denied under
 * `network.strictAllowlist`, else allowed by a matching per-command list
 * (`SandboxManager.registerCommandNetworkLists`), else falls through to the
 * registered SandboxAskCallback when one exists, and is denied when
 * no callback is registered. Hosts needing a hard block-all regardless of
 * callback behavior should use a `deniedHosts` wildcard.
 *
 * Entries are the raw config patterns and may carry an optional `:port`
 * suffix (`api.example.com:443`, `*:22`) meaning "this rule applies only
 * to that destination port". Consumers matching hosts themselves should
 * parse the suffix (see `splitDomainPatternPort`) rather than compare the
 * whole string; a deny-all check must accept `*:<port>` as well as `*`.
 */
export interface NetworkRestrictionConfig {
  allowedHosts?: string[]
  deniedHosts?: string[]
}

export type NetworkHostPattern = {
  host: string
  port: number | undefined
}

/**
 * Asked about a host that no configured rule and no per-command allow list
 * decided (never asked under `network.strictAllowlist`). Only `true` allows.
 * `{ allow: false, reason }` denies with that reason, which the violation
 * line reports, and which the sandboxed client reads as the status phrase of
 * the 403 that answers its CONNECT. `false` and every other answer, truthy
 * or not, deny with the generic reason "user denied": a `reason` on an
 * object that does not say `allow: false` is not reported.
 *
 * The reason is sanitized like the rest of a violation line (runs of control
 * or invisible characters become one space, `<` and `>` are removed, the
 * ends are trimmed) and cut to 500 UTF-16 code units, so write it as one
 * line of plain text. With nothing left, "user denied" is reported.
 *
 * Check `SandboxManager.askCallbackDenyReason` before returning an object:
 * a release without it reads any truthy answer as an allow.
 */
export type SandboxAskCallback = (
  params: NetworkHostPattern,
  context?: SandboxAskContext,
) => Promise<boolean | { allow: false; reason: string }>

/**
 * Which invocation opened the connection a SandboxAskCallback is asked about.
 * The library always passes it; the parameter is optional only so a callback
 * invoked directly by existing code still type-checks.
 *
 * `attributionKey` is the key the proxy username carries, decoded: the
 * `commandId` given to `wrapWithSandbox` (or the command text when none was
 * given), cut to its first 100 characters, the same key a proxy denial is
 * recorded under in the violation store and that
 * `registerCommandNetworkLists` is looked up by. It is `undefined` when the
 * connection named no key (the bare `srt` username).
 *
 * The sandboxed process chooses which username it presents, so the key is a
 * label, not a credential. Compare it with ids you minted at random (at least
 * 128 bits, as `registerCommandNetworkLists` requires) and treat any other
 * value as unattributed. It is passed whether or not this process wrapped a
 * command under it.
 */
export type SandboxAskContext = {
  attributionKey: string | undefined
}
