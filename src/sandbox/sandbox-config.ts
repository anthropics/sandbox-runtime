/**
 * Configuration for Sandbox Runtime
 * This is the main configuration interface that consumers pass to SandboxManager.initialize()
 */

import type {
  NetworkGrant,
  NetworkRestriction,
  RuleCallbacks,
} from './network-rules.js'
import type { FilterRequestCallback } from './request-filter.js'

import { isAbsolute, posix as posixPath, win32 as win32Path } from 'node:path'
// The 'zod/v3' subpath, not bare 'zod': it exists from zod 3.25 on and is the
// v3 API under both zod 3.25+ and zod 4. Where a consumer's dependency tree
// resolves this package's zod to version 4, the bare import would hand these
// schemas the v4 API they are not written against.
import { z } from 'zod/v3'
import {
  ALLOWED_DOMAIN_ENTRY_MESSAGE,
  DOMAIN_PATTERN_MESSAGE,
  hasValidIpv6Bracketing,
  isInjectHostCoveredByAllowedDomains,
  isValidAllowedDomainEntry,
  isValidDomainPattern,
  splitDomainPatternPort,
  stripDomainPatternPort,
} from './domain-pattern.js'
import { parseAddressRange } from './address.js'
import { containsGlobCharsForPlatform } from './sandbox-utils.js'
import { getPlatform } from '../utils/platform.js'

/**
 * Schema for domain patterns (e.g., "example.com", "*.npmjs.org")
 * Validates that domain patterns are safe and don't include overly broad wildcards
 */
const domainPatternSchema = z
  .string()
  .refine(isValidDomainPattern, { message: DOMAIN_PATTERN_MESSAGE })

/**
 * Domain pattern with an optional `:port` suffix (e.g., "example.com:443",
 * "*.npmjs.org:8443"). Used for allowedDomains / deniedDomains, where the
 * proxy knows the destination port; an entry without a port matches any port.
 * The check and its message live in domain-pattern.ts, which says why.
 */
const domainPortPatternSchema = z
  .string()
  .refine(isValidAllowedDomainEntry, { message: ALLOWED_DOMAIN_ENTRY_MESSAGE })

/**
 * deniedDomains entry: a domainPortPattern, or a bare "*" / "*:port"
 * (deny-all, optionally per-port).
 */
const deniedDomainPatternSchema = z.string().refine(
  val => {
    if (!hasValidIpv6Bracketing(val)) return false
    const { hostPattern } = splitDomainPatternPort(val)
    return hostPattern === '*' || isValidDomainPattern(hostPattern)
  },
  {
    message:
      DOMAIN_PATTERN_MESSAGE +
      ' In deniedDomains a bare "*" (deny-all) is also accepted, and an optional ":port" suffix (1-65535) restricts the entry to that port.',
  },
)

/** IP literal or CIDR range (`10.0.0.0/8`, `fc00::/7`, `169.254.169.254`). */
const addressRangeSchema = z
  .string()
  .refine(v => parseAddressRange(v) !== undefined, {
    message:
      'Invalid IP address or CIDR range. Use an IPv4/IPv6 literal or CIDR, e.g. "10.0.0.0/8", "192.168.1.10", "fc00::/7" (IPv6 unbracketed).',
  })

/** What happens to whatever no list names. */
const defaultSchema = z.enum(['deny', 'allow'])

/**
 * Schema for filesystem paths
 */
const filesystemPathSchema = z.string().min(1, 'Path cannot be empty')

/**
 * An entry of `denyRead`, `allowRead`, `allowWrite` or `denyWrite`: a
 * spelling, which is a pattern when it reads as one, or a path marked
 * `literal: true`, which never is. An object without the mark, or with a
 * key this does not know, is refused rather than read either way.
 */
const filesystemPathEntrySchema = z.union(
  [
    filesystemPathSchema,
    z.object({ path: filesystemPathSchema, literal: z.literal(true) }).strict(),
  ],
  {
    errorMap: (issue, ctx) =>
      issue.code === z.ZodIssueCode.invalid_union
        ? {
            message:
              'Expected a path, or { "path": "<path>", "literal": true }',
          }
        : { message: ctx.defaultError },
  },
)

/**
 * Schema for an absolute path to an external binary.
 * Relative paths are rejected to prevent PATH/CWD-based hijacking — these
 * overrides are intended for admin-managed installs at fixed locations.
 */
const binaryPathSchema = z
  .string()
  .min(1, 'Path cannot be empty')
  .refine(val => isAbsolute(val), {
    message: 'Binary path must be absolute',
  })

/**
 * Schema for MITM proxy configuration
 * Allows routing specific domains through an upstream MITM proxy via Unix socket
 */
const MitmProxyConfigSchema = z.object({
  socketPath: z.string().min(1).describe('Unix socket path to the MITM proxy'),
  domains: z
    .array(domainPatternSchema)
    .min(1)
    .describe(
      'Domains to route through the MITM proxy (e.g., ["api.example.com", "*.internal.org"])',
    ),
})

/**
 * Schema for upstream/parent HTTP proxy configuration.
 * Used when SRT itself runs behind a corporate proxy and cannot make direct
 * outbound connections.
 */
const ParentProxyConfigSchema = z.object({
  http: z
    .string()
    .url()
    .optional()
    .describe('Upstream proxy URL for plain HTTP traffic'),
  https: z
    .string()
    .url()
    .optional()
    .describe(
      'Upstream proxy URL for HTTPS/CONNECT traffic (falls back to http if unset)',
    ),
  noProxy: z
    .string()
    .optional()
    .describe(
      'Comma-separated NO_PROXY list (hostname suffixes and CIDR ranges). ' +
        'Matching destinations connect directly instead of via the parent proxy.',
    ),
})

/**
 * Schema for the access mode of a declared credential source.
 *
 * - `deny` — the sandboxed process cannot read the file / does not see the
 *   environment variable.
 * - `mask` — the sandboxed process sees a per-session sentinel value; the
 *   host proxy substitutes sentinel→real on egress to `injectHosts`.
 *   For files this is whole-file masking (Linux only; degrades to `deny`
 *   on macOS and Windows — see {@link CredentialFileConfigSchema}).
 */
const credentialModeSchema = z.enum(['deny', 'mask'])

/**
 * Schema for an environment variable name. Restricted to POSIX identifiers so
 * the name can never be parsed as a flag by `env -u` (macOS) or bwrap
 * `--unsetenv` (Linux).
 */
const envVarNameSchema = z
  .string()
  .regex(
    /^[A-Za-z_][A-Za-z0-9_]*$/,
    'Environment variable name must start with a letter or underscore and contain only letters, digits, and underscores',
  )

/**
 * Schema for the optional structured-extraction regex on a masked file.
 *
 * Validates that the string compiles as a JavaScript RegExp and declares at
 * least one capturing group — capture group 1 is the contract for "the
 * credential value to mask". A pattern with zero groups would silently mask
 * nothing useful, so it is rejected at config time rather than at runtime.
 *
 * Group count is determined by appending `|` (alternation with empty) and
 * matching the empty string: the result array length is `1 + groupCount`,
 * which counts capturing groups (including named ones) and ignores
 * non-capturing `(?:…)`.
 */
const extractPatternSchema = z.string().superRefine((val, ctx) => {
  let re: RegExp
  try {
    re = new RegExp(val)
  } catch (err) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: `extract is not a valid regular expression: ${(err as Error).message}`,
    })
    return
  }
  const groupCount = new RegExp(re.source + '|').exec('')!.length - 1
  if (groupCount < 1) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message:
        'extract must contain at least one capturing group — group 1 is ' +
        'the credential value to mask (e.g. "token:\\s*(\\S+)").',
    })
  }
})

/**
 * Schema for a single credential file/directory entry.
 *
 * `mode: "mask"` without `extract` is **whole-file** masking: the entire
 * file content is replaced inside the sandbox with one sentinel string,
 * and the proxy substitutes that sentinel back to the real bytes on egress.
 * This works for files whose content *is* the credential (a token file, a
 * single-line secret).
 *
 * `mode: "mask"` with `extract` is **structured** masking: the regex is
 * applied globally to the real file, capture group 1 of each match is a
 * credential value, and only those captured spans are replaced with
 * sentinels — the rest of the file is preserved byte-for-byte. This lets a
 * tool that parses the file (`.netrc`, JSON/YAML configs) still succeed
 * inside the sandbox while the credential values are protected. If the
 * pattern matches nothing, behaviour is governed by `onExtractNoMatch`
 * (default `"warn"` — the file is left readable as-is and a stderr
 * warning is emitted).
 *
 * `mode: "mask"` with `decode: "jwt"` extends structured masking into
 * encoded values: where `extract` opens plain text to mask a span inside
 * it, `decode` opens the encoding so masking can target fields inside the
 * decoded payload (`maskClaims`):
 *
 * - **Default pattern**: when `extract` is absent, a built-in JWT regex is
 *   used (every JWT starts `eyJ` — base64url of `{"`), so authors don't
 *   hand-write it. An explicit `extract` wins; its group-1 captures are the
 *   candidates.
 * - **Decode-verification**: each candidate must actually BE a JWT (three
 *   segments, JSON header/payload, `alg` in the header) before it is
 *   masked; candidates failing verification are left untouched.
 * - **Claim-level masking** (`maskClaims`): each named top-level payload
 *   claim present with a string value is replaced by its own sentinel and
 *   the token is rebuilt around the modified payload (original header,
 *   filler signature). All other claims stay real, so a client that
 *   decodes the token and reads a non-secret claim keeps working. The
 *   proxy substitutes both the whole rebuilt token (sent as a bearer
 *   credential) and each claim sentinel (extracted and sent alone).
 * - **Whole-token fallback** (no `maskClaims`): the whole decoded value is
 *   treated as the credential — for bearer-style usage where the token
 *   itself is the secret — and replaced with a structurally valid fake JWT
 *   (parseable header/payload, far-future `exp`), so client-side token
 *   parsing inside the sandbox doesn't break. Its header declares
 *   `alg: HS256` (not `alg: none`, which misconfigured validators accept)
 *   with a garbage signature, so any validator the unswapped fake reaches
 *   rejects it.
 * - **No verified candidate**: if nothing matches, no candidate verifies,
 *   or (with `maskClaims`) no named claim matches in any verified token,
 *   behaviour is governed by `onExtractNoMatch` — same as a non-matching
 *   `extract` (default `"warn"`: stderr warning, file left readable
 *   as-is).
 *
 * `maskDuplicates: true` (only meaningful with `extract` or `decode`)
 * additionally replaces every verbatim occurrence of each masked value
 * *outside* the regex-matched spans — for a secret repeated where the
 * regex does not reach (e.g. pasted into a comment). The scan is raw
 * substring matching, so a short or common captured value may also hit
 * unrelated content that happens to contain it; intended for long,
 * high-entropy secrets. Composed with `decode`, only captures that passed
 * verification are scanned — a duplicate is the same value and reuses the
 * verified capture's fake without re-verification.
 *
 * On macOS, SBPL cannot redirect reads, so `mode: "mask"` (with or without
 * `extract`/`decode`) currently degrades to `mode: "deny"` (the file is
 * unreadable inside the sandbox). Nor can an ACL, so on Windows it does too.
 */
export const CredentialFileConfigSchema = z.object({
  path: filesystemPathSchema.describe(
    'Path to a credential file or directory. Supports the same path forms as ' +
      'a string in filesystem.denyRead (absolute paths and ~ expansion).',
  ),
  mode: credentialModeSchema.describe('Access mode for this path'),
  extract: extractPatternSchema
    .optional()
    .describe(
      'Optional regex for structured masking. Applied globally; capture ' +
        'group 1 of each match is masked, the rest of the file is preserved. ' +
        'If the pattern matches nothing, behaviour is governed by ' +
        'onExtractNoMatch (default "warn"). Only meaningful when mode is ' +
        '"mask"; accepted but ignored for "deny".',
    ),
  /**
   * What to do when `extract` matches nothing in the file at runtime —
   * or, with `decode`, when no candidate survives verification.
   *
   * - `"warn"` (default): emit a stderr warning and leave the file
   *   readable as-is inside the sandbox (fail-open). A non-matching
   *   pattern is treated as a config error to surface and fix, not a
   *   reason to break a tool that needs the file when the credential is
   *   legitimately absent.
   * - `"deny"`: degrade the entry to `mode: "deny"` so the file is
   *   unreadable inside the sandbox (fail-closed). The operator declared
   *   this file as containing a credential; if the regex cannot find it,
   *   block access rather than expose it.
   * - `"error"`: throw at wrap time so nothing runs until the operator
   *   fixes the config.
   *
   * Only meaningful when `mode` is `"mask"` and `extract` or `decode` is
   * set; accepted but ignored otherwise.
   */
  onExtractNoMatch: z
    .enum(['warn', 'deny', 'error'])
    .optional()
    .describe(
      'What to do when extract matches nothing (or, with decode, no ' +
        'candidate verifies): "warn" (default — stderr warning, file left ' +
        'readable), "deny" (degrade to mode "deny" — file unreadable), or ' +
        '"error" (throw at wrap time). Only meaningful with mode "mask" ' +
        'and extract or decode set.',
    ),
  decode: z
    .enum(['jwt'])
    .optional()
    .describe(
      'Optional encoded-credential format. "jwt": decodes recognized JWTs ' +
        'so masking can target fields inside them (see maskClaims). ' +
        'Candidates are located with a built-in JWT regex (or the explicit ' +
        'extract pattern, if set) and verified to actually be JWTs before ' +
        'masking. Without maskClaims, the whole decoded value is treated ' +
        'as the credential and replaced with a structurally valid fake ' +
        'JWT, so client-side token parsing keeps working. If no candidate ' +
        'verifies, behaviour is governed by onExtractNoMatch (default ' +
        '"warn"). Only meaningful when mode is "mask"; accepted but ' +
        'ignored for "deny".',
    ),
  /**
   * Names of top-level payload claims to mask inside each decoded value —
   * the claim-level counterpart of `extract`: where `extract` opens plain
   * text to mask a span inside it, `decode` + `maskClaims` opens the
   * encoding to mask a field inside the decoded payload.
   *
   * For each verified JWT candidate, every named claim present with a
   * string value is replaced by its own sentinel and the token is rebuilt
   * around the modified payload (original header, filler signature). All
   * other claims are preserved verbatim, so a tool that decodes the token
   * and reads a non-secret claim (issuer, audience, user id) keeps
   * working while the secret claim is protected. A named claim that is
   * absent or non-string in a given token is skipped. If no named claim
   * matches in any verified token, behaviour is governed by
   * `onExtractNoMatch` — same as no candidate verifying.
   *
   * Requires `decode` (there is no payload to look inside otherwise); an
   * explicitly empty list is rejected — see the superRefine below.
   */
  maskClaims: z
    .array(z.string().min(1))
    .optional()
    .describe(
      'Names of top-level payload claims to mask inside each decoded ' +
        'value, instead of replacing the whole token. Each named claim ' +
        'present with a string value gets its own sentinel; all other ' +
        'claims are preserved so claim-reading clients keep working. ' +
        'Requires decode. If no named claim matches in any verified ' +
        'token, behaviour is governed by onExtractNoMatch (default ' +
        '"warn"). Only meaningful when mode is "mask"; accepted but ' +
        'ignored for "deny".',
    ),
  maskDuplicates: z
    .boolean()
    .optional()
    .describe(
      'If true, verbatim occurrences of each captured credential value ' +
        'outside the regex-matched spans are also replaced with the ' +
        'corresponding sentinel — for a secret repeated where the regex ' +
        'does not reach (e.g. in a comment). Matches raw substrings: short ' +
        'or common credential values may corrupt unrelated content, so ' +
        'this is intended for long, high-entropy secrets. With decode, ' +
        'only values that passed verification are scanned; duplicates ' +
        "reuse the verified value's fake without re-verification. " +
        'Defaults to false. Only meaningful with mode "mask" and extract ' +
        'or decode set; accepted but ignored otherwise.',
    ),
  injectHosts: z
    .array(domainPatternSchema)
    .optional()
    .describe(
      'Optional narrowing of where the proxy substitutes this credential. ' +
        'If unset, defaults to network.allowedDomains — the credential is ' +
        'injected at every reachable host. Only meaningful when mode is ' +
        '"mask"; accepted but ignored for "deny".',
    ),
})

/**
 * Schema for a single credential environment variable entry.
 *
 * `mode: "mask"` replaces the variable's value inside the sandbox with a
 * per-session sentinel; the proxy substitutes sentinel→real on egress to
 * the credential's injectHosts. A masked var that is unset on the host is
 * skipped — there is nothing to protect.
 *
 * `mode: "mask"` without `extract` is **whole-value** masking: the entire
 * value is replaced inside the sandbox with one sentinel string, and the
 * proxy substitutes that sentinel back to the real value on egress. This
 * works for variables whose value *is* the credential (a bare token).
 *
 * `mode: "mask"` with `extract` is **structured** masking: the regex is
 * applied globally to the real value, capture group 1 of each match is a
 * credential value, and only those captured spans are replaced with
 * sentinels — the rest of the value is preserved byte-for-byte. This lets
 * a tool that parses the value (a `DATABASE_URL` connection string, a
 * composite `KEY:SECRET` pair) still succeed inside the sandbox while the
 * credential spans are protected. If the pattern matches nothing,
 * behaviour is governed by `onExtractNoMatch` (default `"warn"` — the
 * variable passes through unmasked and a stderr warning is emitted).
 *
 * `mode: "mask"` with `decode: "jwt"` handles a variable whose whole value
 * is a JWT (CI OIDC tokens, Supabase keys, ...). `decode` opens the encoded
 * value for masking: without claim-level configuration the entire token is
 * replaced by a structurally valid fake JWT — parseable three-segment shape
 * with JSON header/payload and far-future `exp`, so a tool that inspects
 * the token before sending it (segment count, exp, claims) keeps working.
 * The fake's header declares `alg: HS256` — never `alg: none`, which
 * misconfigured validators accept — with a filler signature, so a verifier
 * the unswapped fake ever reaches rejects it cryptographically. The proxy
 * swaps the whole fake token for the real one on egress.
 *
 * `decode: "jwt"` with `maskClaims` masks at the claim level instead: each
 * named top-level payload claim present with a string value is replaced by
 * its own sentinel and the token is rebuilt around the modified payload
 * (original header segment, filler signature). All other claims stay real,
 * so a client that decodes the token and reads a non-secret claim keeps
 * working. The proxy substitutes both the whole rebuilt token (sent as a
 * bearer credential) and each claim sentinel (extracted and sent alone).
 *
 * If the variable is set but its value does not verify as a JWT — or, with
 * `maskClaims`, no named claim is present as a string — nothing was masked:
 * the entry currently fails open — the real value stays in the sandbox
 * environment and a loud stderr warning names the variable.
 */
/**
 * Where the real value of a masked credential comes from.
 *
 * Without a `source`, a `mode: "mask"` entry reads its value from srt's own
 * environment, so the plaintext has to be exported before srt can hide it:
 * `export GH_TOKEN=$(op read op://vault/gh/token)` leaves the credential in
 * the parent process, readable by every same-user process, which is the
 * exposure masking exists to close. A `source` lets the value stay in the
 * secret store until srt reads it, registers a sentinel and hands the
 * sandbox the fake.
 *
 * `type` is the discriminator. Only `"command"` exists today; it is
 * required so a later source kind can be added without changing the
 * meaning of a config already written.
 *
 * The command runs **on the host, outside the sandbox, with srt's own
 * privileges**, at wrap time. It must print the value on stdout and exit 0.
 * See {@link CredentialSourceResolver} for resolution, caching and failure
 * behaviour.
 */
export const CredentialSourceConfigSchema = z
  .object({
    type: z
      .literal('command')
      .describe(
        'Source kind. Only "command" is supported; required so further ' +
          'kinds can be added without reinterpreting existing configs.',
      ),
    command: z
      .string()
      .min(1)
      .describe(
        'Executable to run: a bare name resolved on PATH, or an absolute ' +
          'path. Relative paths are rejected, because they resolve ' +
          "against srt's working directory, not the settings file's. " +
          'Never a shell string: it is not parsed for metacharacters.',
      ),
    args: z
      .array(z.string())
      .optional()
      .describe(
        'Arguments passed verbatim as argv, e.g. ' +
          '["read", "op://vault/gh/token"]. Do not put a secret here: ' +
          'argv is visible to every same-user process, which is the ' +
          'exposure a source exists to avoid.',
      ),
    timeoutMs: z
      .number()
      .int()
      .positive()
      .optional()
      .describe(
        'Budget for the command, default 10000. The child is SIGKILLed ' +
          'at the deadline, but a grandchild holding its stdout can still ' +
          'delay the wrap past it, so a source command should not fork ' +
          'anything that outlives it. A prompt shown by another process ' +
          '(the macOS keychain dialog, the 1Password app) stays open after ' +
          'the deadline, and a late answer has no effect: the timeout is ' +
          'cached for the session (reset() clears it). Give sources that ' +
          'wait on a person a longer budget.',
      ),
  })
  .strict()

export const CredentialEnvVarConfigSchema = z.object({
  name: envVarNameSchema.describe('Environment variable name'),
  mode: credentialModeSchema.describe(
    'Access mode for this environment variable',
  ),
  /**
   * Where to read the real value from, instead of srt's environment.
   *
   * With a `source`, the host environment is **not** consulted for this
   * variable: the source is the value. An exported copy does not win and
   * does not act as a fallback. A `source` that resolves while a
   * stale export sits alongside it would otherwise mask and inject
   * whichever the operator did not mean, and that failure lands at the
   * upstream as a 401 with nothing pointing back here.
   *
   * For the same reason a source that fails is fail-closed: the variable
   * is unset inside the sandbox rather than left to fall through to
   * whatever the host environment happens to hold, which would be the real
   * credential, unmasked, in the one case the operator asked for it not to
   * be. The failure is reported on stderr, and the command is not run
   * again for the rest of the session.
   *
   * Only meaningful when `mode` is `"mask"`; rejected with `"deny"`, which
   * unsets the variable and has no value to source. See the
   * superRefine below.
   */
  source: CredentialSourceConfigSchema.optional().describe(
    "Where to read the real value from, instead of srt's environment. " +
      'With a source set, the host environment is not consulted for this ' +
      'variable, and a source that fails unsets it inside the sandbox ' +
      '(fail-closed) rather than falling back to the exported value. ' +
      'Only meaningful when mode is "mask".',
  ),
  extract: extractPatternSchema
    .optional()
    .describe(
      'Optional regex for structured masking. Applied globally; capture ' +
        'group 1 of each match is masked, the rest of the value is ' +
        'preserved. If the pattern matches nothing, behaviour is governed ' +
        'by onExtractNoMatch (default "warn"). Only meaningful when mode ' +
        'is "mask"; accepted but ignored for "deny".',
    ),
  /**
   * What to do when `extract` matches nothing in the value at runtime.
   *
   * - `"warn"` (default): emit a stderr warning and let the variable pass
   *   through unmasked inside the sandbox (fail-open). A non-matching
   *   pattern is treated as a config error to surface and fix, not a
   *   reason to break a tool that needs the variable when the credential
   *   is legitimately absent from it.
   * - `"deny"`: unset the variable inside the sandbox (fail-closed) — the
   *   env analog of degrading a file to `mode: "deny"`. The operator
   *   declared this variable as containing a credential; if the regex
   *   cannot find it, withhold the value rather than expose it.
   * - `"error"`: throw at wrap time so nothing runs until the operator
   *   fixes the regex.
   *
   * Only meaningful when `mode` is `"mask"` and `extract` is set;
   * accepted but ignored otherwise.
   */
  onExtractNoMatch: z
    .enum(['warn', 'deny', 'error'])
    .optional()
    .describe(
      'What to do when extract matches nothing: "warn" (default — stderr ' +
        'warning, variable passes through unmasked), "deny" (variable ' +
        'unset inside the sandbox), or "error" (throw at wrap time). Only ' +
        'meaningful with mode "mask" and extract set.',
    ),
  decode: z
    .enum(['jwt'])
    .optional()
    .describe(
      'Optional encoded-credential format. "jwt": the variable\'s whole ' +
        'value is verified to actually be a JWT and replaced with a ' +
        'structurally valid fake JWT so client-side token parsing keeps ' +
        'working; the proxy swaps the whole fake token on egress. If the ' +
        'value does not verify, the variable is left unmasked with a ' +
        'stderr warning (fail-open). Only meaningful when mode is "mask"; ' +
        'accepted but ignored for "deny".',
    ),
  /**
   * Names of top-level payload claims to mask inside the decoded value —
   * the env-var counterpart of the `maskClaims` on a file entry: `decode`
   * opens the variable's encoded value so masking can target a field
   * inside the decoded payload instead of replacing the whole token.
   *
   * Every named claim present with a string value is replaced by its own
   * sentinel and the token is rebuilt around the modified payload
   * (original header segment, filler signature). All other claims are
   * preserved verbatim, so a tool that decodes the token and reads a
   * non-secret claim (issuer, audience, user id) keeps working while the
   * secret claim is protected. A named claim that is absent or non-string
   * is skipped. If no named claim matches, nothing was masked and the
   * entry fails open with a stderr warning — same path as a value that
   * does not verify as a JWT.
   *
   * Requires `decode` (there is no payload to look inside otherwise); an
   * explicitly empty list is rejected — see the superRefine below.
   */
  maskClaims: z
    .array(z.string().min(1))
    .optional()
    .describe(
      'Names of top-level payload claims to mask inside the decoded ' +
        'value, instead of replacing the whole token. Each named claim ' +
        'present with a string value gets its own sentinel; all other ' +
        'claims are preserved so claim-reading clients keep working. ' +
        'Requires decode. If no named claim matches, the variable is left ' +
        'unmasked with a stderr warning (fail-open). Only meaningful when ' +
        'mode is "mask"; accepted but ignored for "deny".',
    ),
  injectHosts: z
    .array(domainPatternSchema)
    .optional()
    .describe(
      'Optional narrowing of where the proxy substitutes this credential. ' +
        'If unset, defaults to network.allowedDomains — the credential is ' +
        'injected at every reachable host. Only meaningful when mode is ' +
        '"mask"; accepted but ignored for "deny".',
    ),
})

/**
 * Explicit grouping of masked env vars into an AWS credential pair for
 * SigV4 re-signing.
 *
 * A SigV4 signature is an HMAC derived from the secret access key, so a
 * client signing with a masked (fake) secret produces a signature no
 * substitution can repair — the proxy must re-sign with the real secret.
 * Re-signing needs the access key id, secret, and optional session token
 * *linked* as one credential: this entry names the `credentials.envVars`
 * entries (all `mode: "mask"`, whole-value — no `extract`/`decode`) that
 * hold each part.
 *
 * The conventional trio AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY /
 * AWS_SESSION_TOKEN is paired automatically when those vars are masked
 * whole-value and no explicit awsPairs entry references them — this
 * config exists for non-standard variable names.
 *
 * Re-signing triggers only on requests whose signature scope references
 * the pair's fake access key id (exact match); everything else — including
 * requests signed with real, unmasked AWS credentials — is untouched. The
 * substitution gate is the access-key-id entry's `injectHosts` (defaulting
 * to network.allowedDomains); the secret/session-token entries' own
 * injectHosts are not consulted for re-signing.
 */
export const AwsPairConfigSchema = z
  .object({
    accessKeyIdVar: envVarNameSchema.describe(
      'Name of the masked env var holding the AWS access key id.',
    ),
    secretAccessKeyVar: envVarNameSchema.describe(
      'Name of the masked env var holding the AWS secret access key.',
    ),
    sessionTokenVar: envVarNameSchema
      .optional()
      .describe(
        'Optional name of the masked env var holding the AWS session ' +
          'token (temporary credentials). When set, the proxy sends the ' +
          'real token as x-amz-security-token on re-signed requests and ' +
          'adds it to the signed header set if the client did not.',
      ),
  })
  .strict()

const sigv4PolicySchema = z.enum(['deny', 'passthrough'])

/**
 * Per-shape policy for AWS SigV4 request forms the proxy cannot re-sign.
 * Applies only to requests whose signature references a masked pair's
 * fake access key id; requests signed with unmasked credentials are never
 * affected.
 *
 * - `"deny"` (default): fail closed with a 403 naming the case, so the
 *   sandboxed client sees a policy block instead of a confusing upstream
 *   signature error.
 * - `"passthrough"`: forward the request without re-signing. Ordinary
 *   header substitution still applies, but the signature was computed
 *   from the masked placeholder secret, so the upstream will reject it —
 *   set this only when that failure mode is preferable to a proxy denial.
 *
 * Re-signable header-SigV4 requests that sign a literal body hash are
 * buffered (up to 64 MiB — MAX_SIGV4_RESIGN_BODY_BYTES in
 * tls-terminate-proxy.ts) so the hash can be recomputed over the bytes
 * actually forwarded; larger bodies are denied with a 403. Payloads
 * signed as UNSIGNED-PAYLOAD stream through without buffering.
 */
export const Sigv4ConfigSchema = z
  .object({
    streaming: sigv4PolicySchema
      .optional()
      .describe(
        'Policy for aws-chunked streaming uploads (x-amz-content-sha256: ' +
          'STREAMING-*): per-chunk signatures chain off the seed ' +
          'signature, so re-signing would require rewriting the body. ' +
          'Default "deny".',
      ),
    presigned: sigv4PolicySchema
      .optional()
      .describe(
        'Policy for presigned URLs (X-Amz-Algorithm/X-Amz-Signature in ' +
          'the query, no Authorization header): the signature lives in ' +
          'the URL itself. Default "deny".',
      ),
    sigv4a: sigv4PolicySchema
      .optional()
      .describe(
        'Policy for SigV4A (AWS4-ECDSA-P256-SHA256) asymmetric ' +
          'signatures: there is no shared-key HMAC to recompute. ' +
          'Default "deny".',
      ),
  })
  .strict()

/**
 * Credentials configuration schema for validation.
 *
 * Declares credential sources (files and environment variables) with a
 * per-source mode; see {@link credentialModeSchema} for what each mode does.
 *
 * Only the sources declared here are affected; the section applies no
 * implicit restrictions beyond them.
 */
export const CredentialsConfigSchema = z
  .object({
    files: z
      .array(CredentialFileConfigSchema)
      .optional()
      .describe('Credential files or directories to protect'),
    envVars: z
      .array(CredentialEnvVarConfigSchema)
      .optional()
      .describe('Environment variables to protect'),
    allowPlaintextInject: z
      .boolean()
      .optional()
      .describe(
        'Allow sentinel→real substitution on the plain-HTTP proxy path. ' +
          'Defaults to false: without TLS termination the upstream identity ' +
          'is unverified and the credential travels in cleartext. Set only ' +
          'for trusted-network test fixtures.',
      ),
    awsPairs: z
      .array(AwsPairConfigSchema)
      .optional()
      .describe(
        'Explicit groupings of masked env vars into AWS credential pairs ' +
          'for SigV4 re-signing, for non-standard variable names. The ' +
          'conventional AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / ' +
          'AWS_SESSION_TOKEN trio is paired automatically when masked.',
      ),
    sigv4: Sigv4ConfigSchema.optional().describe(
      'Policies for AWS SigV4 request shapes the proxy cannot re-sign ' +
        '(streaming, presigned, sigv4a) when they reference a masked ' +
        'credential pair: "deny" (default) or "passthrough".',
    ),
  })
  // Reject unknown keys so a stale `credentials.injectHosts` (the removed
  // block-level default) fails loudly instead of being silently stripped.
  .strict()

/** A host as `hostSchema` takes it, then an optional path: `example.com/api/**`. */
function rulePathsSchema(hostSchema: z.ZodType<string>) {
  const one = z
    .string()
    .refine(value => hostSchema.safeParse(value.split('/', 1)[0]).success, {
      message:
        'Expected a host as in allowedDomains, then an optional path, such as "example.com/api/**"',
    })
  return { one, several: z.union([one, z.array(one).min(1)]) }
}

const grantedPaths = rulePathsSchema(domainPortPatternSchema)
const restrictedPaths = rulePathsSchema(
  z.union([
    deniedDomainPatternSchema,
    z.string().regex(/^[\w.-]*\*[\w.*-]*(:[1-9]\d{0,4})?$/),
  ]),
)
const whenSchema = z
  .unknown()
  .describe(
    'A condition for ruleCallbacks.holds to judge. Without that callback the request is refused.',
  )

const networkGrantsSchema: z.ZodOptional<z.ZodType<NetworkGrant[]>> = z
  .array(
    z.union([
      grantedPaths.one,
      z.object({ path: grantedPaths.several, when: whenSchema }).strict(),
    ]),
  )
  .optional()

const networkRestrictionsSchema: z.ZodOptional<
  z.ZodType<NetworkRestriction[]>
> = z
  .array(
    z.union([
      restrictedPaths.one,
      z
        .object({
          path: restrictedPaths.several,
          when: whenSchema,
          unless: z
            .array(
              z.union([
                grantedPaths.one,
                z
                  .object({
                    path: grantedPaths.several.optional(),
                    when: whenSchema,
                  })
                  .strict(),
              ]),
            )
            .optional()
            .describe('What the rule leaves alone.'),
          reason: z.string().min(1).optional(),
          yesLasts: z
            .enum(['request', 'session'])
            .optional()
            .describe('For ruleCallbacks.ask: the most that a yes may cover.'),
        })
        .strict(),
    ]),
  )
  .optional()

/**
 * Network configuration schema for validation
 */
export const NetworkConfigSchema = z.object({
  default: z
    .literal('deny')
    .optional()
    .describe(
      'Hosts that no list names are always denied. Must be spelled out beside a top-level default of "allow".',
    ),
  allowedDomains: z
    .array(domainPortPatternSchema)
    .describe(
      'List of allowed domains (e.g., ["github.com", "*.npmjs.org", "api.example.com:443"]). ' +
        'An optional ":port" suffix restricts the entry to that destination port.',
    ),
  deniedDomains: z
    .array(deniedDomainPatternSchema)
    .describe(
      'List of denied domains. Unlike allowedDomains, a bare "*" is accepted here (deny-all). ' +
        'An optional ":port" suffix (e.g., "*:22") restricts the entry to that destination port.',
    ),
  deniedDomainReasons: z
    .record(z.string(), z.string().min(1))
    .optional()
    .describe(
      'Optional model-facing reason keyed by the exact deniedDomains entry it explains (e.g., {"github.com:22": "SSH pushes to GitHub are blocked; use an https remote"}). ' +
        'Reported in the <sandbox_violations> line when that entry denies a connection, and to the sandboxed client as the status phrase of the 403 that answers its CONNECT; entries without one use a generic reason. ' +
        'Keys are matched by exact entry string, so a key with no matching deniedDomains entry never fires.',
    ),
  allowRead: networkGrantsSchema.describe(
    'Where GET and HEAD requests may go. Other requests to a host named here or in allowWrite are asked about.',
  ),
  allowWrite: networkGrantsSchema.describe('Where any request may go.'),
  askRead: networkRestrictionsSchema.describe(
    'Where any request needs a yes from ruleCallbacks.ask.',
  ),
  askWrite: networkRestrictionsSchema.describe(
    'Where a request other than GET and HEAD needs a yes from ruleCallbacks.ask.',
  ),
  denyRead: networkRestrictionsSchema.describe('Where any request is refused.'),
  denyWrite: networkRestrictionsSchema.describe(
    'Where a request other than GET and HEAD is refused.',
  ),
  ruleCallbacks: z
    .custom<RuleCallbacks>(v => typeof v === 'object' && v !== null)
    .optional()
    .describe('For library consumers: answers the ask lists and `when`.'),
  strictAllowlist: z
    .boolean()
    .optional()
    .describe(
      'If true, hosts not in allowedDomains, allowRead or allowWrite are denied without consulting the ask callback, and a per-command allow list (registerCommandNetworkLists) is ignored. Set this when allowedDomains is policy enforcement, not a prompt-suppression hint.',
    ),
  deniedResolvedAddresses: z
    .array(addressRangeSchema)
    .optional()
    .describe(
      'IP addresses / CIDR ranges (IPv4 or IPv6, unbracketed) that an allowed HOSTNAME must not resolve to, ' +
        'in addition to the built-in set (see README "Resolved-address check") and any IP literal listed in ' +
        'deniedDomains. A permitted name that resolves only into these is refused instead of dialed. A name may ' +
        'resolve to a denied address only if that IP literal (and port) is itself in allowedDomains. Not evaluated ' +
        'for connections routed through parentProxy (including one taken from HTTP_PROXY/HTTPS_PROXY) or mitmProxy (that hop resolves the name).',
    ),
  allowUnixSockets: z
    .array(z.string())
    .optional()
    .describe(
      'macOS only: Unix socket paths to allow. Ignored on Linux (seccomp cannot filter by path).',
    ),
  allowAllUnixSockets: z
    .boolean()
    .optional()
    .describe(
      'If true, allow all Unix sockets (disables blocking on both platforms). On Linux this also unblocks VM sockets (AF_VSOCK).',
    ),
  allowLocalBinding: z
    .boolean()
    .optional()
    .describe(
      'Whether sandboxed commands may use local ports directly (default: ' +
        'false). macOS: allows binding and accepting on any local port ' +
        'and connecting to localhost on any port. Windows: allows ' +
        'connecting to loopback addresses (127.0.0.0/8, ::1) on any TCP ' +
        'or UDP port; it is part ' +
        'of the machine-wide filter set, so it MUST match how `srt-win ' +
        'install` was run (`--allow-loopback` or not) and a session that ' +
        'differs from the install is refused. Linux: ignored — the ' +
        'sandbox has its own network namespace, whose loopback is ' +
        'always usable and is not the host one. Every service listening ' +
        'on localhost becomes reachable, including any local proxy or ' +
        'forwarder that would carry traffic off the machine.',
    ),
  allowLocalPorts: z
    .array(z.number().int().min(1).max(65535))
    .optional()
    .describe(
      'macOS only: ports on localhost that sandboxed commands may connect to directly. Grants no binding or accepting. What listens there runs outside the sandbox.',
    ),
  allowMachLookup: z
    .array(
      z.string().refine(
        val => {
          const prefix = val.endsWith('*') ? val.slice(0, -1) : val
          return !prefix.includes('*')
        },
        {
          message:
            'Wildcards are only allowed as a single trailing "*" (e.g., "com.example.*" or "*" for all services).',
        },
      ),
    )
    .optional()
    .describe(
      'macOS only: Additional XPC/Mach service names to allow looking up. Supports trailing-wildcard prefix matching (e.g., "2BUA8C4S2C.com.1password.*"). Needed for tools like 1Password CLI, Playwright, or the iOS Simulator that communicate via XPC.',
    ),
  httpProxyPort: z
    .number()
    .int()
    .min(1)
    .max(65535)
    .optional()
    .describe(
      'Port of an external HTTP proxy to use instead of starting a local one. When provided, the library will skip starting its own HTTP proxy and use this port. The external proxy must handle domain filtering.',
    ),
  socksProxyPort: z
    .number()
    .int()
    .min(1)
    .max(65535)
    .optional()
    .describe(
      'Port of an external SOCKS proxy to use instead of starting a local one. When provided, the library will skip starting its own SOCKS proxy and use this port. The external proxy must handle domain filtering.',
    ),
  mitmProxy: MitmProxyConfigSchema.optional().describe(
    'Optional MITM proxy configuration. Routes matching domains through an upstream proxy via Unix socket while SRT still handles allow/deny filtering.',
  ),
  filterRequest: z
    .custom<FilterRequestCallback>(v => typeof v === 'function', {
      message: 'filterRequest must be a function',
    })
    .optional()
    .describe(
      'Per-request filter callback. Receives the parsed HTTP request ' +
        '(web-standard Request) and request details, and returns {action, ' +
        'reason?, status?} or, for an allow, header edits (removeHeaders, ' +
        'setHeaders) and an onResponse observer. Denied requests get the ' +
        'status (403 by default) with the reason. If the callback throws, the ' +
        'request is denied. Applies to plain HTTP through the proxy and, ' +
        'when tlsTerminate is configured, to terminated HTTPS. It is asked ' +
        'before allowRead and the lists beside it. This and ' +
        'the five options after it are read when the proxy starts; ' +
        'updateConfig does not change them.',
    ),
  allowPlaintextHeaderSet: z
    .boolean()
    .optional()
    .describe(
      'Let a filterRequest allow set headers on plain-HTTP requests. Off by ' +
        'default: a header set there travels in cleartext, so while it is off ' +
        'an allow that carries setHeaders is refused with 403 for every ' +
        'request the proxy receives in cleartext, an absolute https:// URI ' +
        'included. An allow without setHeaders is unaffected and removals ' +
        'always apply.',
    ),
  stripResponseHeaders: z
    .array(z.string().min(1))
    .optional()
    .describe(
      'Response headers never passed back to the sandboxed client, matched ' +
        'case-insensitively with "-", "_" and "." folded (e.g. ["set-cookie"]).',
    ),
  refuseOpaqueTunnels: z
    .boolean()
    .optional()
    .describe(
      'Refuse every tunnel filterRequest cannot see into: an HTTP CONNECT ' +
        'that would not be TLS-terminated or carries no TLS, and every SOCKS ' +
        'CONNECT (refused at the handshake). Requires tlsTerminate to serve ' +
        'HTTPS at all, and stops CONNECT-carried SSH such as GIT_SSH_COMMAND ' +
        'through the proxy. Refusals are recorded as violations.',
    ),
  requireHostMatch: z
    .boolean()
    .optional()
    .describe(
      'Answer 421 to a request whose Host header, TLS server name or ' +
        'absolute-form authority does not name the host and port it is sent ' +
        'to, before filterRequest is asked. Refusals are recorded as ' +
        'violations.',
    ),
  ambiguousRequestTarget: z
    .enum(['refuse', 'asSpelled', 'normalize'])
    .optional()
    .describe(
      'While filterRequest is set: what becomes of a request whose target ' +
        'names another path once normalized than as the client spelled it ' +
        '(a dot segment, "%2e" included, leading slashes or "\\"), so that ' +
        'the upstream may act on another resource than the callback judged. ' +
        '"refuse" (default): 400 before filterRequest is asked, recorded as ' +
        'a violation. "asSpelled": forwarded as spelled; the callback has to ' +
        'hold for every reading of it, and gets requestTarget, ' +
        'normalizedRequestTarget and requestTargetIsAmbiguous. "normalize": ' +
        'forwarded normalized, which breaks a signature over the path and ' +
        'names another resource to an upstream that takes the path literally.',
    ),
  tlsTerminate: z
    .object({
      caCertPath: z
        .string()
        .min(1)
        .optional()
        .describe(
          'Path to a PEM-encoded CA certificate. The sandboxed child is ' +
            'configured to trust this CA, and the TLS-terminating proxy uses ' +
            'it to sign per-host certificates. If omitted, on Windows SRT ' +
            'generates-if-absent a persistent CA under ' +
            '%ProgramData%\\sandbox-runtime\\ca\\ and trusts it in the ' +
            "sandbox user's Root store; on other platforms SRT generates " +
            'an ephemeral CA into a temp directory for the lifetime of the ' +
            'session.',
        ),
      caKeyPath: z
        .string()
        .min(1)
        .optional()
        .describe('Path to the PEM-encoded private key for caCertPath.'),
      excludeDomains: z
        .array(domainPatternSchema)
        .optional()
        .describe(
          'Domain patterns (same syntax as allowedDomains) whose HTTPS ' +
            'connections are NOT terminated. Matching CONNECTs are opaque ' +
            'byte tunnels: still subject to the allow/deny domain lists, ' +
            'but the sandboxed client completes its own TLS handshake with ' +
            'the upstream, so filterRequest and credential injection do not ' +
            'apply to their HTTPS traffic (plain-HTTP requests to the same ' +
            'hosts keep the normal request pipeline). Use for hosts the ' +
            'proxy must not re-originate: ' +
            'mTLS upstreams (only the client holds the client certificate) ' +
            'and clients that pin the upstream certificate and would reject ' +
            'the MITM CA. Hosts still need to be reachable via ' +
            'allowedDomains; this list only changes how they are tunnelled.',
        ),
      extraCaCertPaths: z
        .array(z.string().min(1))
        .optional()
        .describe(
          'Paths to PEM CA certificate files appended to the trust bundle ' +
            'the sandboxed child is pointed at, after the MITM CA and the ' +
            "host's regular roots. Use for site-local roots (e.g. an " +
            'internal mTLS CA) presented by excluded/passthrough hosts, so ' +
            'the child can verify them itself. Only the CERTIFICATE blocks ' +
            'of each file are copied; files that are missing, unreadable, ' +
            'or contain no PEM CERTIFICATE block are skipped (with a debug ' +
            'log), so paths that exist on only some hosts are safe to list.',
        ),
      maxTunnels: z
        .number()
        .int()
        .min(1)
        .max(65536)
        .optional()
        .describe(
          'At most this many CONNECT tunnels are TLS-terminated at once ' +
            '(default 256); past it a CONNECT is answered 503 with ' +
            '"X-Proxy-Error: too-many-tunnels", and the refusal is recorded ' +
            'as a violation, once per command until half the slots are free ' +
            'again. A tunnel holds its slot from its CONNECT until it ' +
            'closes, so idle keep-alive tunnels count until they are closed ' +
            '(6 s after a response); ' +
            'one that turns out not to carry TLS frees it. The slot is taken ' +
            'before the first bytes are seen, so at the cap a non-TLS CONNECT ' +
            '(SSH, say) to a host that would be terminated is refused too. ' +
            'Hosts in excludeDomains do not count. Read at each CONNECT, so ' +
            'updateConfig changes it for the tunnels that follow.',
        ),
      handshakeTimeoutMs: z
        .number()
        .int()
        .min(100)
        .max(600_000)
        .optional()
        .describe(
          'A tunnel to be TLS-terminated must finish its TLS handshake ' +
            'within this many milliseconds of its CONNECT (default 10000), ' +
            'or it is closed and its slot freed. A tunnel past its handshake ' +
            'is never timed out by it. Read at each CONNECT, so ' +
            'updateConfig changes it for the tunnels that follow.',
        ),
    })
    .refine(o => !o.caCertPath === !o.caKeyPath, {
      message: 'caCertPath and caKeyPath must be provided together',
    })
    .optional()
    .describe(
      '[EXPERIMENTAL] Enable in-process TLS termination so HTTPS ' +
        'request/response bodies are visible to SRT. Provide a CA cert+key, ' +
        'or omit both to have SRT generate an ephemeral one. Needs Node, or ' +
        'Bun 1.4 or later: SandboxManager.initialize throws on an older ' +
        'runtime.',
    ),
  parentProxy: ParentProxyConfigSchema.optional().describe(
    "Upstream HTTP proxy for outbound connections. When set, SRT's proxy " +
      'tunnels non-mitmProxy traffic through this parent instead of ' +
      'connecting directly. Falls back to HTTP_PROXY/HTTPS_PROXY/NO_PROXY ' +
      'env vars if unset.',
  ),
})

/**
 * Filesystem configuration schema for validation
 */
export const FilesystemConfigSchema = z.object({
  default: defaultSchema
    .optional()
    .describe(
      'Whether a path that no list names is writable. Falls back to the top-level default. ' +
        'With "allow", denyRead and denyWrite apply, the built-in mandatory write protections ' +
        'do NOT, and allowWrite is not needed. Reads are allowed either way. Not on Windows.',
    ),
  disabled: z
    .boolean()
    .optional()
    .describe(
      'Disable all filesystem policy enforcement. When true, no read or write rules are emitted: ' +
        'denyRead/allowRead/allowWrite/denyWrite are ignored, and the built-in mandatory write ' +
        'protections (.git/hooks, .git/config, shell rc files, .mcp.json, .vscode/.idea, ' +
        '.claude/commands, .claude/agents) are NOT applied. Use only when the sandboxed process ' +
        'is trusted with full host filesystem access. Network and credential-env restrictions ' +
        'still apply. On Linux, /dev is still replaced by the bwrap minimal devtmpfs.',
    ),
  denyRead: z
    .array(filesystemPathEntrySchema)
    .describe('Paths denied for reading'),
  allowRead: z
    .array(filesystemPathEntrySchema)
    .optional()
    .describe(
      'Paths to re-allow reading within denied regions (takes precedence over denyRead). ' +
        'Use with denyRead to deny a broad region then allow back specific subdirectories.',
    ),
  allowWrite: z
    .array(filesystemPathEntrySchema)
    .describe('Paths allowed for writing'),
  denyWrite: z
    .array(filesystemPathEntrySchema)
    .describe('Paths denied for writing (takes precedence over allowWrite)'),
  allowGitConfig: z
    .boolean()
    .optional()
    .describe(
      'Allow writes to .git/config files (default: false). Enables git remote URL updates while keeping .git/hooks protected.',
    ),
})

/**
 * Configuration schema for ignoring specific sandbox violations
 * Maps command patterns to filesystem paths to ignore violations for.
 */
export const IgnoreViolationsConfigSchema = z
  .record(z.string(), z.array(z.string()))
  .describe(
    'Map of command patterns to filesystem paths to ignore violations for. Use "*" to match all commands',
  )

/**
 * Ripgrep configuration schema
 */
export const RipgrepConfigSchema = z.object({
  command: z.string().describe('The ripgrep command to execute'),
  args: z
    .array(z.string())
    .optional()
    .describe('Additional arguments to pass before ripgrep args'),
  argv0: z
    .string()
    .optional()
    .describe(
      'Override argv[0] when spawning (for multicall binaries that dispatch on argv[0])',
    ),
})

/**
 * Git configuration schema (cross-platform). Injected via
 * `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>`
 * env vars — see `buildGitConfigEnv` in `sandbox-utils.ts`.
 */
export const GitConfigSchema = z.object({
  safeDirectories: z
    .array(z.string())
    .default([])
    .describe(
      'Directories git should treat as safe (`safe.directory`) even though ' +
        "they're owned by a different user inside the sandbox. Use for the " +
        'repo top-level when launching from a subdirectory. Does NOT grant ' +
        'write.',
    ),
})

/**
 * Configuration for locating/invoking the `srt-win` helper (Windows
 * only). An embedder that links `srt-win`'s CLI into its own
 * multicall binary points `path` at that binary; spawns then pass
 * `--srt-win` as `argv[1]` (see `SRT_WIN_DISPATCH_ARG1` in
 * `windows-sandbox-utils.ts` / `srt_win::SRT_WIN_DISPATCH_ARG1`) so
 * the embedder's dispatcher can route to `srt_win::run_from_args`.
 * Windows cannot reliably preserve a spoofed `argv[0]` across
 * `CreateProcessWithLogonW` / `ShellExecuteExW(runas)`, so dispatch
 * keys on `argv[1]`, not on `argv[0]` like
 * {@link SeccompConfigSchema} does on Linux.
 */
export const SrtWinConfigSchema = z.object({
  path: z
    .string()
    .min(1)
    .describe(
      'Path to the srt-win binary. Pass the exported ' +
        'VENDORED_SRT_WIN_EXE constant to use the packaged ' +
        'vendor/srt-win/<arch>/srt-win.exe (see its WARNING: in a dev ' +
        'checkout that file may sit inside your sandbox write grant). ' +
        'The binary is spawned with the `--srt-win` argv[1] sentinel so ' +
        "a multicall dispatcher can route to srt-win's CLI.",
    ),
})

/**
 * Windows-specific configuration schema. See
 * `windows-sandbox-utils.ts` for the install flow these settings
 * must agree with.
 *
 * Canonical: `sublayerGuid`; the `wfpSublayerGuid` alias is resolved
 * at read sites (`sublayerGuid ?? wfpSublayerGuid`) rather than via
 * `.transform()` so this stays a plain `ZodObject` for consumers that
 * `.extend()`/`.shape` it.
 */
export const WindowsConfigSchema = z.object({
  // Optional, not `.default()`: a default would make the inferred type
  // required, which would break existing callers.
  backend: z
    .enum(['mxc', 'srt-win'])
    .optional()
    .describe(
      'The Windows enforcement backend. Defaults to srt-win. initialize() ' +
        'refuses a configuration the named backend cannot enforce; there ' +
        'is no fallback between backends. Under mxc, commands start with ' +
        'SandboxManager.spawnSandboxed() rather than wrapWithSandboxArgv(), ' +
        'and sandboxed programs can open windows on the desktop (UI is on ' +
        'so that ordinary tools start; clipboard and input injection stay ' +
        'blocked).',
    ),
  sandboxUser: z
    .string()
    .min(1)
    .max(20, 'Windows local usernames are limited to 20 characters')
    .optional()
    .describe(
      'Name for the dedicated sandbox user account that `srt-win install` ' +
        'creates and the sandboxed child runs as. Default: `srt-sandbox`. ' +
        'Install refuses if an account by this name already exists and ' +
        'srt-win did not create it (it will not rotate the password of an ' +
        'account it does not own). Must match what `srt-win install ' +
        '--sandbox-user` was run with.',
    ),
  sublayerGuid: z
    .string()
    .uuid()
    .optional()
    .describe(
      'WFP sublayer GUID under which the filters were installed. Omit to ' +
        'use the srt-win compile-time default. Set this when filters were ' +
        'installed by enterprise tooling under a custom sublayer.',
    ),
  wfpSublayerGuid: z
    .string()
    .uuid()
    .optional()
    .describe('Deprecated alias for sublayerGuid.'),
  proxyPortRange: z
    .tuple([z.number().int().min(1), z.number().int().max(65535)])
    .refine(([lo, hi]) => lo <= hi && hi - lo <= 64, {
      message: 'low must be ≤ high and range width ≤ 64',
    })
    .optional()
    .describe(
      'Inclusive [low, high] port range the JS mux proxy listeners bind ' +
        'inside. MUST match the range passed to `srt-win install ' +
        '--proxy-port-range` (default 60080–60089) — the WFP loopback ' +
        'permit only covers ports in that range.',
    ),
  srtWin: SrtWinConfigSchema.optional().describe(
    'How to locate/invoke the srt-win helper binary. `srtWin.path` is ' +
      'required to use the Windows sandbox — your own (multicall) binary, ' +
      'or the exported VENDORED_SRT_WIN_EXE constant for the packaged exe.',
  ),
})

/**
 * Seccomp configuration schema (Linux only)
 */
export const SeccompConfigSchema = z.object({
  applyPath: z.string().optional().describe('Path to the apply-seccomp binary'),
  argv0: z
    .string()
    .optional()
    .describe(
      'Invoke apply-seccomp as a multicall binary that dispatches on the ' +
        'ARGV0 environment variable. When set, applyPath is used verbatim ' +
        '(no existence check) and the invocation inside bwrap is prefixed ' +
        'with ARGV0=<this value>. The caller is responsible for ensuring ' +
        'applyPath resolves inside the bwrap namespace and that the target ' +
        'binary implements the apply-seccomp interface when ARGV0 matches.',
    ),
})

/**
 * An inert deny is fail-open, so a deny glob whose trailing separator leaves
 * it matching nothing is rejected; the same glob as an allow fails closed,
 * so the allow lists keep the plain path schema. Such an entry may also be
 * the name of a path (`/w/[WIP]/keep/`), but only the disk can say so and
 * validation does not ask it: the message gives the spelling read both ways.
 */
function addInertSlashedDenyGlobIssue(
  value: string,
  path: (string | number)[],
  ctx: z.RefinementCtx,
): void {
  const onWindows = getPlatform() === 'windows'
  const trailingSeparator = onWindows ? /[\\/]+$/ : /\/+$/
  if (!trailingSeparator.test(value)) return
  if (!containsGlobCharsForPlatform(value)) return
  // Only absolute and `~`-rooted spellings reach a backend with the
  // separator still attached: normalizePathForSandbox resolves a relative
  // spelling through path.resolve, which drops it, so `build/*/` is live.
  const rooted = onWindows
    ? win32Path.isAbsolute(value)
    : posixPath.isAbsolute(value)
  if (!rooted && !value.startsWith('~')) return
  ctx.addIssue({
    code: z.ZodIssueCode.custom,
    path,
    message:
      `Deny glob "${value}" ends in a separator, so as a pattern it can ` +
      `match no path. Write "${value.replace(trailingSeparator, '')}", ` +
      `which is also read as the path of that name where it exists, or add ` +
      `a "**" segment to match at any depth.`,
  })
}

/**
 * Main configuration schema for Sandbox Runtime validation
 */
export const SandboxRuntimeConfigSchema = z
  .object({
    default: defaultSchema
      .optional()
      .describe(
        'What happens to whatever no section names (default: "deny"). "allow" is macOS only and ' +
          'needs network.default: "deny": only the network is restricted, and the apps and ' +
          'services that could use it for a command.',
      ),
    network: NetworkConfigSchema.describe('Network restrictions configuration'),
    filesystem: FilesystemConfigSchema.describe(
      'Filesystem restrictions configuration',
    ),
    credentials: CredentialsConfigSchema.optional().describe(
      'Credential handling configuration. Only the explicitly declared files ' +
        'and environment variables are restricted.',
    ),
    ignoreViolations: IgnoreViolationsConfigSchema.optional().describe(
      'Optional configuration for ignoring specific violations',
    ),
    enableWeakerNestedSandbox: z
      .boolean()
      .optional()
      .describe('Enable weaker nested sandbox mode (for Docker environments)'),
    allowNestedUserNamespaces: z
      .boolean()
      .optional()
      .describe(
        'Let the sandboxed command create user namespaces of its own (Linux only), as a browser ' +
          'sandbox, rootless podman or a nested bubblewrap does. This gives up the write denies against ' +
          'a hostile command, which can then take the read-only binds that enforce denyWrite and the ' +
          'mandatory denies out of its own view. Default: false.',
      ),
    enableWeakerNetworkIsolation: z
      .boolean()
      .optional()
      .describe(
        'Enable weaker network isolation to allow access to com.apple.trustd.agent (macOS only). ' +
          'This is needed for Go programs (gh, gcloud, terraform, kubectl, etc.) to verify TLS certificates ' +
          'when using httpProxyPort with a MITM proxy and custom CA. Enabling this opens a potential data ' +
          'exfiltration vector through the trustd service. Only enable if you need Go TLS verification.',
      ),
    allowAppleEvents: z
      .boolean()
      .optional()
      .describe(
        'Allow sending Apple Events and Launch Services open requests from the sandbox (macOS only). ' +
          'Needed for open, osascript, and anything that opens URLs or scripts other apps via AppleScript. ' +
          'This removes code-execution isolation: sandboxed commands can launch other applications ' +
          'unsandboxed with no user prompt (launched apps are not subject to the sandbox filesystem or ' +
          'network restrictions), and can script running apps subject to TCC automation consent. ' +
          'Default: false.',
      ),
    ripgrep: RipgrepConfigSchema.optional().describe(
      'Custom ripgrep configuration (default: { command: "rg" })',
    ),
    mandatoryDenySearchDepth: z
      .number()
      .int()
      .min(1)
      .max(10)
      .optional()
      .describe(
        'How deep below the working directory dangerous names are looked for on Linux (default: 3): ' +
          'a dangerous file down to this depth, and a dangerous directory, or the hooks and ' +
          'config of a repository, one level higher up. ' +
          'Higher values provide more protection but slower performance.',
      ),
    allowPty: z
      .boolean()
      .optional()
      .describe('Allow pseudo-terminal (pty) operations (macOS only)'),
    seccomp: SeccompConfigSchema.optional().describe(
      'Custom seccomp binary paths (Linux only).',
    ),
    bwrapPath: binaryPathSchema
      .optional()
      .describe(
        'Linux only: absolute path to the bwrap (bubblewrap) binary. ' +
          'When set, this path is used directly instead of resolving "bwrap" via PATH.',
      ),
    socatPath: binaryPathSchema
      .optional()
      .describe(
        'Linux only: absolute path to the socat binary. ' +
          'When set, this path is used directly instead of resolving "socat" via PATH.',
      ),
    javaAgentJarPath: binaryPathSchema
      .optional()
      .describe(
        'macOS/Linux: absolute path to srt-proxy-agent.jar, the JVM agent ' +
          'injected via JAVA_TOOL_OPTIONS so Java tools honor the proxy. ' +
          'When set, used instead of looking under vendor/java-proxy-agent/. ' +
          'For consumers that bundle sandbox-runtime and ship the jar separately.',
      ),
    windows: WindowsConfigSchema.optional().describe(
      'Windows-specific settings (WFP sublayer, proxy port range).',
    ),
    git: GitConfigSchema.optional().describe(
      'Git configuration to inject via GIT_CONFIG_* env vars ' +
        '(cross-platform). `safeDirectories` marks paths as ' +
        '`safe.directory` without adding them to `filesystem.allowWrite`.',
    ),
  })
  .superRefine((cfg, ctx) => {
    const refuse = (path: string[], message: string): void =>
      ctx.addIssue({ code: z.ZodIssueCode.custom, path, message })
    if (cfg.default === 'allow' && cfg.network.default !== 'deny') {
      refuse(['default'], '"allow" needs network.default: "deny"')
    }
    if (cfg.default === 'allow' && getPlatform() !== 'macos') {
      refuse(['default'], '"allow" is supported on macOS only')
    }
    if (cfg.filesystem.default === 'allow' && getPlatform() === 'windows') {
      refuse(['filesystem', 'default'], '"allow" is not supported on Windows')
    }

    // filesystem.disabled drops every filesystem rule, the credential file
    // denies included (getFsReadConfig, getFsWriteConfig and
    // computeWindowsFsAccessSet all short-circuit on it), so an inert deny
    // under it is not a hole.
    const fsEnforced = !cfg.filesystem.disabled
    if (fsEnforced) {
      // A marked entry is never a glob, so a separator at its end is the
      // end of a name.
      for (const [idx, p] of cfg.filesystem.denyRead.entries()) {
        if (typeof p !== 'string') continue
        addInertSlashedDenyGlobIssue(p, ['filesystem', 'denyRead', idx], ctx)
      }
      for (const [idx, p] of cfg.filesystem.denyWrite.entries()) {
        if (typeof p !== 'string') continue
        addInertSlashedDenyGlobIssue(p, ['filesystem', 'denyWrite', idx], ctx)
      }
    }

    const creds = cfg.credentials
    if (!creds) return

    // Every per-entry injectHosts pattern must be reachable via
    // allowedDomains — semantic (wildcard-aware) coverage, not literal
    // string membership, so `injectHosts: ['api.github.com']` is accepted
    // when `allowedDomains: ['*.github.com']`.
    // Host-scoped view of the allowlist (":port" suffixes dropped) —
    // injection is per-host, not per-port.
    const allowedHosts = cfg.network.allowedDomains.map(stripDomainPatternPort)
    const checkSubset = (
      hosts: readonly string[],
      path: (string | number)[],
    ) => {
      for (const [i, host] of hosts.entries()) {
        if (!isInjectHostCoveredByAllowedDomains(host, allowedHosts)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: [...path, i],
            message:
              `injectHosts entry "${host}" is not reachable via ` +
              `network.allowedDomains — add "${host}" (or a covering ` +
              `wildcard) to allowedDomains, or remove it from injectHosts.`,
          })
        }
      }
    }

    // Per-credential checks. Substitution is gated per sentinel; an entry
    // with no injectHosts defaults to network.allowedDomains (every
    // reachable host), so absence is fine. An *explicit* empty list is
    // rejected — "mask but never inject" is self-contradictory and almost
    // certainly a config mistake. Applies to both env vars and files.
    let hasMasked = false
    const checkMaskedEntry = (
      entry: { mode: string; injectHosts?: string[] },
      path: (string | number)[],
    ) => {
      if (entry.injectHosts) {
        checkSubset(entry.injectHosts, [...path, 'injectHosts'])
      }
      if (entry.mode !== 'mask') return
      hasMasked = true
      // Credential substitution only runs on the TLS-terminated path, so a
      // host covered by tlsTerminate.excludeDomains can never receive the
      // real value — the upstream sees the placeholder. Reject the
      // spellings that are *entirely* self-contradictory:
      //   - an explicit injectHosts entry whose every concrete host is
      //     excluded (isInjectHostCoveredByAllowedDomains is the generic
      //     "pattern fully covered by pattern list" predicate);
      //   - no injectHosts (= every allowedDomain) while excludeDomains
      //     covers all of allowedDomains, i.e. injection could never
      //     happen anywhere.
      // A *partial* overlap is legitimate (excluded hosts simply don't get
      // the credential) and is reported at runtime instead.
      const exclude = cfg.network.tlsTerminate?.excludeDomains
      if (exclude?.length) {
        if (entry.injectHosts) {
          for (const [i, host] of entry.injectHosts.entries()) {
            if (isInjectHostCoveredByAllowedDomains(host, exclude)) {
              ctx.addIssue({
                code: z.ZodIssueCode.custom,
                path: [...path, 'injectHosts', i],
                message:
                  `injectHosts entry "${host}" is entirely covered by ` +
                  `network.tlsTerminate.excludeDomains. Credential ` +
                  `injection only runs on TLS-terminated connections, so ` +
                  `this host would receive the placeholder instead of the ` +
                  `credential. Remove it from one of the two lists.`,
              })
            }
          }
        } else if (
          allowedHosts.length > 0 &&
          allowedHosts.every(p =>
            isInjectHostCoveredByAllowedDomains(p, exclude),
          )
        ) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path,
            message:
              `This masked credential has no injectHosts, so it defaults ` +
              `to network.allowedDomains — but ` +
              `network.tlsTerminate.excludeDomains covers every allowed ` +
              `domain, so it could never be injected anywhere. Credential ` +
              `injection only runs on TLS-terminated connections.`,
          })
        }
      }
      if (entry.injectHosts !== undefined && entry.injectHosts.length === 0) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path,
          message:
            `injectHosts is explicitly empty — the credential would be ` +
            `masked but never injected. Omit injectHosts to default to ` +
            `network.allowedDomains, or list the intended hosts.`,
        })
      }
    }
    for (const [idx, v] of (creds.envVars ?? []).entries()) {
      checkMaskedEntry(v, ['credentials', 'envVars', idx])
      // A deny entry unsets the variable inside the sandbox. There is no
      // value to mask, so there is nothing for a source to supply:
      // running a vault command only to throw the result away is never
      // what was meant. Same posture as maskClaims-without-decode below.
      if (v.source !== undefined && v.mode !== 'mask') {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['credentials', 'envVars', idx, 'source'],
          message:
            `source requires mode "mask": a "${v.mode}" entry unsets ` +
            `the variable and has no value to source. Set mode to ` +
            `"mask", or remove source.`,
        })
      }
      // maskClaims names fields inside a decoded payload; without decode
      // there is no payload to look inside — reject the contradiction
      // loudly rather than silently masking nothing.
      if (v.maskClaims !== undefined && v.decode === undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['credentials', 'envVars', idx, 'maskClaims'],
          message:
            `maskClaims requires decode — it names claims inside the ` +
            `decoded payload. Set decode (e.g. "jwt"), or remove ` +
            `maskClaims to mask the whole value.`,
        })
      }
      // Same posture as an explicitly empty injectHosts: "decode but mask
      // no claims" is self-contradictory and almost certainly a mistake.
      if (v.maskClaims !== undefined && v.maskClaims.length === 0) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['credentials', 'envVars', idx, 'maskClaims'],
          message:
            `maskClaims is explicitly empty — no claim would ever be ` +
            `masked. Omit maskClaims to mask the whole token, or list ` +
            `the claims to protect.`,
        })
      }
    }
    for (const [idx, f] of (creds.files ?? []).entries()) {
      checkMaskedEntry(f, ['credentials', 'files', idx])
      // maskClaims names fields inside a decoded payload; without decode
      // there is no payload to look inside — reject the contradiction
      // loudly rather than silently masking nothing.
      if (f.maskClaims !== undefined && f.decode === undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['credentials', 'files', idx, 'maskClaims'],
          message:
            `maskClaims requires decode — it names claims inside the ` +
            `decoded payload. Set decode (e.g. "jwt"), or remove ` +
            `maskClaims to mask the extracted value whole.`,
        })
      }
      // Same posture as an explicitly empty injectHosts: "decode but mask
      // no claims" is self-contradictory and almost certainly a mistake.
      if (f.maskClaims !== undefined && f.maskClaims.length === 0) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['credentials', 'files', idx, 'maskClaims'],
          message:
            `maskClaims is explicitly empty — no claim would ever be ` +
            `masked. Omit maskClaims to mask the whole token, or list ` +
            `the claims to protect.`,
        })
      }
      // Whole-file masking replaces one file's bytes with one sentinel;
      // a directory has no single content to mask. The hard check is at
      // runtime (stat after path normalization) — this catches the obvious
      // syntactic case (trailing slash) early with a clearer error.
      if (f.mode === 'mask' && f.path.endsWith('/')) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['credentials', 'files', idx, 'path'],
          message:
            `Credential mode "mask" applies to a single file, not a ` +
            `directory. Use mode "deny" for "${f.path}", or point at the ` +
            `credential file inside it.`,
        })
      }
      // A `mode: 'deny'` path is unioned into the read-deny set and takes
      // the same glob branches as filesystem.denyRead.
      if (fsEnforced && f.mode === 'deny') {
        addInertSlashedDenyGlobIssue(
          f.path,
          ['credentials', 'files', idx, 'path'],
          ctx,
        )
      }
    }

    // awsPairs entries must reference whole-value masked env vars: the
    // re-signer needs the fake value to BE the sentinel (exact-match
    // trigger on the access key id in the credential scope) and the real
    // value to be the entire secret. extract/decode entries violate both.
    const seenPairVars = new Set<string>()
    for (const [idx, pair] of (creds.awsPairs ?? []).entries()) {
      const vars: Array<[string, string]> = [
        ['accessKeyIdVar', pair.accessKeyIdVar],
        ['secretAccessKeyVar', pair.secretAccessKeyVar],
      ]
      if (pair.sessionTokenVar !== undefined) {
        vars.push(['sessionTokenVar', pair.sessionTokenVar])
      }
      for (const [field, name] of vars) {
        const path = ['credentials', 'awsPairs', idx, field]
        if (seenPairVars.has(name)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path,
            message:
              `"${name}" appears in more than one awsPairs slot (within ` +
              `or across pairs) — each variable can fill exactly one slot.`,
          })
          continue
        }
        seenPairVars.add(name)
        const entry = (creds.envVars ?? []).find(v => v.name === name)
        if (entry === undefined || entry.mode !== 'mask') {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path,
            message:
              `"${name}" does not reference a credentials.envVars entry ` +
              `with mode "mask" — an AWS pair links already-masked ` +
              `variables; add the entry (masking is the opt-in for ` +
              `SigV4 re-signing).`,
          })
        } else if (entry.extract !== undefined || entry.decode !== undefined) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path,
            message:
              `"${name}" uses extract/decode, but an AWS pair member ` +
              `must be masked whole-value: the SigV4 trigger is an ` +
              `exact match of the fake access key id, and the signer ` +
              `needs the entire real value.`,
          })
        }
      }
    }

    // Masked credentials require the TLS-terminated proxy path so the real
    // value is only sent to a cert-verified upstream. allowPlaintextInject
    // is the explicit escape hatch.
    if (
      hasMasked &&
      cfg.network.tlsTerminate === undefined &&
      !creds.allowPlaintextInject
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['credentials'],
        message:
          'Credential masking requires network.tlsTerminate so substitution ' +
          'runs only over a verified TLS connection. Enable tlsTerminate, or ' +
          'set credentials.allowPlaintextInject to opt out (not recommended).',
      })
    }
  })

// Export inferred types
export type MitmProxyConfig = z.infer<typeof MitmProxyConfigSchema>
export type ParentProxyConfig = z.infer<typeof ParentProxyConfigSchema>
export type NetworkConfig = z.infer<typeof NetworkConfigSchema>
export type FilesystemConfig = z.infer<typeof FilesystemConfigSchema>
export type FilesystemPathEntry = z.infer<typeof filesystemPathEntrySchema>
export type CredentialMode = z.infer<typeof credentialModeSchema>
export type CredentialFileConfig = z.infer<typeof CredentialFileConfigSchema>
export type CredentialSourceConfig = z.infer<
  typeof CredentialSourceConfigSchema
>
export type CredentialEnvVarConfig = z.infer<
  typeof CredentialEnvVarConfigSchema
>
export type CredentialsConfig = z.infer<typeof CredentialsConfigSchema>
export type AwsPairConfig = z.infer<typeof AwsPairConfigSchema>
export type Sigv4Config = z.infer<typeof Sigv4ConfigSchema>
export type IgnoreViolationsConfig = z.infer<
  typeof IgnoreViolationsConfigSchema
>
export type RipgrepConfig = z.infer<typeof RipgrepConfigSchema>
export type GitConfig = z.infer<typeof GitConfigSchema>
export type SeccompConfig = z.infer<typeof SeccompConfigSchema>
export type SrtWinConfig = z.infer<typeof SrtWinConfigSchema>
export type WindowsConfig = z.infer<typeof WindowsConfigSchema>
export type SandboxRuntimeConfig = z.infer<typeof SandboxRuntimeConfigSchema>
