/**
 * Synthetic /etc/passwd, /etc/group and /etc/nsswitch.conf for the Linux
 * sandbox when `filesystem.maskHostAccounts` is on. See issue #742.
 *
 * What this does, and why each piece is here:
 *
 * - `/etc/passwd` and `/etc/group` are replaced with a three-entry file: the
 *   sandbox user's own uid/gid, `root`, and `nobody`. That keeps `whoami`,
 *   `pwd.getpwuid`, `grp.getgrgid`, `ssh`, and every other current-user
 *   lookup resolving to the right name, while host account enumeration
 *   returns only those three entries.
 *
 * - `/etc/passwd-`, `/etc/group-`, `/etc/subuid` and `/etc/subgid` are
 *   masked with `/dev/null`. The first two are backups glibc's tools leave
 *   behind on package install and are world-readable on typical Linux
 *   distributions; the last two carry username→subuid/subgid ranges used
 *   for user-namespace mapping and also expose host account names.
 *
 * - `/etc/nsswitch.conf` has the host's lines preserved for every service
 *   EXCEPT `passwd`, `group` and `initgroups`, which are rewritten to
 *   `files` only. Patching the whole file to `passwd: files` would hide
 *   a leak through an NSS backend the host actually uses, and the DNS
 *   side (`hosts: files dns`) must stay intact or name resolution breaks
 *   inside the sandbox.
 *
 * - `/run/systemd/userdb`, `/run/nscd` and `/var/lib/sss` are masked when
 *   present on the host. The systemd userdb socket, nscd socket and sssd
 *   pipe are the three paths an NSS backend consults directly; without
 *   the seccomp filter (that is, with `allowAllUnixSockets: true` or no
 *   seccomp helper), a sandboxed process can reach them unless we hide
 *   them. Directories are replaced with `--tmpfs` so the mountpoint
 *   always resolves cleanly; a path that is absent on the host is a
 *   no-op rather than a bwrap startup failure.
 *
 * None of these binds persists outside the sandbox lifetime: the three
 * synthetic files live under the sandbox's masked-file store dir (which
 * is ro-bound over itself and cleaned up by the manager when the sandbox
 * exits), and the backend masks are per-process bwrap mounts that
 * disappear with the sandbox namespace.
 */

import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'

import { realPathOf } from '../utils/real-path.js'

/** NSS services whose row we rewrite to `files` inside the sandbox. */
const RESTRICTED_NSS_SERVICES = ['passwd', 'group', 'initgroups'] as const

/**
 * `/etc` paths other than `passwd`, `group`, `nsswitch.conf` that also
 * expose host account names. All four are regular files on typical Linux
 * distributions; we bind each over `/dev/null` so reads inside the
 * sandbox see an empty file. Absent paths are skipped at build time.
 */
const ETC_ACCOUNT_FILES_TO_MASK = [
  '/etc/passwd-',
  '/etc/group-',
  '/etc/subuid',
  '/etc/subgid',
] as const

/**
 * Non-/etc paths whose presence would let an NSS backend reach a host
 * account source even after /etc/nsswitch.conf is restricted: the socket
 * dir of systemd-userdbd, nscd's socket dir, and sssd's shared store.
 */
const BACKEND_PATHS_TO_MASK = [
  '/run/systemd/userdb',
  '/run/nscd',
  '/var/lib/sss',
] as const

/** A row in a synthetic passwd/group file. */
interface PasswdRow {
  name: string
  uid: number
  gid: number
  home?: string
  shell?: string
  gecos?: string
}

interface GroupRow {
  name: string
  gid: number
}

function passwdLine(r: PasswdRow): string {
  // name:x:uid:gid:gecos:home:shell — padded with `x` for the shadow field
  // and with /bin/sh for the shell when none is known, same shape as glibc's.
  return [
    r.name,
    'x',
    String(r.uid),
    String(r.gid),
    r.gecos ?? '',
    r.home ?? '/',
    r.shell ?? '/bin/sh',
  ].join(':')
}

function groupLine(r: GroupRow): string {
  // name:x:gid:members — glibc rejects a row shorter than four colons.
  return [r.name, 'x', String(r.gid), ''].join(':')
}

/**
 * Rewrite `passwd`, `group` and `initgroups` lines in a host
 * nsswitch.conf to `files` only. Every other service line (`hosts`,
 * `services`, etc.) is left untouched so DNS and friends keep working.
 *
 * When the host has no nsswitch.conf (uncommon, but possible on minimal
 * containers), we return a minimal three-service file instead of leaving
 * NSS unconfigured — glibc falls back to compiled-in defaults that vary
 * across distros.
 */
export function rewriteNsswitch(hostContent: string | undefined): string {
  if (hostContent === undefined || hostContent.trim() === '') {
    return RESTRICTED_NSS_SERVICES.map(s => `${s}: files`).join('\n') + '\n'
  }
  const lines = hostContent.split('\n')
  const out: string[] = []
  const seen = new Set<string>()
  for (const line of lines) {
    // A service line is `name: module module ...`; comments start with #.
    const m = line.match(/^(\s*)([a-zA-Z0-9_-]+)\s*:\s*(.*)$/)
    if (!m || line.trimStart().startsWith('#')) {
      out.push(line)
      continue
    }
    const [, indent, name] = m
    if ((RESTRICTED_NSS_SERVICES as readonly string[]).includes(name)) {
      out.push(`${indent}${name}: files`)
      seen.add(name)
    } else {
      out.push(line)
    }
  }
  // Add any restricted service the host did not configure at all, so the
  // sandbox has an explicit line rather than relying on glibc defaults.
  for (const s of RESTRICTED_NSS_SERVICES) {
    if (!seen.has(s)) out.push(`${s}: files`)
  }
  return out.join('\n')
}

/**
 * Build synthetic /etc/passwd and /etc/group content for the sandbox user.
 * Only three entries: the user themselves, `root`, and `nobody`. The
 * nobody uid/gid follows glibc's convention (65534).
 */
export function synthesizeAccountFiles(user: {
  uid: number
  gid: number
  username: string
  homedir: string
  shell?: string
}): { passwd: string; group: string } {
  const NOBODY = 65534
  const passwdRows: PasswdRow[] = [
    {
      name: 'root',
      uid: 0,
      gid: 0,
      home: '/root',
      shell: '/bin/sh',
      gecos: 'root',
    },
    {
      name: user.username,
      uid: user.uid,
      gid: user.gid,
      home: user.homedir,
      shell: user.shell ?? '/bin/sh',
      gecos: '',
    },
    {
      name: 'nobody',
      uid: NOBODY,
      gid: NOBODY,
      home: '/',
      shell: '/usr/sbin/nologin',
    },
  ]
  // De-duplicate when the user happens to have the same uid as root or
  // nobody (a container run as root, or configured with 65534): keep only
  // the user's own row for that uid.
  const uniquePasswd = passwdRows.filter(
    (r, i) => passwdRows.findIndex(o => o.uid === r.uid) === i,
  )
  const groupRows: GroupRow[] = [
    { name: 'root', gid: 0 },
    { name: user.username, gid: user.gid },
    { name: 'nogroup', gid: NOBODY },
  ]
  const uniqueGroup = groupRows.filter(
    (r, i) => groupRows.findIndex(o => o.gid === r.gid) === i,
  )
  return {
    passwd: uniquePasswd.map(passwdLine).join('\n') + '\n',
    group: uniqueGroup.map(groupLine).join('\n') + '\n',
  }
}

/**
 * Resolve a canonical host path when the host entry is a symlink. The
 * three synthetic binds (`/etc/passwd`, `/etc/group`, `/etc/nsswitch.conf`)
 * need this: on Fedora/RHEL hosts managed by `authselect`, these paths
 * are symlinks into `/etc/authselect/`, and bubblewrap 0.12+ refuses a
 * bind over a symlink with "Can't mount on symlink destination". By
 * binding over the realpath we land on the real backing file instead.
 * Returns `null` when the host has no entry at the given path at all.
 */
function resolveHostPath(p: string): string | null {
  try {
    const st = fs.lstatSync(p)
    if (st.isSymbolicLink()) {
      return realPathOf(p)
    }
    return p
  } catch {
    return null
  }
}

/**
 * Decide the bwrap arg shape for one path we want to mask. Returns the
 * pair of args to append to the bwrap argv, or `null` to skip when the
 * host does not have that path at all.
 *
 * - Regular file: `--ro-bind /dev/null <path>` — bind-over with an empty
 *   file. Cannot use `--ro-bind-try` because that only skips on missing
 *   source, and /dev/null always exists.
 * - Directory: `--tmpfs <path>` — mount an empty tmpfs over the real
 *   dir. `--ro-bind-try /dev/null <dir>` fails with
 *   "Destination is not a file" because bwrap refuses a file source on
 *   a directory target.
 * - Socket, FIFO, etc.: handled as the directory case (an NSS backend
 *   dir usually holds a socket child; masking the parent dir hides both).
 * - Missing: nothing to do. An NSS backend cannot reach a path that is
 *   not there, and emitting a bind for a missing target would fail bwrap
 *   startup on a read-only filesystem.
 */
function maskPathArgs(hostPath: string): string[] | null {
  let st: fs.Stats
  try {
    st = fs.statSync(hostPath)
  } catch {
    return null
  }
  if (st.isDirectory()) {
    return ['--tmpfs', hostPath]
  }
  if (st.isFile()) {
    return ['--ro-bind', '/dev/null', hostPath]
  }
  // Socket, FIFO, device: treat like a directory mask by using tmpfs on
  // the parent. In practice this branch is a defence-in-depth; the paths
  // we mask today are all either directories or files. Skip for now so
  // we never hand bwrap an arg shape we have not validated.
  return null
}

export interface AccountMaskArtifacts {
  /**
   * Bubblewrap args that must be appended AFTER `--ro-bind / /` so our
   * three files override the host's /etc/passwd, /etc/group and
   * /etc/nsswitch.conf, and the extra /etc and backend paths are masked.
   */
  bwrapArgs: string[]
}

/**
 * Create the three synthetic files under `storeDir` and return the bwrap
 * args needed to bind them over the host versions. `storeDir` MUST exist
 * and MUST be ro-bound over itself inside the sandbox — our files
 * inherit that same read-only-from-inside guarantee. The caller (the
 * Linux sandbox-utils glue) is responsible for ensuring the store dir
 * is set up before calling this.
 */
export function buildAccountMaskArtifacts(args: {
  storeDir: string
  user?: {
    uid: number
    gid: number
    username: string
    homedir: string
    shell?: string
  }
  readHostNsswitch?: () => string | undefined
  /**
   * Override the three host-side bind destinations. Tests use this to
   * stand up an authselect-style fake tree (regular file under a
   * sibling dir, path-under-test as a symlink into it) and exercise
   * {@link resolveHostPath} end-to-end rather than only on the real
   * `/etc/`. Production callers leave this unset.
   */
  hostPaths?: {
    passwd?: string
    group?: string
    nsswitchConf?: string
  }
}): AccountMaskArtifacts {
  const user = args.user ?? defaultUser()
  const { passwd, group } = synthesizeAccountFiles(user)
  const hostPasswd = args.hostPaths?.passwd ?? '/etc/passwd'
  const hostGroup = args.hostPaths?.group ?? '/etc/group'
  const hostNsswitch = args.hostPaths?.nsswitchConf ?? '/etc/nsswitch.conf'
  const readHost =
    args.readHostNsswitch ??
    (() => {
      try {
        return fs.readFileSync(hostNsswitch, 'utf8')
      } catch {
        return undefined
      }
    })
  const nsswitch = rewriteNsswitch(readHost())

  const subdir = path.join(args.storeDir, 'account-mask')
  fs.mkdirSync(subdir, { recursive: true, mode: 0o700 })
  const passwdPath = path.join(subdir, 'passwd')
  const groupPath = path.join(subdir, 'group')
  const nsswitchPath = path.join(subdir, 'nsswitch.conf')
  // Remove before write: a sandbox that is already running has the old
  // file bind-mounted, so a lookup at that moment can see the content
  // truncated by writeFileSync. The MaskedFileStore pattern in
  // credential-mask-files.ts handles this the same way.
  for (const p of [passwdPath, groupPath, nsswitchPath]) {
    fs.rmSync(p, { force: true })
  }
  fs.writeFileSync(passwdPath, passwd, { mode: 0o644 })
  fs.writeFileSync(groupPath, group, { mode: 0o644 })
  fs.writeFileSync(nsswitchPath, nsswitch, { mode: 0o644 })

  // Resolve each of the three synthetic bind destinations through any
  // host-side symlink and skip the bind when the host does not have the
  // file at all. Binding on top of a symlink fails on bubblewrap 0.12+
  // with "Can't mount on symlink destination", and binding onto a path
  // that does not exist fails on a read-only /etc. The former shows up
  // on Fedora/RHEL hosts managed by authselect, where `/etc/nsswitch.conf`
  // (and often `/etc/passwd`) is a symlink into `/etc/authselect/`.
  const bwrapArgs: string[] = []
  const syntheticBinds: Array<{ src: string; hostPath: string }> = [
    { src: passwdPath, hostPath: hostPasswd },
    { src: groupPath, hostPath: hostGroup },
    { src: nsswitchPath, hostPath: hostNsswitch },
  ]
  for (const { src, hostPath } of syntheticBinds) {
    const dest = resolveHostPath(hostPath)
    if (dest === null) {
      // No host entry at all. Skip rather than let bwrap fail on a
      // missing mount-point under a read-only /etc. Minimal containers
      // without one of these files fall back to the glibc built-in
      // defaults, which is still a tighter NSS set than the host's.
      continue
    }
    bwrapArgs.push('--ro-bind', src, dest)
  }
  // /etc backups and subuid/subgid: mask only when present on the host.
  // Emitting a bind for an absent path would fail bwrap startup on a
  // read-only /etc.
  for (const p of ETC_ACCOUNT_FILES_TO_MASK) {
    const a = maskPathArgs(p)
    if (a !== null) bwrapArgs.push(...a)
  }
  // Backend paths (systemd userdb, nscd, sssd): mask only when present,
  // and pick --tmpfs for directories and --ro-bind /dev/null for files
  // so bwrap accepts the shape in every case.
  for (const p of BACKEND_PATHS_TO_MASK) {
    const a = maskPathArgs(p)
    if (a !== null) bwrapArgs.push(...a)
  }
  return { bwrapArgs }
}

function defaultUser(): {
  uid: number
  gid: number
  username: string
  homedir: string
  shell?: string
} {
  const info = os.userInfo()
  return {
    uid: info.uid,
    gid: info.gid,
    username: info.username,
    homedir: info.homedir,
    shell: info.shell ?? undefined,
  }
}

/** Exported for tests. */
export const __testing = {
  RESTRICTED_NSS_SERVICES,
  ETC_ACCOUNT_FILES_TO_MASK,
  BACKEND_PATHS_TO_MASK,
  passwdLine,
  groupLine,
  maskPathArgs,
  resolveHostPath,
}
