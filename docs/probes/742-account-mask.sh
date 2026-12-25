#!/usr/bin/env bash
# Probe for sandbox-runtime #742 — "sandboxed commands can enumerate host
# accounts". Runs inside the sandbox. Tested on Debian/Ubuntu, Alpine
# and systemd-userdb boxes; please extend for ldap/nis/winbind if those
# are in your NSS stack.
#
# Expected with filesystem.maskHostAccounts: true
#   - passwd_total: 3     (user + root + nobody)
#   - group_total:  3
#   - whoami succeeds and prints the sandbox user's name
#   - pwd.getpwuid succeeds and points at the sandbox user's homedir
#   - every "backend" line below prints "no entries" or "module unavailable"
#
# Expected with the flag unset (the leak the report shows)
#   - passwd_total: tens or hundreds (every host account)
#
# The probe never prints the content of a leaked row; only the count, so
# the output is safe to paste in a comment on a public issue.
#
# Usage, from the host:
#   srt --settings probe.json bash docs/probes/742-account-mask.sh
# where probe.json carries, at minimum:
#   { "filesystem": { "maskHostAccounts": true, "allowWrite": [] } }

set -u  # not -e: we WANT every check to run so one failure does not hide the rest

echo "=========================================================="
echo "sandbox-runtime #742 account-mask probe  —  $(date -Is)"
echo "=========================================================="
echo

echo "## /etc/passwd + /etc/group"
printf '  passwd_total:   '; getent passwd 2>/dev/null | wc -l
printf '  group_total:    '; getent group  2>/dev/null | wc -l
echo
echo "## current-user resolution  (must still work)"
printf '  whoami:         '; whoami 2>&1 || true
if command -v python3 >/dev/null 2>&1; then
  printf '  pwd.getpwuid:   '
  python3 -c 'import pwd,os,sys
try:
  u = pwd.getpwuid(os.getuid())
  print(f"{u.pw_name}  home={u.pw_dir}  shell={u.pw_shell}")
except KeyError as e:
  print(f"FAIL  {e}"); sys.exit(1)
' 2>&1 || true
fi

echo
echo "## NSS backends queried DIRECTLY"
# -s SERVICE:MODULE asks getent to use ONLY that module for that service.
# `files` must return our synthetic file. `systemd` and `sss` must be
# empty or an error inside the sandbox — if they return host accounts,
# the mask is ineffective and this probe fails for that backend. The
# row content itself is never printed; only the row count.
for mod in files systemd sss ldap; do
  printf '  passwd:%-8s  ' "$mod"
  if out=$(getent -s "passwd:$mod" passwd 2>&1); then
    if [[ -z "$out" ]]; then
      echo 'no entries (ok)'
    else
      n=$(printf '%s\n' "$out" | wc -l)
      if [[ "$mod" == files && "$n" -le 3 ]]; then
        echo "$n entries (ok)"
      else
        echo "$n entries  (!!!  LEAK; row content suppressed)"
      fi
    fi
  else
    # getent exits non-zero if the module is not configured; that's fine.
    echo 'module unavailable (ok)'
  fi
done

echo
echo "## nsswitch.conf passwd/group lines inside the sandbox"
grep -E '^(passwd|group|initgroups|hosts):' /etc/nsswitch.conf 2>/dev/null \
  | sed 's/^/  /' \
  || echo '  (no /etc/nsswitch.conf)'

echo
echo "## /etc account-leak files"
for p in /etc/passwd- /etc/group- /etc/subuid /etc/subgid; do
  if [[ -e "$p" ]]; then
    n=$(wc -l < "$p" 2>/dev/null || echo 0)
    # Masked /dev/null is a character device of size 0.
    kind=$(stat -c '%F' "$p" 2>/dev/null || echo unknown)
    if [[ "$kind" == "character special file" ]] || [[ "$n" -eq 0 ]]; then
      echo "  $p: masked (ok, 0 lines)"
    else
      echo "  $p: $n line(s)  (!!!  LEAK; content suppressed)"
    fi
  else
    echo "  $p: absent (ok)"
  fi
done

echo
echo "## Backend paths that would reach a host account source"
for p in /run/systemd/userdb /run/nscd /var/lib/sss; do
  if [[ -e "$p" ]]; then
    kind=$(stat -c '%F' "$p" 2>/dev/null || echo unknown)
    # When our opt-in is on, directory paths are --tmpfs mounts, which
    # show up as empty directories; file paths are ro-bound to /dev/null
    # and show up as character special files.
    if [[ "$kind" == "character special file" ]]; then
      echo "  $p: masked (ok, ro-bound to /dev/null)"
    elif [[ -d "$p" ]]; then
      n=$(find "$p" -maxdepth 1 -mindepth 1 2>/dev/null | wc -l)
      if [[ "$n" -eq 0 ]]; then
        echo "  $p: $kind, empty (ok, tmpfs mount)"
      else
        echo "  $p: $kind, $n entry(ies)  (!!!  should be masked)"
      fi
    else
      echo "  $p: $kind  (!!!  should be masked)"
    fi
  else
    echo "  $p: absent (ok)"
  fi
done

echo
echo "## Done."
