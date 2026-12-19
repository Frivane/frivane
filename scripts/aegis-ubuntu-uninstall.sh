#!/usr/bin/env bash
# aegis-ubuntu-uninstall.sh — destructive Ubuntu/Debian aegis-client purge.
#
# Detects how aegis-client was installed (apt repo vs bootstrap-install.sh
# vs source build) and runs the matching purge. Then verifies the listed
# client installation paths, units and networking checks. Purge erases the
# device key and the saved enrollment archive; release-floor state stays.
# Success is not a claim that every custom path on the host was erased.
# Emits structured `verify=...` lines
# that callers (and the contract test) can grep.
#
# The scope is strictly the client role. A co-located aegis-server install is
# preserved. Designed to be copied to a remote host and run by
# scripts/aegis-full-ubuntu-live-drill.sh with RUN_UNINSTALL=1.
#
# Usage:
#   sudo bash aegis-ubuntu-uninstall.sh purge
#   sudo bash aegis-ubuntu-uninstall.sh verify     # non-destructive scoped check
# Without inspection privileges, verify fails as unmeasured rather than PASS.
#
# Exit codes:
#   0  purge + verify PASS
#   1  verify found leftover state
#   2  argument error
#   3  no install detected (verify also clean — vacuously PASS)
#   4  retained identity journal rolled back; purge not performed (review before retry)
#
# Env overrides (for contract test):
#   AEGIS_UNINSTALL_SKIP_ROOT_CHECK=1   bypass EUID gate
#   AEGIS_UNINSTALL_PURGE_HELPER=...    override path to purge-installed-aegis.sh
#   AEGIS_UNINSTALL_FAKE_ROOT=DIR       prefix all paths with DIR (for sandboxed test)
#   AEGIS_UNINSTALL_FAKE_RPM_CLIENT=absent  fake root only: no aegis-client in the RPM database

set -uo pipefail

ACTION="${1:-purge}"

if [[ $# -eq 1 && ( "$1" == "--help" || "$1" == "-h" ) ]]; then
    echo "Usage: aegis-ubuntu-uninstall.sh [purge|verify]"
    echo "purge removes the client installation and erases the device key."
    echo "verify makes no changes. The release floor stays; success is not full erasure."
    echo "Exit 4: retained identity journal rolled back; purge not performed. Review before retry."
    exit 0
fi
if [[ $# -gt 1 ]]; then
    echo "FATAL: expected at most one action; see --help" >&2
    exit 2
fi
if [[ "${ACTION}" != "purge-preflight" && "${ACTION}" != "purge" && "${ACTION}" != "verify" && "${ACTION}" != "package-handoff" &&
      "${ACTION}" != "package-handoff-preflight" ]]; then
    echo "FATAL: action must be 'purge' or 'verify' (got: ${ACTION})" >&2
    exit 2
fi

if [[ "${ACTION}" == "purge-preflight" || "${ACTION}" == "purge" || "${ACTION}" == "package-handoff" ||
      "${ACTION}" == "package-handoff-preflight" ]]; then
    if [[ "${EUID}" -ne 0 && -z "${AEGIS_UNINSTALL_SKIP_ROOT_CHECK:-}" ]]; then
        echo "FATAL: purge action must run under sudo/root" >&2
        exit 2
    fi
fi

ROOT_PREFIX="${AEGIS_UNINSTALL_FAKE_ROOT:-}"
# verify and a refused purge keep this at preserve. A completed purge sets erase.
IDENTITY_RETENTION=preserve
PURGE_HELPER="${AEGIS_UNINSTALL_PURGE_HELPER:-}"
# Set only by the explicit device route below; never inherited.
EXPLICIT_DEVICE_ROLE=0
# Set only by the package handoff for the legacy full-wide-tun role (root or
# the F20 split) after its legacy TUN guard was released; never inherited.
EXPLICIT_LEGACY_ROLE=0
# Set only after the AUTO V2 coordinator completed its typed removal below;
# never inherited. Its PASS still requires the shared erasure and verify.
V2_ROUTE_COMPLETED=0
# Set only by this run, never inherited: guard recovery, and a sentence already printed.
GUARD_RECOVERED=0
STATE_REPORTED=0
if [[ -n "${ROOT_PREFIX}" ]]; then
    if [[ "${ROOT_PREFIX}" != /* || ! -d "${ROOT_PREFIX}" ]]; then
        echo "FATAL: fake root must be an existing absolute directory" >&2
        exit 2
    fi
    ROOT_PREFIX="$(cd "${ROOT_PREFIX}" && pwd -P)"
    if [[ "${ROOT_PREFIX}" == "/" ]]; then
        echo "FATAL: / is not a fake root" >&2
        exit 2
    fi
fi

# The native EL package database owns removal even if dpkg tools were added
# for packaging. Debian/Ubuntu retain their existing route and commands.
native_rpm_system() {
    [[ -z "${ROOT_PREFIX}" && -f /etc/redhat-release &&
       -x /usr/bin/rpm && -x /usr/bin/dnf ]]
}

# Empty only when bash reads this wrapper from standard input (the documented
# recovery). Every script-relative lookup below is then skipped, never taken
# from the working directory.
WRAPPER_SOURCE="${BASH_SOURCE[0]-}"

# The fixed copies of a packaged helper file, in order: the installed helper,
# the active journal's retained copy, the passive journal's retained tree.
# Prints the first present one; its checks are the caller's.
first_fixed_copy() {
    local candidate
    for candidate in /usr/local/lib/aegis/helpers /var/lib/aegis-auto-uninstall/recovery \
            /var/lib/aegis-auto-uninstall/recovery/helpers; do
        candidate="${ROOT_PREFIX}${candidate}/$1"
        if [[ -e "${candidate}" || -L "${candidate}" ]]; then
            printf '%s\n' "${candidate}"
            return 0
        fi
    done
    return 1
}

# Every component of the path up to / is no link, is owned by root or the
# caller, and is not group or world writable; above the leaf, a root-owned
# sticky directory may be.
trusted_root_path() {
    local module="$1" walk owner mode current
    current="$(id -u)"
    walk="${module}"
    while [[ "${walk}" != / ]]; do
        [[ ! -L "${walk}" ]] || return 1
        if [[ "${OSTYPE:-}" == darwin* ]]; then
            owner="$(stat -f %u "${walk}")"
            mode="$(stat -f %Op "${walk}")"
        else
            owner="$(stat -c %u "${walk}")"
            mode="$(stat -c %a "${walk}")"
        fi
        [[ "${owner}" == 0 || "${owner}" == "${current}" ]] || return 1
        if (( (8#$mode & 022) != 0 )); then
            [[ "${owner}" == 0 && "${walk}" != "${module}" ]] && (( (8#$mode & 01000) != 0 )) || return 1
        fi
        walk="${walk%/*}"
        [[ -n "${walk}" ]] || walk=/
    done
}

# A retry after an interrupted retaining purge is rollback-only. In particular,
# do not let this wrapper erase the identity after the coordinator recovered it.
if [[ "${ACTION}" == purge ]] &&
   [[ -e "${ROOT_PREFIX}/var/lib/aegis-retain-identity/active" ||
      -L "${ROOT_PREFIX}/var/lib/aegis-retain-identity/active" ||
      -e "${ROOT_PREFIX}/var/lib/aegis-retain-identity/done" ||
      -L "${ROOT_PREFIX}/var/lib/aegis-retain-identity/done" ||
      -L "${ROOT_PREFIX}/var/lib/aegis-retain-identity" ]]; then
    recovery_helper="${PURGE_HELPER:-${ROOT_PREFIX}/usr/local/lib/aegis/helpers/purge-installed-aegis.sh}"
    if [[ ! -e "${recovery_helper}" && ! -L "${recovery_helper}" && -n "${WRAPPER_SOURCE}" ]]; then
        recovery_helper="$(dirname "${WRAPPER_SOURCE}")/purge-installed-aegis.sh"
    fi
    if [[ ! -f "${recovery_helper}" || -L "${recovery_helper}" ]]; then
        echo 'FATAL: retained identity recovery helper unavailable; uninstall refused' >&2
        exit 1
    fi
    recovery_output="$(AEGIS_PURGE_ROOT="${ROOT_PREFIX:-/}" bash "${recovery_helper}" client --force)"
    recovery_rc=$?
    if [[ "${recovery_rc}" != 4 ]] ||
       ! grep -q '^retained_identity=recovered purge=not-performed ' <<< "${recovery_output}"; then
        echo 'FATAL: retained identity recovery incomplete; uninstall refused' >&2
        exit 1
    fi
    printf '%s\n' "${recovery_output}"
    exit 4
fi

# Run after rollback-only recovery, but before the early AUTO route can clear
# locks, opt out of the gateway, stop actors or delete backup residue.
if [[ "${ACTION}" == purge && -n "${WRAPPER_SOURCE}" && "${WRAPPER_SOURCE}" == "$0" ]]; then
    bash "${WRAPPER_SOURCE}" purge-preflight || exit $?
fi
# Standard input cannot be run again. The same preflight then runs the first
# fixed copy of this wrapper by a held descriptor, as the AUTO preflight does,
# after the same owner and mode walk; that copy finds its own sibling module.
if [[ "${ACTION}" == purge && -z "${WRAPPER_SOURCE}" ]]; then
    preflight_copy="$(first_fixed_copy aegis-ubuntu-uninstall.sh)" &&
        [[ -f "${preflight_copy}" && ! -L "${preflight_copy}" ]] &&
        trusted_root_path "${preflight_copy}" &&
        exec {preflight_fd}<"${preflight_copy}" || {
        echo 'FATAL: purge preflight copy unavailable for the standard-input recovery; uninstall refused' >&2
        exit 1
    }
    bash "/proc/self/fd/${preflight_fd}" purge-preflight || exit $?
    exec {preflight_fd}<&-
fi

# Keep this custody routine byte-identical to purge-installed-aegis.sh except
# for the wrapper root and dry-run handling. Both paths preflight the fixed tree.
cleanup_auto_runtime_logs() {
  local action="$1"
  [[ "$action" == check || "$action" == delete ]] || return 2
  python3 - "${ROOT_PREFIX:-/}" "$action" <<'PY_AUTO_LOG_CUSTODY'
import grp
import os
import pwd
import stat
import sys

base, action = sys.argv[1:]
if not os.path.isabs(base) or (base != '/' and not os.path.isdir(base)):
    raise SystemExit('AUTO log cleanup: invalid root')
fake = base != '/'
root_uid, root_gid = (os.geteuid(), os.getegid()) if fake else (0, 0)
flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

def fail(message):
    raise SystemExit('AUTO log cleanup refused: ' + message)

def checked_dir(fd, name, uid, gid, exact_mode=None):
    try:
        item = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(item.st_mode) or item.st_uid != uid or item.st_gid != gid:
        fail('untrusted directory ' + name)
    mode = stat.S_IMODE(item.st_mode)
    if (exact_mode is not None and mode != exact_mode) or mode & 0o022:
        fail('unsafe directory mode ' + name)
    child = os.open(name, flags, dir_fd=fd)
    opened = os.fstat(child)
    if (opened.st_dev, opened.st_ino) != (item.st_dev, item.st_ino):
        os.close(child)
        fail('directory changed ' + name)
    return child

def checked_file(fd, uid, gid):
    name = 'runtime-events.jsonl'
    try:
        item = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(item.st_mode) or item.st_nlink != 1
            or item.st_uid != uid or item.st_gid != gid
            or stat.S_IMODE(item.st_mode) & 0o022):
        fail('untrusted log file')
    return (item.st_dev, item.st_ino)

# In a fake root, all operations remain beneath its already resolved prefix.
# Its fixture owner stands in for both root and the service account.
fd = os.open('/', flags)
try:
    parts = [p for p in os.path.normpath(base).split('/') if p] if fake else []
    for part in parts:
        next_fd = os.open(part, flags, dir_fd=fd)
        os.close(fd)
        fd = next_fd
    if fake:
        fixture = os.fstat(fd)
        if fixture.st_uid != root_uid or fixture.st_gid != root_gid or stat.S_IMODE(fixture.st_mode) & 0o022:
            fail('unsafe fake root')
    var_fd = checked_dir(fd, 'var', root_uid, root_gid)
    if var_fd is None:
        raise SystemExit(0)
    lib_fd = checked_dir(var_fd, 'lib', root_uid, root_gid)
    if lib_fd is None:
        raise SystemExit(0)
    logs_fd = checked_dir(lib_fd, 'aegis-client-logs', root_uid, root_gid, 0o755)
    if logs_fd is None:
        raise SystemExit(0)
    if set(os.listdir(logs_fd)) - {'root', 'service'}:
        fail('foreign entry in log root')
    service_uid, service_gid = root_uid, root_gid
    if fake and os.geteuid() == 0:
        # Root-run filesystem controls can model a distinct service identity.
        service_uid = int(os.environ.get('AEGIS_AUTO_LOG_FIXTURE_SVC_UID', root_uid))
        service_gid = int(os.environ.get('AEGIS_AUTO_LOG_FIXTURE_SVC_GID', root_gid))
        if service_uid < 0 or service_gid < 0:
            fail('invalid fixture service identity')
    if not fake and 'service' in os.listdir(logs_fd):
        try:
            account = pwd.getpwnam('aegis-svc')
            group = grp.getgrnam('aegis-svc')
        except KeyError:
            fail('service account or group missing')
        service_uid, service_gid = account.pw_uid, account.pw_gid
        if (account.pw_name != 'aegis-svc' or not 0 < service_uid < 1000
                or service_gid == 0 or service_gid != group.gr_gid
                or group.gr_name != 'aegis-svc' or group.gr_mem != []
                or account.pw_dir != '/var/lib/aegis-client'
                or account.pw_shell != '/usr/sbin/nologin'
                or os.getgrouplist('aegis-svc', service_gid) != [service_gid]):
            fail('untrusted service account')
    children = []
    for name, uid, gid in (('root', root_uid, root_gid),
                           ('service', service_uid, service_gid)):
        child = checked_dir(logs_fd, name, uid, gid, 0o700)
        if child is None:
            continue
        if set(os.listdir(child)) - {'runtime-events.jsonl'}:
            fail('foreign entry in ' + name)
        present = checked_file(child, uid, gid)
        children.append((name, child, uid, gid, present))
    if action == 'delete':
        # Complete a second all-children identity check before the first unlink.
        parent_now = os.stat('aegis-client-logs', dir_fd=lib_fd,
                             follow_symlinks=False)
        if (not stat.S_ISDIR(parent_now.st_mode)
                or parent_now.st_uid != root_uid or parent_now.st_gid != root_gid
                or stat.S_IMODE(parent_now.st_mode) != 0o755
                or (parent_now.st_dev, parent_now.st_ino) !=
                   (os.fstat(logs_fd).st_dev, os.fstat(logs_fd).st_ino)):
            fail('log root changed')
        if set(os.listdir(logs_fd)) != {item[0] for item in children}:
            fail('log root changed')
        for name, child, uid, gid, present in children:
            current_dir = os.stat(name, dir_fd=logs_fd, follow_symlinks=False)
            if (not stat.S_ISDIR(current_dir.st_mode)
                    or current_dir.st_uid != uid or current_dir.st_gid != gid
                    or stat.S_IMODE(current_dir.st_mode) != 0o700
                    or (current_dir.st_dev, current_dir.st_ino) !=
                       (os.fstat(child).st_dev, os.fstat(child).st_ino)):
                fail('log directory changed ' + name)
            expected = {'runtime-events.jsonl'} if present is not None else set()
            if set(os.listdir(child)) != expected:
                fail('log directory changed ' + name)
            if checked_file(child, uid, gid) != present:
                fail('log file changed ' + name)
        for name, child, uid, gid, present in children:
            if present is not None:
                os.unlink('runtime-events.jsonl', dir_fd=child)
            os.rmdir(name, dir_fd=logs_fd)
        os.rmdir('aegis-client-logs', dir_fd=lib_fd)
finally:
    os.close(fd)
PY_AUTO_LOG_CUSTODY
}

stop_client_before_log_cleanup() {
    [[ -n "${ROOT_PREFIX}" ]] && return 0
    command -v systemctl >/dev/null 2>&1 || {
        echo 'ERROR: cannot inspect client unit before AUTO log cleanup' >&2
        return 1
    }
    # A refused start (recorded drift) leaves the unit failed, and stop keeps that
    # state. Only the fresh readback proves the unit absent or fully inactive.
    systemctl stop aegis-client.service 2>/dev/null || true; systemctl reset-failed aegis-client.service 2>/dev/null || true
    local status load='' active='' sub='' main='' control=''
    status="$(systemctl show aegis-client.service --no-pager \
        -p LoadState -p ActiveState -p SubState -p MainPID -p ControlPID)" || return 1
    local key value
    while IFS='=' read -r key value; do
        case "$key" in
            LoadState) [[ -z "$load" ]] || return 1; load="$value" ;;
            ActiveState) [[ -z "$active" ]] || return 1; active="$value" ;;
            SubState) [[ -z "$sub" ]] || return 1; sub="$value" ;;
            MainPID) [[ -z "$main" ]] || return 1; main="$value" ;;
            ControlPID) [[ -z "$control" ]] || return 1; control="$value" ;;
            '') ;;
            *) return 1 ;;
        esac
    done <<< "$status"
    if [[ ( "$load" == loaded || "$load" == not-found ) &&
          "$active" == inactive && "$sub" == dead &&
          "$main" == 0 && "$control" == 0 ]]; then
        return 0
    fi
    echo 'ERROR: client unit state is indeterminate or active; AUTO logs retained' >&2
    return 1
}

# During dpkg purge the packaged coordinator may disappear after prerm while
# the terminal journal and its private recovery sources remain. Authenticate
# the retained source before executing it; the coordinator then replays the
# exact terminal chain and partial dpkg state. Parameters 2/3 are fixed root
# uid/gid in production and permit an unprivileged fixture in contract tests.
verified_v2_recovery_source() {
    /usr/bin/python3 -I -B - "$1" "${2:-0}" "${3:-0}" <<'PY_V2_RECOVERY'
import hashlib
import json
import os
import stat
import sys

path, uid, gid = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
names = ("aegis_installer_auto_v2.py", "aegis_auto_uninstall_journal.py",
         "resume-command.txt")
flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
def need(condition):
    if not condition:
        raise ValueError("AUTO V2 retained source refused")
def file_bytes(parent, name, maximum):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                 os.O_CLOEXEC, dir_fd=parent)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == uid and
             info.st_gid == gid and stat.S_IMODE(info.st_mode) == 0o600 and
             info.st_nlink == 1 and 0 < info.st_size <= maximum)
        raw = os.read(fd, maximum + 1)
        need(len(raw) == info.st_size)
        return raw
    finally:
        os.close(fd)
need(path.startswith("/") and "/../" not in path and not path.endswith("/.."))
parts = [part for part in path.split("/") if part]
need(len(parts) >= 2 and parts[-2:] == ["aegis-auto-uninstall", "recovery"])
fd = os.open("/", flags)
try:
    for index, part in enumerate(parts):
        need(part not in (".", ".."))
        child = os.open(part, flags, dir_fd=fd)
        info = os.fstat(child)
        ancestors = index < len(parts) - 2
        owner_ok = (info.st_uid == uid and info.st_gid == gid) or \
            (ancestors and uid != 0 and info.st_uid == info.st_gid == 0)
        mode = stat.S_IMODE(info.st_mode)
        mode_ok = not mode & 0o022 or \
            (ancestors and uid != 0 and info.st_uid == 0 and mode & stat.S_ISVTX)
        need(stat.S_ISDIR(info.st_mode) and owner_ok and mode_ok)
        if index >= len(parts) - 2:
            need(stat.S_IMODE(info.st_mode) == 0o700)
        os.close(fd)
        fd = child
    raw = file_bytes(fd, "recovery-manifest.json", 8192)
    def pairs(items):
        result = dict(items)
        need(len(result) == len(items))
        return result
    manifest = json.loads(raw, object_pairs_hook=pairs)
    module = "lib/aegis-ubuntu-manual-purge.sh"
    with_module = isinstance(manifest, dict) and set(manifest) == {
        *names, "purge-installed-aegis.sh", "aegis-ubuntu-uninstall.sh", module}
    modern = with_module or (isinstance(manifest, dict) and set(manifest) == {
        *names, "purge-installed-aegis.sh", "aegis-ubuntu-uninstall.sh"})
    passive = (modern and "helpers" in os.listdir(fd)) or (
        isinstance(manifest, dict) and set(manifest) == {*names, "purge-installed-aegis.sh"})
    if modern:
        names = (*names, "purge-installed-aegis.sh", "aegis-ubuntu-uninstall.sh")
    elif passive:
        names = (*names, "purge-installed-aegis.sh")
    allowed = {*names, "recovery-manifest.json", *(("lib",) if with_module else ())}
    if passive:
        allowed.add("helpers")
        # An interrupted pre-deletion copy can retain failed siblings. They
        # are never execution sources; the coordinator verifies helpers/.
        allowed.update(name for name in os.listdir(fd) if
                       name.startswith("failed-helpers-") and len(name) == 47)
    need(set(os.listdir(fd)) == allowed)
    need(isinstance(manifest, dict) and
         set(manifest) == {*names, *((module,) if with_module else ())} and
         json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                    ensure_ascii=True).encode() == raw)
    for name in names:
        digest = manifest[name]
        need(isinstance(digest, str) and len(digest) == 64 and
             all(ch in "0123456789abcdef" for ch in digest) and
             hashlib.sha256(file_bytes(fd, name, 4 << 20)).hexdigest() == digest)
    if with_module:
        library = os.open("lib", flags, dir_fd=fd)
        try:
            info = os.fstat(library)
            need(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and
                 info.st_gid == gid and stat.S_IMODE(info.st_mode) == 0o700 and
                 os.listdir(library) == [module.split("/")[1]])
            digest = manifest[module]
            need(isinstance(digest, str) and len(digest) == 64 and
                 all(ch in "0123456789abcdef" for ch in digest) and
                 hashlib.sha256(file_bytes(library, module.split("/")[1],
                                           4 << 20)).hexdigest() == digest)
        finally:
            os.close(library)
    need(b"ssh HOST 'sudo bash -s -- purge' < "
         b"scripts/aegis-ubuntu-uninstall.sh\n" in
         file_bytes(fd, "resume-command.txt", 8192))
    # Read the terminal receipts from the journal's parent before executing
    # source. Their semantic chain is rechecked by the coordinator itself.
    parent = os.open("..", flags, dir_fd=fd)
    try:
        if passive:
            intent = json.loads(file_bytes(parent, "intent.json", 8192), object_pairs_hook=pairs)
            need(isinstance(intent, dict) and intent.get("schema") ==
                 "aegis_auto_v2_passive_package_removal_v1")
            payload = file_bytes(parent, "passive-payload.json", 128 << 10)
            need(hashlib.sha256(payload).hexdigest() == intent.get("payload_sha256"))
        else:
            file_bytes(parent, "package-handoff.json", 8192)
            file_bytes(parent, "generic-purged.json", 8192)
    finally:
        os.close(parent)
    print(path + "/aegis_installer_auto_v2.py")
finally:
    os.close(fd)
PY_V2_RECOVERY
}

# Device guard without any AUTO ownership: no AUTO control namespace, install,
# policy, stop or passive record and no AUTO uninstall journal. A guard
# recovery split marker is the guard's own retry receipt, not AUTO, only with
# the guard's exact content (as the monitor and the capture verifier require).
explicit_device_role() {
    [[ -z "${ROOT_PREFIX}" ]] || return 1
    [[ -f /var/lib/aegis-install/client/device-guard.conf &&
       ! -L /var/lib/aegis-install/client/device-guard.conf ]] || return 1
    local split=/var/lib/aegis-install/client/device-guard.conf.auto-lease-split
    if [[ -e "${split}" || -L "${split}" ]]; then
        [[ -f "${split}" && ! -L "${split}" ]] || return 1
        cmp -s -- "${split}" <(printf 'capture-recovery-in-progress-v1\n') || return 1
    fi
    local selected
    for selected in \
        /var/lib/aegis-auto/control \
        /var/lib/aegis-install/client/auto-guardian-install.json \
        /var/lib/aegis-install/client/auto-guard-first-arm.json \
        /var/lib/aegis-install/client/auto-guardian-policy.json \
        /var/lib/aegis-install/client/auto-stop-intent.json \
        /var/lib/aegis-install/client/auto-stage-owner.json \
        /var/lib/aegis-install/client/auto-guard-rotation-intent.json \
        /var/lib/aegis-auto/fresh-passive-abort-current.json \
        /var/lib/aegis-install/client/auto-device-guard-stage.json \
        /var/lib/aegis-install/client/terminal-migrations \
        /etc/aegis-auto-terminal-source.json \
        /etc/aegis-auto-terminal-store.json \
        /usr/lib/systemd/system-shutdown/aegis-auto-terminal-hook \
        /var/lib/aegis-auto-uninstall; do
        [[ ! -e "${selected}" && ! -L "${selected}" ]] || return 1
    done
    ! compgen -G '/var/lib/aegis-install/client/auto-guardian-install-passive-*.json' >/dev/null
}

# The guard's own network manager (manager= of the retained, now disarmed
# state). A start refused by a drifted guard leaves it failed (its bind hook
# refused) or inactive (its Requires= guard failed) after the guard recovery
# removed its drop-in; restart only that unit and only when it is down.
restore_guard_network_manager() {
    local unit state
    unit="$(sed -n 's/^manager=//p' /var/lib/aegis-install/client/device-guard.conf 2>/dev/null | head -n 1)"
    [[ "${unit}" == systemd-networkd.service || "${unit}" == NetworkManager.service ]] || return 0
    state="$(systemctl show "${unit}" -p ActiveState --value 2>/dev/null)"
    [[ "${state}" == failed || "${state}" == inactive ]] || return 0
    if [[ "${state}" == failed ]]; then systemctl reset-failed "${unit}" || return 1; fi
    systemctl restart "${unit}" || return 1
    systemctl is-active --quiet "${unit}" || return 1
    echo "recover=manager_restarted unit=${unit} was=${state}"
}

# The release copy holding the installed version's .deb, in this order: an
# explicit absolute AEGIS_UNINSTALL_RELEASE_DIR; the copy this uninstaller
# ships in (…/scripts/..); for the installed helpers copy
# (/usr/local/lib/aegis/helpers, no release copy next to it) the release copy
# the install ran from, as its install manifest records it. Restored units
# match the prerm EXPECTED roster; a sibling .sha256 is not a trust anchor.
release_packages_dir() {
    local root="" recorded manifest=/var/lib/aegis-install/client/install-manifest.json
    local hint='run the release copy'"'"'s scripts/aegis-ubuntu-uninstall.sh or set AEGIS_UNINSTALL_RELEASE_DIR=/path/to/release'
    if [[ -n "${AEGIS_UNINSTALL_RELEASE_DIR:-}" ]]; then
        [[ "${AEGIS_UNINSTALL_RELEASE_DIR}" == /* && -d "${AEGIS_UNINSTALL_RELEASE_DIR}/packages" ]] || {
            echo "ERROR: AEGIS_UNINSTALL_RELEASE_DIR must be the absolute path of a release copy with packages/" >&2
            return 1
        }
        root="${AEGIS_UNINSTALL_RELEASE_DIR}"
    else
        if [[ -n "${WRAPPER_SOURCE}" ]]; then
            root="$(cd "$(dirname "${WRAPPER_SOURCE}")/.." && pwd -P)" || return 1
        fi
        if [[ ! -d "${root}/packages" ]]; then
            root=""
            if [[ -f "${manifest}" && ! -L "${manifest}" ]]; then
                recorded="$(python3 -I -c 'import json, sys
value = json.load(open(sys.argv[1], encoding="utf-8")).get("bundle_manifest_path")
print(value if isinstance(value, str) and "\n" not in value else "")' "${manifest}" 2>/dev/null)" || recorded=""
                if [[ "${recorded}" == /*/bundle.manifest.json && -d "${recorded%/bundle.manifest.json}/packages" ]]; then
                    root="${recorded%/bundle.manifest.json}"
                fi
            fi
            if [[ -z "${root}" ]]; then
                apt_cache_release_dir && return 0
                echo "ERROR: no release copy found for this uninstaller; ${hint}" >&2
                return 1
            fi
        fi
    fi
    printf '%s/packages\n' "$(cd "${root}" && pwd -P)"
}

# apt keeps the installed revision here when the package was fetched or
# staged into the cache. Epochs are stored with %3a. A sibling .sha256 is
# ignored: it can name a different file, and apt never writes one.
apt_cache_release_dir() {
    local version arch cache plain encoded
    version="$(dpkg-query --show --showformat='${Version}' frivane-client 2>/dev/null)" || return 1
    arch="$(dpkg --print-architecture 2>/dev/null)" || return 1
    [[ "${version}" =~ ^[A-Za-z0-9.+:~_-]{1,128}$ && "${arch}" =~ ^[a-z0-9-]{1,32}$ ]] || return 1
    cache="${ROOT_PREFIX}/var/cache/apt/archives"
    plain="${cache}/frivane-client_${version}_${arch}.deb"
    encoded="${cache}/frivane-client_${version//:/%3a}_${arch}.deb"
    if ! { [[ -f "${plain}" && ! -L "${plain}" ]] || [[ -f "${encoded}" && ! -L "${encoded}" ]]; }; then
        return 1
    fi
    printf '%s\n' "${cache}"
}

# A deb apt's signed package index lists must match that index. No index
# entry is not a failure: dpkg -i and a local release copy have none, and
# every restored unit is still bound to the prerm EXPECTED roster.
deb_matches_signed_apt_index() {
    local deb="$1" version="$2" arch="$3" verdict
    [[ -f "${deb}" && ! -L "${deb}" ]] || return 1
    verdict=$(python3 -I -B - "${deb}" "${version}" "${arch}" <<'PY'
import hashlib, os, re, sys
from pathlib import Path
deb, version, arch = sys.argv[1:]
lists = Path("/var/lib/apt/lists")
if lists.is_symlink() or not lists.is_dir():
    print("absent")
    raise SystemExit(0)
digest = hashlib.sha256(Path(deb).read_bytes()).hexdigest()
found = False
for path in sorted(lists.iterdir()):
    if path.is_symlink() or not path.is_file():
        continue
    match = re.fullmatch(r"(.+_dists_[^_]+)_.*_Packages", path.name)
    if match is None:
        continue
    release = lists / (match.group(1) + "_InRelease")
    signed = lists / (match.group(1) + "_Release.gpg")
    if (release.is_symlink() or not release.is_file()) and (signed.is_symlink() or not signed.is_file()):
        continue
    # A stanza for aegis-client contains these bytes; an index without them
    # (all of Ubuntu's) cannot match. Skip it before decoding every line:
    # 139 MB of indexes took 2.2 s per call (CHG-2026-11-15-HANDOFF-SPEED).
    if b"aegis-client" not in path.read_bytes():
        continue
    text = path.read_text(encoding="utf-8", errors="replace")
    stanza = {}
    def consider(row):
        global found
        if (row.get("Package") == "frivane-client" and row.get("Version") == version and
                row.get("Architecture") == arch):
            found = True
            if row.get("SHA256") != digest:
                print("mismatch")
                raise SystemExit(0)
    for line in text.splitlines() + [""]:
        if not line.strip():
            consider(stanza)
            stanza = {}
            continue
        if line.startswith(" ") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        stanza[key] = value.strip()
print("match" if found else "absent")
PY
) || return 1
    case "${verdict}" in
        absent|match) return 0 ;;
    esac
    echo "ERROR: the .deb does not match the signed apt index (${deb})" >&2
    return 1
}

# Private staging cache of one package-handoff process (CHG-2026-11-15-
# HANDOFF-SPEED). The handoff reads the same 24 package units several times:
# its preflight, then the restore after the stop. Each read used to decompress
# the whole .deb (0.48 s per unit natively; about 10x that on a slow CPU) or
# start Python, and to parse the prerm roster again. The cache only saves
# those repeated reads. stage_package_unit still requires dpkg's md5sum and
# the prerm roster SHA-256 of every staged copy, and anything the cache does
# not hold is read the original way. Without STAGE_CACHE_DIR nothing changes.
STAGE_CACHE_DIR=""
stage_cache_open() {
    STAGE_CACHE_DIR="$(mktemp -d)" || { STAGE_CACHE_DIR=""; return 0; }
    trap stage_cache_close EXIT
}
stage_cache_close() {
    local dir="${STAGE_CACHE_DIR:-}"
    STAGE_CACHE_DIR=""
    [[ -n "${dir}" && -d "${dir}" && ! -L "${dir}" ]] || return 0
    if [[ -d "${dir}/units" && ! -L "${dir}/units" ]]; then
        rm -f -- "${dir}"/units/*
        rmdir -- "${dir}/units"
    fi
    rm -f -- "${dir}"/*
    rmdir -- "${dir}" 2>/dev/null || true
}

# Fill the cache on the first unit read, in one pass, then copy one unit out
# of it. The .deb is decompressed once and each ./etc/systemd/system/aegis-*
# name that is exactly one plain regular member is kept, byte for byte what
# `tar -xOf - ./NAME` prints. The payload copy is read once with the same
# descriptor checks as the per-unit reader. A nonzero return means: read this
# unit the original way (also for a repeated name, a link or any other type).
stage_cached_unit() {
    local rel="$1" dest="$2" deb="${3:-}" dir="${STAGE_CACHE_DIR:-}" name units want
    [[ -n "${dir}" && -d "${dir}" && ! -L "${dir}" ]] || return 1
    [[ "${rel}" =~ ^etc/systemd/system/aegis-[A-Za-z0-9@.-]+$ ]] || return 1
    name="${rel##*/}"
    units="${rel%/*}"
    want="${deb:-payload-copy}"
    if [[ ! -e "${dir}/units" && ! -L "${dir}/units" ]]; then
        mkdir -m 0700 -- "${dir}/units" || return 1
        printf '%s\n' "${want}" > "${dir}/units.source" || return 1
        if [[ -n "${deb}" ]]; then
            dpkg-deb --fsys-tarfile "${deb}" | python3 -I -B -c '
import os, re, sys, tarfile
out, units = sys.argv[1], "./" + sys.argv[2] + "/"
found = {}
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive:
    for member in archive:
        name = member.name[len(units):] if member.name.startswith(units) else ""
        if re.fullmatch(r"aegis-[A-Za-z0-9@.-]+", name) is None:
            continue
        # Only a name that is exactly one regular member is kept; a repeated
        # name or a link is left to the original tar read.
        regular = member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
        found[name] = archive.extractfile(member).read() if regular and name not in found else None
# Read the end-of-archive padding too, so dpkg-deb ends without SIGPIPE.
while sys.stdin.buffer.read(1 << 16):
    pass
for name, data in found.items():
    if data is None:
        continue
    fd = os.open(os.path.join(out, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
' "${dir}/units" "${units}" || : > "${dir}/units.failed"
        else
            python3 -I -B - "/usr/share/aegis/package-payload/${units}" "${dir}/units" <<'PY' || : > "${dir}/units.failed"
import os, re, stat, sys
src, out = sys.argv[1], sys.argv[2]
skip = os.environ.get("AEGIS_UNINSTALL_SKIP_ROOT_CHECK") == "1"
dirfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
try:
    for part in src.split("/"):
        if not part:
            continue
        child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dirfd)
        os.close(dirfd)
        dirfd = child
        info = os.fstat(dirfd)
        if not skip and (info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) & 0o022):
            raise ValueError("unsafe package payload directory")
    for name in sorted(os.listdir(dirfd)):
        if re.fullmatch(r"aegis-[A-Za-z0-9@.-]+", name) is None:
            continue
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dirfd)
        except OSError:
            continue
        try:
            info = os.fstat(fd)
            data = os.read(fd, info.st_size + 1) if stat.S_ISREG(info.st_mode) else b""
        finally:
            os.close(fd)
        ok = stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o644 and info.st_nlink == 1 and 0 < len(data) == info.st_size <= 1024 * 1024
        if skip:
            ok = ok and info.st_uid == os.geteuid()
        else:
            ok = ok and info.st_uid == 0 and info.st_gid == 0
        if not ok:
            continue
        fd = os.open(os.path.join(out, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
finally:
    os.close(dirfd)
PY
        fi
    fi
    [[ ! -e "${dir}/units.failed" && -f "${dir}/units.source" && ! -L "${dir}/units.source" ]] || return 1
    [[ "$(< "${dir}/units.source")" == "${want}" ]] || return 1
    [[ -f "${dir}/units/${name}" && ! -L "${dir}/units/${name}" ]] || return 1
    cat -- "${dir}/units/${name}" > "${dest}"
}

# SHA-256 of one packaged path from the installed prerm EXPECTED roster.
# With a staging cache the roster is parsed once into roster.sha256; a path
# that file does not list is looked up the original way below.
roster_unit_sha256() {
    local rel="$1" prerm cache sha name
    if [[ -n "${STAGE_CACHE_DIR:-}" && -d "${STAGE_CACHE_DIR}" && ! -L "${STAGE_CACHE_DIR}" ]]; then
        cache="${STAGE_CACHE_DIR}/roster.sha256"
        if [[ ! -e "${cache}" && ! -L "${cache}" ]]; then
            if prerm="$(dpkg-query --control-path frivane-client prerm 2>/dev/null)" &&
               [[ -f "${prerm}" && ! -L "${prerm}" ]] &&
               python3 -I -B - "${prerm}" > "${cache}.tmp" <<'PY'
import ast, json, pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
for node in ast.parse(text).body:
    if not (isinstance(node, ast.Assign) and len(node.targets) == 1 and
            isinstance(node.targets[0], ast.Name) and node.targets[0].id == "EXPECTED"):
        continue
    call = node.value
    if not (isinstance(call, ast.Call) and len(call.args) == 1 and
            isinstance(call.args[0], ast.Constant) and type(call.args[0].value) is str):
        raise SystemExit(1)
    for rel, row in json.loads(call.args[0].value).get("files", {}).items():
        sha = row.get("sha256") if isinstance(row, dict) else None
        if (isinstance(sha, str) and len(sha) == 64 and all(c in "0123456789abcdef" for c in sha)
                and re.fullmatch(r"[A-Za-z0-9@._/+-]+", rel)):
            print(sha, rel)
    raise SystemExit(0)
raise SystemExit(1)
PY
            then
                mv -f -- "${cache}.tmp" "${cache}" || rm -f -- "${cache}.tmp"
            else
                rm -f -- "${cache}.tmp"
            fi
        fi
        if [[ -f "${cache}" && ! -L "${cache}" ]]; then
            while read -r sha name; do
                if [[ "${name}" == "${rel}" ]]; then
                    printf '%s\n' "${sha}"
                    return 0
                fi
            done < "${cache}"
        fi
    fi
    prerm="$(dpkg-query --control-path frivane-client prerm 2>/dev/null)" || return 1
    [[ -f "${prerm}" && ! -L "${prerm}" ]] || return 1
    python3 -I -B - "${prerm}" "${rel}" <<'PY'
import ast, json, pathlib, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rel = sys.argv[2]
for node in ast.parse(text).body:
    if not (isinstance(node, ast.Assign) and len(node.targets) == 1 and
            isinstance(node.targets[0], ast.Name) and node.targets[0].id == "EXPECTED"):
        continue
    call = node.value
    if not (isinstance(call, ast.Call) and len(call.args) == 1 and
            isinstance(call.args[0], ast.Constant) and type(call.args[0].value) is str):
        raise SystemExit(1)
    row = json.loads(call.args[0].value).get("files", {}).get(rel)
    sha = row.get("sha256") if isinstance(row, dict) else None
    if not isinstance(sha, str) or len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha):
        raise SystemExit(1)
    print(sha)
    raise SystemExit(0)
raise SystemExit(1)
PY
}

# Read one unit from the deb or its inert packaged copy and require both
# dpkg's md5sums and the prerm roster SHA-256. Nothing is installed.
stage_package_unit() {
    local sum="$1" rel="$2" dest="$3" deb="${4:-}" payload_file
    if stage_cached_unit "${rel}" "${dest}" "${deb}"; then
        :
    elif [[ -n "${deb}" ]]; then
        dpkg-deb --fsys-tarfile "${deb}" | tar -xOf - "./${rel}" > "${dest}" || return 1
    else
        payload_file="/usr/share/aegis/package-payload/${rel}"
        python3 -I -B - "${sum}" "${payload_file}" "${dest}" <<'PY' || return 1
import hashlib, os, stat, sys
digest, src, dst = sys.argv[1], sys.argv[2], sys.argv[3]
skip = os.environ.get("AEGIS_UNINSTALL_SKIP_ROOT_CHECK") == "1"
parent, name = os.path.dirname(src), os.path.basename(src)
dirfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
try:
    for part in parent.split("/"):
        if not part:
            continue
        child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dirfd)
        os.close(dirfd)
        dirfd = child
        info = os.fstat(dirfd)
        if not skip and (info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) & 0o022):
            raise ValueError("unsafe package payload directory")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dirfd)
    try:
        info = os.fstat(fd)
        data = os.read(fd, info.st_size + 1)
    finally:
        os.close(fd)
finally:
    os.close(dirfd)
ok = stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o644 and info.st_nlink == 1 and 0 < len(data) == info.st_size <= 1024 * 1024
ok = ok and hashlib.md5(data).hexdigest() == digest
if skip:
    ok = ok and info.st_uid == os.geteuid()
else:
    ok = ok and info.st_uid == 0 and info.st_gid == 0
if not ok:
    sys.exit(1)
out = os.open(dst, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    os.write(out, data)
finally:
    os.close(out)
PY
    fi
    [[ "$(md5sum < "${dest}" | cut -d' ' -f1)" == "${sum}" ]] || return 1
    local expected actual
    expected="$(roster_unit_sha256 "${rel}")" || return 1
    actual="$(sha256sum < "${dest}" | cut -d' ' -f1)" || return 1
    [[ "${actual}" == "${expected}" ]]
}

# Locate the deb or the package payload and prove every guard-removable unit matches
# the roster. Does not stop a unit and does not require the guard to be disarmed.
explicit_role_restore_preflight() {
    local deb="" sums sum rel tmp payload_dir
    deb=""
    if ! deb="$(explicit_role_release_deb 2>/dev/null)"; then
        deb=""
        payload_dir="/usr/share/aegis/package-payload"
        if [[ ! -d "${payload_dir}" || -L "${payload_dir}" ]]; then
            explicit_role_release_deb || return 1
        fi
    fi
    sums="$(dpkg-query --control-path frivane-client md5sums)" || return 1
    [[ -f "${sums}" && ! -L "${sums}" ]] || return 1
    while read -r sum rel; do
        if [[ ! "${rel}" =~ ^etc/systemd/system/aegis-[A-Za-z0-9@.-]+$ ]]; then
            [[ -e "/${rel}" || -L "/${rel}" ]] && continue
        fi
        [[ "${sum}" =~ ^[0-9a-f]{32}$ && "${rel}" =~ ^etc/systemd/system/aegis-[A-Za-z0-9@.-]+$ ]] || {
            echo "ERROR: package file missing outside the guard's units: /${rel}" >&2; return 1; }
        tmp="$(mktemp)" || return 1
        if ! stage_package_unit "${sum}" "${rel}" "${tmp}" "${deb}"; then
            rm -f "${tmp}"
            echo "ERROR: cannot restore the exact package file /${rel}" >&2
            return 1
        fi
        rm -f "${tmp}"
    done < "${sums}"
}

# The installed version's .deb. Trust is the roster check on each unit, plus
# the signed apt index when that index lists this version.
explicit_role_release_deb() {
    local version arch dir deb plain encoded
    version="$(dpkg-query --show --showformat='${Version}' frivane-client)" || return 1
    arch="$(dpkg --print-architecture)" || return 1
    [[ "${version}" =~ ^[A-Za-z0-9.+:~_-]{1,128}$ && "${arch}" =~ ^[a-z0-9-]{1,32}$ ]] || return 1
    dir="$(release_packages_dir)" || return 1
    plain="${dir}/frivane-client_${version}_${arch}.deb"
    encoded="${dir}/frivane-client_${version//:/%3a}_${arch}.deb"
    if [[ -f "${plain}" && ! -L "${plain}" ]]; then
        deb="${plain}"
    elif [[ -f "${encoded}" && ! -L "${encoded}" ]]; then
        deb="${encoded}"
    else
        echo "ERROR: the installed version's .deb is not in the release copy (${plain})" >&2
        return 1
    fi
    deb_matches_signed_apt_index "${deb}" "${version}" "${arch}" || return 1
    printf '%s\n' "${deb}"
}

# The explicit device role activates a DEB install outside AUTO. After the
# guard's own recovery has disarmed and removed its block, return the package
# to its exact passive payload so the package's removal guard (prerm: no
# activation state, every payload file present and exact) admits apt purge:
# disable the explicit units, remove the explicit activation state, and
# restore only the package's /etc/systemd/system unit files that the guard
# recovery removed. The installed version's .deb is preferred. When apt clean,
# dpkg -i, or autoclean has removed that copy, the package's own payload
# copy under /usr/share is used. Each restored file matches dpkg's md5sums and the prerm
# EXPECTED SHA-256. The source is proved before the client is stopped.
explicit_role_package_handoff() {
    [[ ( "${EXPLICIT_DEVICE_ROLE:-0}" == 1 || "${EXPLICIT_LEGACY_ROLE:-0}" == 1 ) &&
       -z "${ROOT_PREFIX}" ]] || return 0
    local state=/var/lib/aegis-install/client/device-guard.conf unit deb sums sum rel tmp tables
    # Exactly the units whose failed or still-running state the package's
    # removal guard refuses: FRESH_CLIENT_UNITS except the two templates
    # (PID 1 will not show a template name), plus the explicit capture units.
    # The client package ships the B-14 gateway services and aegisgateway.slice.
    # A co-located aegis-server or any other AEGIS unit keeps its state.
    # The slice is last so a member service runs its own stop before the slice.
    local -a units=(
        aegis-auto-config.service aegis-auto-capture-topology.service
        aegis-auto-guardian-watchdog.service aegis-auto-guardian.service
        aegis-auto-gateway-authority.service aegis-auto-gateway-apply.service
        aegis-auto-gateway-optout.service aegis-auto-gateway-recover.service
        aegis-auto-gateway-boot-recover.service
        aegis-auto-gateway-boot-fence.service
        aegis-auto-gateway-sockets.service
        aegis-auto-gateway-identity.service
        aegis-auto-gateway-identity.timer
        aegis-auto-terminal-observer.service aegis-auto-terminal-transition.service
        aegis-auto-trace-rollback-actor.service aegis-auto-trace-rollback.service
        aegis-auto-trace-rollback.timer aegis-auto-witness-topology.service
        aegis-foreign-policy-monitor.service aegis-auto-clean-shutdown.service
        aegis-device-dhcp-refresh.service aegis-device-dhcp-refresh.timer
        aegis-client.service aegis-device-egress-guard.service aegis-wide-tun-firewall.service
        aegisgateway.slice
    )
    if [[ "${EXPLICIT_DEVICE_ROLE:-0}" == 1 ]]; then
        [[ -f "${state}" && ! -L "${state}" ]] && grep -qx 'armed=0' "${state}" || {
            echo 'ERROR: device guard is not recovered (armed=0); package handoff refused' >&2; return 1; }
        # The guard is an nft table: an unavailable or failing nft is not an absent table.
        tables="$(nft list tables)" || {
            echo 'ERROR: cannot inspect the device guard table; package handoff refused' >&2; return 1; }
        [[ "${tables}" != *aegis_device_guard* ]] || {
            echo 'ERROR: device guard table remains; package handoff refused' >&2; return 1; }
    else
        # The legacy role hands over only after aegis-wide-disable.sh removed
        # capture (and an F20 owner) and released the legacy TUN guard last.
        local legacy=/var/lib/aegis-install/client/legacy-tun-guard.conf
        if [[ -e "${legacy}" || -L "${legacy}" ]]; then
            [[ -f "${legacy}" && ! -L "${legacy}" ]] && grep -qx 'armed=0' "${legacy}" &&
                ! grep -qx 'armed=1' "${legacy}" || {
                echo 'ERROR: legacy TUN guard is not released (armed=0); package handoff refused' >&2; return 1; }
        fi
        [[ ! -e /etc/systemd/system/aegis-legacy-tun-guard.service &&
           ! -L /etc/systemd/system/aegis-legacy-tun-guard.service ]] || {
            echo 'ERROR: legacy TUN guard unit remains; package handoff refused' >&2; return 1; }
        tables="$(nft list tables)" || {
            echo 'ERROR: cannot inspect the legacy TUN guard table; package handoff refused' >&2; return 1; }
        [[ "${tables}" != *aegis_legacy_tun_guard* && "${tables}" != *aegis_device_guard* ]] || {
            echo 'ERROR: guard table remains; package handoff refused' >&2; return 1; }
    fi
    # CHG-2026-11-14-32: the handoff's three deletions refuse links, other
    # devices and mounts before its first change.
    fs_purge preflight etc/systemd/system/aegis-client.service.d etc/systemd/system/aegis-wide-tun-firewall.service.d var/lib/aegis-install/client || {
        echo 'ERROR: handoff deletion targets are not plain AEGIS trees; package handoff refused' >&2; return 1; }
    # install.sh creates this empty directory on every Linux client install.
    # The package passive owner treats any drop-in directory as activation.
    # Remove only an empty residue; a gateway write-path drop-in stays put.
    local identity_dropin=/etc/systemd/system/aegis-auto-gateway-identity.service.d
    if [[ -d "${identity_dropin}" && ! -L "${identity_dropin}" ]]; then
        rmdir -- "${identity_dropin}" 2>/dev/null || {
            echo 'ERROR: gateway identity drop-in is not empty client residue; package handoff refused' >&2
            return 1
        }
    fi
    # Prove the units can be restored before disable/stop. A missing deb or a
    # roster mismatch must leave the client running; the caller has already
    # disarmed the guard only after this same check succeeded.
    explicit_role_restore_preflight || return 1
    for unit in aegis-wide-tun-firewall.service aegis-client.service; do
        systemctl disable --now "${unit}" >/dev/null 2>&1 || true
    done
    ! systemctl is-active --quiet aegis-client.service || {
        echo 'ERROR: client is still active; package handoff refused' >&2; return 1; }
    # F20: the capture owner follows its worker; its stop removes aegis-tun0
    # and the IPv6 capture routes. It is installer state, not a package unit.
    local owner=/etc/systemd/system/aegis-client-capture.service
    if [[ -e "${owner}" || -L "${owner}" ]] || systemctl is-active --quiet aegis-client-capture.service; then
        systemctl stop aegis-client-capture.service >/dev/null 2>&1 || true
        ! systemctl is-active --quiet aegis-client-capture.service || {
            echo 'ERROR: capture owner is still active; package handoff refused' >&2; return 1; }
    fi
    deb=""
    if ! deb="$(explicit_role_release_deb 2>/dev/null)"; then
        deb=""
    fi
    sums="$(dpkg-query --control-path frivane-client md5sums)" || return 1
    [[ -f "${sums}" && ! -L "${sums}" ]] || return 1
    while read -r sum rel; do
        [[ -e "/${rel}" || -L "/${rel}" ]] && continue
        [[ "${sum}" =~ ^[0-9a-f]{32}$ && "${rel}" =~ ^etc/systemd/system/aegis-[A-Za-z0-9@.-]+$ ]] || {
            echo "ERROR: package file missing outside the guard's units: /${rel}" >&2; return 1; }
        tmp="$(mktemp)" || return 1
        if ! stage_package_unit "${sum}" "${rel}" "${tmp}" "${deb}"; then
            rm -f "${tmp}"
            echo "ERROR: cannot restore the exact package file /${rel}" >&2
            return 1
        fi
        install -o root -g root -m 0644 "${tmp}" "/${rel}" || { rm -f "${tmp}"; return 1; }
        rm -f "${tmp}"
        echo "handoff=restored path=/${rel}"
    done < "${sums}"
    fs_purge remove etc/systemd/system/aegis-client.service.d etc/systemd/system/aegis-wide-tun-firewall.service.d || return 1
    rm -f /etc/systemd/system/aegis-client.service /etc/systemd/system/aegis-wide-tun-firewall.service \
        /etc/systemd/system/aegis-client-capture.service
    systemctl daemon-reload || return 1
    # The package removal guard admits only inactive units. Stop a package
    # unit that is still running, then clear a failed state. A failed unit
    # has no process; reset-failed does not start one. Nothing outside this
    # list is stopped or reset.
    local active
    for unit in "${units[@]}"; do
        active="$(systemctl show "${unit}" -p ActiveState --value 2>/dev/null || true)"
        case "${active}" in
            active|activating|deactivating|reloading)
                systemctl stop "${unit}" || return 1
                echo "handoff=stopped unit=${unit}"
                active="$(systemctl show "${unit}" -p ActiveState --value 2>/dev/null || true)"
                [[ "${active}" == inactive || "${active}" == failed ]] || {
                    echo "ERROR: package unit ${unit} is still ${active:-unknown} after stop" >&2
                    return 1
                }
                ;;
        esac
        [[ "${active}" == failed ]] || continue
        systemctl reset-failed "${unit}" || return 1
        echo "handoff=reset-failed unit=${unit}"
    done
    # Only after every step that can still fail. The guard receipt stays
    # until then so a refusal can arm it again.
    fs_purge remove var/lib/aegis-install/client || return 1
    echo 'handoff=passive-package'
}

# The package in its exact passive payload is removed by its own passive
# uninstall: the DEB prerm/postrm gates run, the residue is purged from the
# retained helpers, and the passive-removal journal (/var/lib/aegis-auto-uninstall)
# is archived. Unlike plain apt purge, this wrapper keeps its live barrier
# through the generic residue sweep and archives it only after that sweep.
explicit_role_passive_uninstall() {
    local coordinator=/usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py out rc=0
    [[ -f "${coordinator}" && ! -L "${coordinator}" ]] || {
        echo 'ERROR: the installed package coordinator is missing; package removal refused' >&2; return 1; }
    out="$(/usr/bin/python3 -I -B "${coordinator}" uninstall)" || rc=$?
    if [[ "${rc}" == 4 ]]; then
        printf '%s\n' "${out}"
        return 4
    fi
    if [[ "${rc}" != 0 ]]; then
        printf '%s\n' "${out}" | sed 's/^/  passive: /'
        echo 'ERROR: the package passive removal refused; the client files are kept' >&2
        return 1
    fi
    printf '%s\n' "${out}" | sed 's/^/  passive: /'
    echo 'handoff=passive-removal-archived'
}

# An install that stopped before its guard was armed can leave exactly an
# empty, unlocked /var/lib/aegis-install/client/device-guard.conf.lock: no
# guard record, no guard unit and no guard table. That lock is no ownership,
# but the package's passive removal refuses any client state; remove only
# this exact inert residue. Anything else there is never touched here.
clear_inert_guard_lock() {
    local dir=/var/lib/aegis-install/client lock tables
    [[ -z "${ROOT_PREFIX}" ]] || return 0
    lock="${dir}/device-guard.conf.lock"
    [[ -d "${dir}" && ! -L "${dir}" ]] || return 0
    [[ "$(ls -A -- "${dir}")" == device-guard.conf.lock ]] || return 0
    [[ -f "${lock}" && ! -L "${lock}" && ! -s "${lock}" && "$(stat -c '%u %h' -- "${lock}")" == '0 1' ]] || return 0
    [[ ! -e /etc/systemd/system/aegis-device-egress-guard.service &&
       ! -L /etc/systemd/system/aegis-device-egress-guard.service ]] || return 0
    tables="$(nft list tables)" || {
        echo 'ERROR: cannot inspect the device guard table; the aborted-install lock is kept' >&2; return 1; }
    [[ "${tables}" != *aegis_device_guard* ]] || return 0
    exec 8<"${lock}" || return 1
    if ! flock -n 8; then
        exec 8<&-
        echo 'ERROR: the device guard lock is held: an install or recovery is running; retry after it ends' >&2
        return 1
    fi
    rm -f -- "${lock}" && rmdir -- "${dir}" || { exec 8<&-; return 1; }
    exec 8<&-
    echo "cleanup=aborted-install-guard-lock path=${lock}"
}

# Forced installs back up each replaced client asset as <path>.bak.<14 digits>
# (install_copy_file), including a client binary and unit files. Those copies
# are client residue: purge removes them and verify reports them. The packaged
# gateway slice is named aegisgateway.slice, outside the aegis-* pattern.
backup_residue() {
    local path
    for path in "${ROOT_PREFIX}"/usr/local/bin/aegis-client.bak.* "${ROOT_PREFIX}"/usr/local/bin/aegis-debian13.bak.* "${ROOT_PREFIX}"/usr/bin/aegis-client.bak.* \
            "${ROOT_PREFIX}"/etc/default/aegis-client.bak.* "${ROOT_PREFIX}"/etc/systemd/system/aegis-*.bak.* \
            "${ROOT_PREFIX}"/usr/lib/systemd/system/aegis-*.bak.* \
            "${ROOT_PREFIX}"/etc/systemd/system/aegisgateway.slice.bak.* \
            "${ROOT_PREFIX}"/usr/lib/systemd/system/aegisgateway.slice.bak.*; do
        [[ -e "${path}" || -L "${path}" ]] || continue
        [[ "${path##*.bak.}" =~ ^[0-9]{14}$ ]] || continue
        printf '%s\n' "${path#"${ROOT_PREFIX}"}"
    done
}

# AEGIS data that purge erases (B-14) and r1203/r1205 left: completed
# uninstall journal copies (config, certificate and event-log copies) and an
# identity parent without its client identity. The live journal is recovery
# state, not residue of a completed purge.
data_residue() {
    local path name
    for path in "${ROOT_PREFIX}"/var/lib/aegis-auto-passive-uninstall-completed-* \
            "${ROOT_PREFIX}"/var/lib/aegis-auto-uninstall-completed-*; do
        [[ -e "${path}" || -L "${path}" ]] || continue
        name="${path##*/}"
        [[ "${name}" =~ ^aegis-auto-(passive-)?uninstall-completed-[0-9a-f]{32}$ ]] || continue
        printf '%s\n' "/var/lib/${name}"
    done
    path="${ROOT_PREFIX}/var/lib/aegis-identity"
    if [[ -e "${path}" || -L "${path}" ]] && [[ ! -e "${path}/client" && ! -L "${path}/client" ]]; then
        printf '%s\n' /var/lib/aegis-identity
    fi
}

remove_backup_residue() {
    local path
    while IFS= read -r path; do
        rm -f -- "${ROOT_PREFIX}${path}" || return 1
        echo "cleanup=install-backup path=${path}"
    done < <(backup_residue)
}

# Stop the explicit role's monitor before the guard recovery. A retry after the
# guard removed the unit finds it inactive and no longer loaded, where
# `systemctl stop` fails ("not loaded"); inactive or failed is already stopped.
stop_foreign_policy_monitor() {
    local active
    active="$(systemctl show aegis-foreign-policy-monitor.service -p ActiveState --value)" || return 1
    case "${active}" in
        inactive|failed) ;;
        *) systemctl stop aegis-foreign-policy-monitor.service || return 1;;
    esac
    [[ "$(systemctl show aegis-foreign-policy-monitor.service -p MainPID --value)" == 0 ]]
}

# An installed V2 generation uses its typed journal coordinator before any
# legacy stop, log cleanup, apt or manual sweep. Fake-root fixtures retain the
# historical pre-effect refusal; they cannot model PID1 or the native guard.
if [[ "${ACTION}" == purge ]]; then
    v2_owned=0
    # A damaged DEB may have lost every unit while dpkg still owns its helper
    # sources. It must reach typed admission before any legacy sweep.
    if [[ -z "${ROOT_PREFIX}" && -x /usr/bin/dpkg-query ]] && ! native_rpm_system; then
        if package_state="$(/usr/bin/dpkg-query --show --showformat='${db:Status-Status}' frivane-client 2>/dev/null)"; then
            [[ "$package_state" == not-installed ]] || v2_owned=1
        fi
    fi
    for selected in \
        /var/lib/aegis-auto/control \
        /var/lib/aegis-install/client/auto-guardian-install.json \
        /var/lib/aegis-install/client/auto-guard-first-arm.json \
        /var/lib/aegis-install/client/device-guard.conf \
        /var/lib/aegis-auto/fresh-passive-abort-current.json \
        /var/lib/aegis-install/client/gateway-b14.json \
        /var/lib/aegis-install/client/gateway-b14.emergency.json \
        /var/lib/aegis-install/client/gateway-b14.boot-recovery.json \
        /var/lib/aegis-install/client/gateway-b14-private-view \
        /var/lib/aegis-install/client/gateway-b14.private-view.json \
        /var/lib/aegis-install/client/gateway-b14.client-stage.json \
        /var/lib/aegis-install/client/gateway-b14.identity-stage.json \
        /var/lib/aegis-install/client/gateway-b14.optout-actors.json \
        /etc/aegis/gateway.json \
        /etc/aegis/gateway-capability.json \
        /etc/aegis/client-gateway.toml \
        /etc/aegis/gateway-bundle \
        /var/lib/aegis-install/client/gateway-enrollment.json \
        /run/aegis-gateway-view \
        /usr/local/lib/aegis/helpers/lib/aegis-gateway.sysusers.conf \
        /usr/lib/sysusers.d/aegis-gateway.conf \
        /etc/systemd/system/aegis-auto-gateway-authority.service \
        /etc/systemd/system/aegis-auto-gateway-apply.service \
        /etc/systemd/system/aegis-auto-gateway-optout.service \
        /etc/systemd/system/aegis-auto-gateway-recover.service \
        /etc/systemd/system/aegis-auto-gateway-boot-recover.service \
        /etc/systemd/system/multi-user.target.wants/aegis-auto-gateway-boot-recover.service \
        /etc/systemd/system/aegis-auto-gateway-boot-fence.service \
        /etc/systemd/system/sysinit.target.requires/aegis-auto-gateway-boot-fence.service \
        /etc/systemd/system/sysinit.target.wants/aegis-auto-gateway-boot-fence.service \
        /etc/systemd/system/aegis-auto-gateway-identity.service \
        /etc/systemd/system/aegis-auto-gateway-identity.timer \
        /etc/systemd/system/aegis-auto-gateway-identity.service.d/40-writepath.conf \
        /etc/systemd/system/aegis-client.service.d/40-gateway-slice.conf \
        /etc/systemd/system/aegis-client.service.d/41-gateway-config.conf \
        /etc/systemd/system/aegis-auto-guardian.service \
        /etc/systemd/system/aegis-auto-guardian-watchdog.service \
        /etc/systemd/system/aegis-auto-terminal-transition.service \
        /etc/systemd/system/aegis-auto-terminal-observer.service \
        /etc/systemd/system/aegis-auto-terminal-a@.service \
        /etc/systemd/system/aegis-auto-terminal-b@.service \
        /etc/aegis-auto-terminal-source.json \
        /etc/aegis-auto-terminal-store.json \
        /usr/lib/systemd/system-shutdown/aegis-auto-terminal-hook \
        /etc/systemd/system/aegis-auto-capture-topology.service \
        /etc/systemd/system/aegis-auto-trace-rollback-actor.service \
        /etc/systemd/system/aegis-device-egress-guard.service \
        /etc/systemd/system/aegis-foreign-policy-monitor.service \
    /etc/systemd/system/aegis-auto-clean-shutdown.service \
        /etc/systemd/system/aegis-device-dhcp-refresh.service \
        /etc/systemd/system/aegis-device-dhcp-refresh.timer \
        /var/lib/aegis-auto-uninstall; do
        if [[ -e "${ROOT_PREFIX}${selected}" || -L "${ROOT_PREFIX}${selected}" ]]; then
            v2_owned=1
            break
        fi
    done
    # The gateway controller archives a stale transaction journal or an
    # inverted unit stage as .failed.<24 hex> during normal operation (an
    # authority restart, a lock collision with the lease renewal). Such an
    # exact regular file is gateway-owned evidence: route to the typed
    # coordinator, whose purge removes it with the state directory (the DEB
    # enroll-uninstall archives the same records). Anything else refuses.
    for failed_gateway_record in \
        "${ROOT_PREFIX}/var/lib/aegis-install/client"/gateway-b14.transaction.json.failed.* \
        "${ROOT_PREFIX}/var/lib/aegis-install/client"/gateway-b14.*-stage.json.failed.*; do
        [[ -e "${failed_gateway_record}" || -L "${failed_gateway_record}" ]] || continue
        if [[ -L "${failed_gateway_record}" || ! -f "${failed_gateway_record}" ]] ||
           ! [[ "${failed_gateway_record##*/}" =~ ^gateway-b14\.(transaction|client-stage|identity-stage)\.json\.failed\.[0-9a-f]{24}$ ]]; then
            echo 'FATAL: unexpected B-14 failed gateway record requires typed forensic recovery before uninstall.' >&2
            exit 1
        fi
        v2_owned=1
    done
    B14_GATEWAY_OWNED=0
    if [[ -z "${ROOT_PREFIX}" ]] && command -v nft >/dev/null 2>&1; then
        gateway_tables="$(nft list tables)" || {
            echo 'FATAL: B-14 gateway table inspection refused before uninstall.' >&2
            exit 1
        }
        if grep -Eq '^table (inet aegis_b14_(gateway|emergency|failsafe)|bridge aegis_b14_ports)$' <<< "${gateway_tables}"; then
            v2_owned=1
            B14_GATEWAY_OWNED=1
        fi
    fi
    if [[ "${v2_owned}" == 1 ]] && explicit_device_role; then
        # The explicit device role (install.sh client ... --device-id ...
        # --profile full-wide-tun) has a device guard but no AUTO control
        # namespace or AUTO record. Its ownership is torn down by the guard's
        # own durable recover transaction below (teardown_wide_before_purge),
        # never by the AUTO coordinator, which requires AUTO control.
        v2_owned=0
        EXPLICIT_DEVICE_ROLE=1
        echo 'route=explicit-device-role guard=recover'
    fi
    # RPM ships passive AUTO units too; their presence does not establish a
    # DEB handoff. Run before the B-14 guard: that guard must stay the last
    # assignment. Gateway ownership still refuses here, because RPM cannot
    # consume the coordinator's dpkg journal.
    if { [[ "${v2_owned}" == 1 ]] || [[ "${B14_GATEWAY_OWNED}" == 1 ]]; } && native_rpm_system; then
        for selected in /var/lib/aegis-auto /var/lib/aegis-install/client \
            /var/lib/aegis-auto-uninstall /run/aegis-gateway-view \
            /etc/aegis-auto-terminal-source.json /etc/aegis-auto-terminal-store.json \
            /usr/lib/systemd/system-shutdown/aegis-auto-terminal-hook \
            /etc/aegis/gateway.json /etc/aegis/gateway-capability.json \
            /etc/aegis/client-gateway.toml /etc/aegis/gateway-bundle; do
            if [[ -e "${selected}" || -L "${selected}" ]]; then
                echo 'FATAL: active RPM ownership requires typed recovery; native removal refused.' >&2
                exit 1
            fi
        done
        [[ "${B14_GATEWAY_OWNED}" == 0 ]] || exit 1
        v2_owned=0
    fi
    # B-14 kernel ownership always takes the typed coordinator (its gateway
    # preflight runs the owned opt-out). Keep this the last assignment before
    # the decision: no later role route (e.g. the explicit device role) may
    # clear it.
    if [[ "${B14_GATEWAY_OWNED:-0}" == 1 ]]; then
        v2_owned=1
    fi
    if [[ "${v2_owned}" == 1 ]]; then
        if [[ -n "${ROOT_PREFIX}" ]]; then
            echo 'FATAL: AUTO V2 ownership requires its typed serial stop and guard teardown; generic uninstall refused before mutation.' >&2
            exit 1
        fi
        v2_coordinator=/usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py
        if [[ ! -f "${v2_coordinator}" || -L "${v2_coordinator}" ]]; then
            v2_coordinator="$(verified_v2_recovery_source \
                /var/lib/aegis-auto-uninstall/recovery 0 0)" || {
                echo 'FATAL: installed AUTO V2 coordinator unavailable and retained source refused.' >&2
                exit 1
            }
        fi
        echo 'method=auto-v2 action=purge'
        # Resuming a package passive removal: an aborted reinstall may have
        # left only an inert guard lock, which the passive removal refuses.
        if [[ ! -e /var/lib/aegis-auto/control && ! -L /var/lib/aegis-auto/control &&
              -e /var/lib/aegis-auto-uninstall/intent.json ]]; then
            clear_inert_guard_lock || exit 1
        fi
        v2_rc=0
        /usr/bin/python3 -I -B "${v2_coordinator}" uninstall || v2_rc=$?
        # A concurrently discovered journal is rollback-only too. Never send
        # it to the shared erasure/verify tail or translate it into purge PASS.
        [[ "${v2_rc}" != 4 ]] || exit 4
        if [[ "${v2_rc}" != 0 ]]; then
            echo 'result=FAIL method=auto-v2' >&2
            exit 1
        fi
        remove_backup_residue || exit 1
        # No PASS here: the main section sends a completed route to the
        # shared tail (erasure, then verify) before anything else runs.
        V2_ROUTE_COMPLETED=1
    fi
fi

# Refuse before install-method detection, package-manager calls or manual sweeps.
# The selected role retains its ownership until a separate checked teardown.
# A completed AUTO V2 route already removed the installation it owned.
if [[ "${ACTION}" == purge && "${V2_ROUTE_COMPLETED}" != 1 ]]; then
    for selected in \
        /var/lib/aegis-install/client/relay-geneva-profile.json \
        /var/lib/aegis-install/client/relay-geneva-install-intent.json \
        /var/lib/aegis-install/client/relay-geneva-teardown.json \
        /var/lib/aegis-install/client/relay-geneva-guard-state.json \
        /var/lib/aegis-install/client/relay-geneva-guard-intent.json \
        /usr/local/lib/aegis/aegis-relay-geneva-profile.sh \
        /etc/systemd/system/aegis-client.service.d/25-relay-geneva-profile.conf \
        /run/aegis-relay-geneva; do
        if [[ -e "${ROOT_PREFIX}${selected}" || -L "${ROOT_PREFIX}${selected}" ]]; then
            echo 'FATAL: selected relay ownership requires its separately reviewed teardown; generic uninstall refused before mutation.' >&2
            exit 1
        fi
    done
fi

# Paths that should NOT exist after a clean purge. The verify step walks
# this list and reports each as `verify=clean path=<p>` or
# `verify=leftover path=<p>`.
LEFTOVER_PATHS=(
    # CHG-2026-11-14-21: the explicit boot policy (install.sh initrd-policy
    # apply) and its private backups; purge removes them with the retained helper.
    "/etc/dracut.conf.d/99-aegis-no-initrd-network.conf"
    "/usr/lib/dracut/modules.d/99aegis-initrd-gate"
    "/etc/kernel/postinst.d/zy-aegis-initrd-assess"
    "/etc/kernel/postinst.d/00-aegis-initrd-space"
    "/etc/default/grub.d/99-aegis-initrd-refusal.cfg"
    "/etc/initramfs-tools/hooks/zz-aegis-classic-network-policy"
    "/var/lib/aegis-install/initrd-classic-source.json"
    "/var/lib/aegis-install/boot-backup"
    "/usr/local/bin/aegis-client" "/usr/local/bin/aegis-debian13"
    "/usr/bin/aegis-client"
    "/etc/aegis/client"
    "/var/lib/aegis-client"
    "/var/lib/aegis-client-logs"
    "/var/lib/aegis-install/client"
    "/var/log/aegis-client"
    "/var/lib/aegis/wide-sysctl-original.txt"
    "/usr/local/lib/aegis"
    "/usr/lib/aegis"
    "/etc/systemd/system/aegis-client.service"
    "/etc/systemd/system/aegis-client.service.d"
    "/usr/lib/systemd/system/aegis-client.service"
    "/usr/lib/systemd/system/aegis-client.service.d"
    "/etc/systemd/system/aegis-wide.service"
    "/usr/lib/systemd/system/aegis-wide.service"
    "/etc/systemd/system/aegis-wide-tun-firewall.service"
    "/usr/lib/systemd/system/aegis-wide-tun-firewall.service"
    "/etc/systemd/system/aegis-device-egress-guard.service"
    "/etc/systemd/system/aegis-auto-terminal-transition.service"
    "/etc/systemd/system/aegis-auto-terminal-observer.service"
    "/etc/systemd/system/aegis-auto-terminal-a@.service"
    "/etc/systemd/system/aegis-auto-terminal-b@.service"
    "/etc/aegis-auto-terminal-source.json"
    "/etc/aegis-auto-terminal-store.json"
    "/usr/lib/systemd/system-shutdown/aegis-auto-terminal-hook"
    "/etc/systemd/system/aegis-legacy-tun-guard.service"
    "/etc/systemd/system/NetworkManager.service.d/29-aegis-legacy-tun-guard.conf"
    "/etc/systemd/system/systemd-networkd.service.d/29-aegis-legacy-tun-guard.conf"
    "/etc/systemd/system/networking.service.d/29-aegis-legacy-tun-guard.conf"
    "/etc/systemd/system/NetworkManager.service.d/30-aegis-device-guard.conf"
    "/etc/systemd/system/systemd-networkd.service.d/30-aegis-device-guard.conf"
    "/etc/systemd/system/networking.service.d/30-aegis-device-guard.conf"
    "/etc/default/aegis-client"
    "/etc/sysctl.d/99-aegis-wide.conf"
    "/usr/lib/systemd/system-preset/90-aegis-client.preset"
    "/usr/lib/tmpfiles.d/aegis-client.conf"
    "/run/NetworkManager/conf.d/90-aegis-wide-dns.conf"
)

# Systemd units that should NOT be active or enabled after purge.
LEFTOVER_UNITS=(
    "aegis-client"
    "aegis-wide"
    "aegis-wide-tun-firewall"
    "aegis-device-egress-guard" "aegis-removal-barrier" "aegis-removal-barrier-watch"
    "aegis-auto-terminal-transition"
    "aegis-auto-terminal-observer"
    "aegis-legacy-tun-guard"
)

# Recovery files are evidence to restore, never paths for a blind rm sweep.
RECOVERY_PATHS=("/etc/resolv.conf.aegis-wide-bak" "/var/lib/aegis-install/client/resolver-original.json" "/var/lib/aegis-install/client/wide-sysctl-original.txt")

# The install-method sweep and the manual purge, including a killed
# quarantine, live in one sibling. One source, after the path and owner check.
# The documented recovery (sudo bash -s -- purge < scripts/aegis-ubuntu-uninstall.sh)
# reads this wrapper from standard input: it has no file and no sibling. It then
# takes the first present fixed copy (the packaged helper, the active journal's
# retained lib/, the passive journal's retained helper tree) after the same
# owner and mode walk, and only with this commit's exact module bytes.
MANUAL_PURGE_MODULE_SHA256=cf9faa6ad4544e189ada2a1b063ed25804a43c0c6d8e1ac13e4615c6fa9c35bd
load_ubuntu_manual_purge() {
    local source_path="${WRAPPER_SOURCE}" module held digest
    if [[ -z "${source_path}" ]]; then
        module="$(first_fixed_copy lib/aegis-ubuntu-manual-purge.sh)" || return 1
    else
        # The AUTO coordinator runs this wrapper from a held descriptor. Its
        # sibling is found by the path that same inode still has, never by a guess.
        if [[ "${source_path}" =~ ^/(proc/self|dev)/fd/([0-9]+)$ ]]; then
            held="/proc/$$/fd/${BASH_REMATCH[2]}"
            source_path="$(readlink -- "${held}")" || return 1
            [[ "${source_path}" == /* && -f "${source_path}" && ! -L "${source_path}" ]] || return 1
            [[ "$(stat -L -c %d:%i -- "${held}")" == "$(stat -c %d:%i -- "${source_path}")" ]] || return 1
        fi
        [[ "${source_path}" == /* ]] || source_path="${PWD}/${source_path}"
        [[ "${source_path}" == /* && "${source_path}" != *'/../'* && "${source_path}" != *'/./'* && "${source_path}" != */.. && "${source_path}" != */. ]] || return 1
        module="${source_path%/*}/lib/aegis-ubuntu-manual-purge.sh"
    fi
    [[ -f "${module}" && ! -L "${module}" ]] || return 1
    trusted_root_path "${module}" || return 1
    if [[ -z "${source_path}" ]]; then
        digest="$(sha256sum -- "${module}")" || return 1
        [[ "${digest%% *}" == "${MANUAL_PURGE_MODULE_SHA256}" ]] || return 1
    fi
    # shellcheck source=scripts/lib/aegis-ubuntu-manual-purge.sh
    source "${module}"
}
load_ubuntu_manual_purge || {
    echo "FATAL: manual purge module refused" >&2
    exit 1
}

purge_via_bootstrap() {
    echo "method=bootstrap action=purge"
    local helper="${PURGE_HELPER}"
    if [[ -z "${helper}" ]]; then
        # Try the standard location first, then fall back to the script-dir.
        if [[ -x "${ROOT_PREFIX}/usr/local/lib/aegis/helpers/purge-installed-aegis.sh" ]]; then
            helper="${ROOT_PREFIX}/usr/local/lib/aegis/helpers/purge-installed-aegis.sh"
        elif [[ -x "${ROOT_PREFIX}/usr/local/lib/aegis/scripts/purge-installed-aegis.sh" ]]; then
            helper="${ROOT_PREFIX}/usr/local/lib/aegis/scripts/purge-installed-aegis.sh"
        elif [[ -n "${WRAPPER_SOURCE}" && -x "$(dirname "${WRAPPER_SOURCE}")/purge-installed-aegis.sh" ]]; then
            helper="$(dirname "${WRAPPER_SOURCE}")/purge-installed-aegis.sh"
        fi
    fi
    if [[ -n "${helper}" && -x "${helper}" ]]; then
        package_boot_policy_end || return 1
        teardown_wide_before_purge || return 1
        stop_client_before_log_cleanup || return 1
        cleanup_auto_runtime_logs delete || return 1
        AEGIS_PURGE_ROOT="${ROOT_PREFIX:-/}" \
            "${helper}" client --force 2>&1 | sed 's/^/  purge-helper: /'
    else
        echo "  WARN: purge-installed-aegis.sh not found — falling back to manual sweep"
        purge_manual
    fi
}


# CHG-2026-11-14-30: fail-closed removal, the same routine as the aegis-server
# postrm and purge-installed-aegis.sh. A fake-root test may name a fixture
# mount table inside its scope; the live root always reads the kernel's.
fs_table() {
    if [[ -n "${AEGIS_UNINSTALL_MOUNTINFO:-}" ]]; then
        if [[ -z "${ROOT_PREFIX}" || "${AEGIS_UNINSTALL_MOUNTINFO}" != /* ||
              -L "${AEGIS_UNINSTALL_MOUNTINFO}" || ! -f "${AEGIS_UNINSTALL_MOUNTINFO}" ]]; then
            echo "AEGIS_UNINSTALL_MOUNTINFO is honoured only for a fake root and a regular file" >&2
            return 2
        fi
        printf '%s\n' "${AEGIS_UNINSTALL_MOUNTINFO}"
    else
        printf '%s\n' /proc/self/mountinfo
    fi
}

fs_purge() {
    local mode="$1" table
    shift
    table="$(fs_table)" || return 2
    python3 -I -B - "${mode}" "${table}" "${ROOT_PREFIX:-/}" "$@" <<'PY_FS_PURGE'
# >>> AEGIS fail-closed tree removal (CHG-2026-11-14-21 D3, CHG-2026-11-14-30)
# Byte-identical wherever AEGIS purges a tree (aegis-server postrm and client
# removal hooks, purge-installed-aegis.sh, aegis-ubuntu-uninstall.sh,
# aegis_installer_auto_v2.py); a test pins every copy (CHG-2026-11-14-32).
# Every target is inspected before the first deletion. A link (other than a
# listed product link, or any link where any_link: copies keep links; they are
# unlinked, never followed), another device than the parent, a mount point at
# or below a target, an incomplete or unparsable mount table, an ancestor that
# is not a root-owned directory closed to others, a target or nested directory
# not owned by root or the tree's documented service account (TREE_OWNERS) or
# open to group or others, or a file with another hard link refuses.
# B-14 alone uses journal-bound PathOwners for exact private-view paths; its
# service UID is never added to TREE_OWNERS (CHG-2026-11-15-12, G15).
# Removal never unlinks by name where another account may write: each entry is
# held (O_PATH where the platform has it), renamed into a private 0700 root
# quarantine on the same device, compared there with the held identity and
# only then deleted; a substitute is renamed back with RENAME_NOREPLACE (or
# kept in the quarantine and reported) and the removal refuses
# (CHG-2026-11-14-32, Reviewer_a P1-a).
import os
import pwd
import re
import stat
import sys

MOUNTINFO = '/proc/self/mountinfo'
MOUNTINFO_CAP = 16 << 20
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
HOLD = getattr(os, 'O_PATH', 0)
MOUNT_LINE = re.compile(r'[0-9]+ [0-9]+ [0-9]+:[0-9]+ (\S+) (\S+) \S+( \S+)* - \S+ \S+ \S+')
# Trees a documented service account may own (installer, tmpfiles, sysusers);
# every other target and every directory below it belongs to root.
TREE_OWNERS = {'var/lib/aegis-server': ('aegis',), 'var/lib/aegis': ('aegis',),
               'var/lib/aegis-client': ('aegis', 'aegis-svc'),
               'var/log/aegis-client': ('aegis', 'aegis-svc')}


class Refused(Exception):
    pass


def mount_points(table=MOUNTINFO):
    """Every mount point of the table, read to its end; refuses a partial read."""
    try:
        with open(table, 'rb') as handle:
            raw = handle.read(MOUNTINFO_CAP + 1)
            while len(raw) <= MOUNTINFO_CAP:
                more = handle.read(MOUNTINFO_CAP + 1 - len(raw))
                if not more:
                    break
                raw += more
    except FileNotFoundError:
        if sys.platform.startswith('linux'):
            raise Refused('the mount table %s is unavailable' % table)
        return ()
    if len(raw) > MOUNTINFO_CAP:
        raise Refused('the mount table %s exceeds %d bytes' % (table, MOUNTINFO_CAP))
    if not raw or not raw.endswith(b'\n'):
        raise Refused('the mount table %s is empty or ends in an incomplete line' % table)
    points = []
    for number, line in enumerate(raw.decode('utf-8', 'surrogateescape').split('\n')[:-1], 1):
        match = MOUNT_LINE.fullmatch(line)
        if match is None:
            raise Refused('the mount table %s line %d does not parse' % (table, number))
        points.append(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), match.group(2)))
    return points


def closed_directory(fd, shown, group_ok=False):
    info = os.fstat(fd)
    mode = stat.S_IMODE(info.st_mode)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or mode & 0o002 or
            (mode & 0o020 and not group_ok)):
        raise Refused('%s is not a root-owned directory closed to group and others' % shown)
    return info


def owners_for(relative):
    """root (this euid) plus the documented service accounts of this tree."""
    owners = {os.geteuid()}
    for name in TREE_OWNERS.get(relative, ()):
        try:
            owners.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            pass
    return frozenset(owners)


def owned_directory(info, owners, shown):
    if private_entry(info, owners, shown):
        return
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners or
            stat.S_IMODE(info.st_mode) & 0o022):
        raise Refused('%s is not a directory of root or of its documented service account '
                      'closed to group and others' % shown)


class PathOwners(frozenset):
    """B-14 is an exact metadata capability, never a tree-wide service UID."""
    pass


B14_CLIENT = 'var/lib/aegis-install/client'
B14_VIEW = 'gateway-b14-private-view'
B14_JOURNAL = 'gateway-b14.private-view.json'
B14_IDENTITY = frozenset({'.lock', 'identity.json', 'device-ca.pem', 'device.key',
                          'device.csr', 'device.pem', 'online-request.json',
                          'online-response.json', 'online-completed.json',
                          'online-profile-migration.json', 'bundle-profile.sha256'})


def private_identity(info):
    # Directory size/mtime/nlink change as its checked children are removed.
    stable = (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode)
    return stable if stat.S_ISDIR(info.st_mode) else stable + (
        info.st_nlink, info.st_size, info.st_mtime_ns)


def private_entry(info, owners, shown):
    entries = getattr(owners, 'private', {})
    if shown in entries:
        if private_identity(info) != entries[shown]:
            raise Refused('%s: B-14 private-view metadata changed' % shown)
        return True
    if any(shown.startswith(view + '/') for view in getattr(owners, 'views', ())):
        raise Refused('%s: unjournaled B-14 private-view member' % shown)
    if (getattr(owners, 'relative', None) == B14_CLIENT and
            shown.startswith('/' + B14_CLIENT + '/') and info.st_uid != os.geteuid()):
        raise Refused('%s: service ownership outside the confirmed B-14 private-view' % shown)
    return False


def path_owners(root, relative, points, real_root):
    """Read only the root-private journal, never a private-view payload.

    The specification is stage_private_view/verify_private_view and
    archive_private_view/finalize_private_view_archive in gateway_control.
    Retired names bind to the exact pre-retirement journal serialization.
    Missing retired members allow repeat after an interrupted deletion; ready
    live views require the complete roster. An unknown archive always refuses.
    """
    import grp
    import hashlib
    import json
    owners = PathOwners(owners_for(relative))
    owners.private, owners.views = {}, set()
    owners.root, owners.relative = root, relative
    if relative != B14_CLIENT:
        return owners
    target = os.path.join(real_root, relative)
    if any(point == target or point.startswith(target + '/') for point in points):
        raise Refused('B-14 client tree contains a mount point')
    opened = open_parent(root, relative + '/entry')
    if opened is None:
        return owners
    parent, _leaf, safe = opened
    try:
        names = set(os.listdir(parent))
        candidates = {name for name in names if name.startswith(B14_VIEW)}
        journals = sorted(name for name in names if name.startswith(B14_JOURNAL))
        bound = set()
        for name in journals:
            prior_boot = re.fullmatch(re.escape(B14_JOURNAL) +
                                      r'\.prior-boot\.[0-9a-f]{32}\.[0-9a-f]{24}', name) is not None
            if name != B14_JOURNAL and not re.fullmatch(
                    re.escape(B14_JOURNAL) + r'\.retired\.[0-9a-f]{24}', name) and not prior_boot:
                raise Refused('unknown B-14 private-view journal name')
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=parent)
            try:
                before = os.fstat(fd)
                if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                        before.st_dev != os.fstat(parent).st_dev or
                        before.st_gid != os.getegid() or before.st_nlink != 1 or
                        stat.S_IMODE(before.st_mode) != 0o600 or before.st_size > 65536):
                    raise Refused('B-14 private-view journal custody changed')
                raw = os.read(fd, 65537)
                if len(raw) != before.st_size or private_identity(os.fstat(fd)) != private_identity(before):
                    raise Refused('B-14 private-view journal changed during read')
            finally:
                os.close(fd)
            owners.private['/' + relative + '/' + name] = private_identity(before)
            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError('duplicate key')
                    result[key] = value
                return result
            journal = json.loads(raw, object_pairs_hook=unique)
            base = {'schema', 'status', 'boot_id', 'uid', 'gid', 'members'}
            extra = {'archive'} if journal.get('status') == 'retired' else set()
            if (set(journal) not in (base | extra, base | extra | {'nonce'}) or
                    journal['schema'] != 'aegis_b14_private_view_v1' or
                    journal['status'] not in ('ready', 'preparing', 'retired') or
                    type(journal['boot_id']) is not str or not journal['boot_id'] or
                    ('nonce' in journal and (type(journal['nonce']) is not str or
                     re.fullmatch(r'[0-9a-f]{24}', journal['nonce']) is None))):
                raise Refused('B-14 private-view journal schema changed')
            account = pwd.getpwnam('aegis-gateway')
            uid, gid = journal['uid'], journal['gid']
            if (type(uid) is not int or type(gid) is not int or uid <= 0 or gid <= 0 or
                    (uid, gid) != (account.pw_uid, account.pw_gid) or uid == os.geteuid() or
                    pwd.getpwuid(uid).pw_name != 'aegis-gateway' or
                    grp.getgrgid(gid).gr_name != 'aegis-gateway'):
                raise Refused('B-14 private-view account changed')
            members = journal['members']
            preparing = journal['status'] == 'preparing'
            fixed = {'client.toml', 'gateway-capability.json', 'gateway-b14.json',
                     'bundle/bundle.json', 'bundle/outer-ca.pem', 'bundle/inner-ca.pem',
                     'bundle/device-ca.pem', 'identity/.lock', 'identity/identity.json',
                     'identity/device.key', 'identity/device.pem', 'identity/bundle-profile.sha256'}
            allowed = fixed | {'identity/' + leaf for leaf in B14_IDENTITY}
            if type(members) is not dict or not fixed <= set(members):
                raise Refused('B-14 private-view member roster is incomplete')
            for key, record in members.items():
                if (key not in allowed or type(record) is not dict or
                        set(record) != {'source', 'source_sha256', 'view_sha256'} or
                        type(record['source']) is not str or not record['source'].startswith('/') or
                        any(type(record[field]) is not str or re.fullmatch(r'[0-9a-f]{64}', record[field]) is None
                            for field in ('source_sha256', 'view_sha256'))):
                    raise Refused('B-14 private-view member record changed')
            if journal['status'] == 'retired':
                archive = journal['archive']
                prefix = '/' + B14_CLIENT + '/' + B14_VIEW + '.retired.'
                if type(archive) is not str or re.fullmatch(re.escape(prefix) + r'[0-9a-f]{24}', archive) is None:
                    raise Refused('B-14 private-view archive path changed')
                view, tag = archive.rsplit('/', 1)[1], archive.rsplit('.', 1)[1]
                original = {key: value for key, value in journal.items() if key != 'archive'}
                tags = {}
                for status in ('ready', 'preparing'):
                    original['status'] = status
                    tags[status] = hashlib.sha256((json.dumps(original, sort_keys=True) + '\n').encode()).hexdigest()[:24]
                if tag not in tags.values() or (not prior_boot and
                        name not in (B14_JOURNAL, B14_JOURNAL + '.retired.' + tag)):
                    raise Refused('B-14 private-view archive is not bound to its journal')
                preparing = tag == tags['preparing']
                partial = True
            else:
                if name != B14_JOURNAL:
                    raise Refused('B-14 private-view live journal has a retired name')
                pending = B14_VIEW + '.retired.' + hashlib.sha256(raw).hexdigest()[:24]
                view = B14_VIEW if B14_VIEW in names else pending
                partial = journal['status'] == 'preparing' or view == pending
            if view in bound or (journal['status'] == 'retired' and B14_VIEW in names and B14_JOURNAL == name):
                raise Refused('B-14 private-view has conflicting journals')
            bound.add(view)
            shown = '/' + relative + '/' + view
            owners.views.add(shown)
            if view not in names:
                if journal['status'] in ('preparing', 'retired'):
                    continue  # before first mkdir, or after archive removal
                raise Refused('B-14 private-view disappeared')
            target = os.path.join(real_root, relative, view)
            if any(point == target or point.startswith(target + '/') for point in points):
                raise Refused('B-14 private-view contains a mount point')
            vfd = os.open(view, DIRECTORY, dir_fd=parent)
            try:
                top = os.fstat(vfd)
                if (top.st_dev != os.fstat(parent).st_dev or top.st_uid != os.geteuid() or
                        top.st_gid != os.getegid() or stat.S_IMODE(top.st_mode) != 0o700):
                    raise Refused('B-14 private-view root custody changed')
                owners.private[shown] = private_identity(top)
                directories = {'content', 'content/bundle', 'content/identity', 'content/state', 'content/log'}
                expected = directories | {'content/' + key for key in members}
                seen = set()
                for walk, dirs, files, dfd in os.fwalk('.', dir_fd=vfd, follow_symlinks=False):
                    for leaf in dirs + files:
                        rel = (walk[2:] + '/' if walk != '.' else '') + leaf
                        info = os.stat(leaf, dir_fd=dfd, follow_symlinks=False)
                        mutable = rel.rsplit('/', 1)[0] in ('content/state', 'content/log')
                        directory = rel in directories
                        mode = stat.S_IMODE(info.st_mode)
                        custody = (info.st_uid, info.st_gid) == (uid, gid)
                        if preparing:
                            custody = custody or (info.st_uid, info.st_gid) == (os.geteuid(), os.getegid())
                        if (info.st_dev != top.st_dev or not custody or
                                (rel not in expected and not mutable) or
                                (directory and (not stat.S_ISDIR(info.st_mode) or mode != 0o700)) or
                                (not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                                 (mode & 0o7133 if mutable else mode != 0o600)))):
                            raise Refused('B-14 private-view member custody changed')
                        owners.private[shown + '/' + rel] = private_identity(info)
                        seen.add(rel)
                if not partial and not expected <= seen:
                    raise Refused('B-14 private-view member disappeared')
            finally:
                os.close(vfd)
        if candidates - bound:
            raise Refused('B-14 private-view has an unknown or unjournaled archive')
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        raise Refused('B-14 private-view journal/account is invalid') from error
    finally:
        os.close(parent)
        os.close(safe)
    return owners


def rename_noreplace(src_fd, src, dst_fd, dst):
    """renameat2(RENAME_NOREPLACE) (macOS: renameatx_np RENAME_EXCL); False if absent."""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        call = getattr(libc, 'renameat2', None)
        flag = 1
        if call is None:
            call, flag = getattr(libc, 'renameatx_np', None), 4
        if call is None:
            return False
        return call(src_fd, os.fsencode(src), dst_fd, os.fsencode(dst), flag) == 0
    except (OSError, AttributeError, TypeError):
        return False


def hold(fd, name, info, shown):
    """An fd on the entry itself, never following it; None where impossible."""
    if HOLD:
        held = os.open(name, HOLD | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    elif stat.S_ISREG(info.st_mode):
        held = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                       dir_fd=fd)
    else:
        return None
    mine = os.fstat(held)
    if (mine.st_dev, mine.st_ino) != (info.st_dev, info.st_ino):
        os.close(held)
        raise Refused('%s changed before its removal' % shown)
    return held


def remove_held(fd, name, info, shown, quarantine, held=None, text=None, owners=None):
    """Delete fd/name only once it sits in the private quarantine as the original.

    info is the lstat the caller checked; held (an fd on the original) is
    opened here when not given. A substitute found in the quarantine is put
    back under its name with RENAME_NOREPLACE, or kept in the quarantine, and
    the removal refuses: no object other than the original is ever deleted.
    """
    if not stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode) and info.st_nlink != 1:
        raise Refused('%s has another hard link' % shown)
    qfd, qname = quarantine
    own = held is None
    if own:
        held = hold(fd, name, info, shown)
    try:
        if text is not None and os.readlink(name, dir_fd=fd) != text:
            raise Refused('%s changed before its removal' % shown)
        mine = os.fstat(held) if held is not None else info
        if (mine.st_dev, mine.st_ino) != (info.st_dev, info.st_ino):
            raise Refused('%s changed before its removal' % shown)
        private_entry(mine, owners, shown)
        slot = os.urandom(12).hex()
        os.rename(name, slot, src_dir_fd=fd, dst_dir_fd=qfd)
        moved = os.stat(slot, dir_fd=qfd, follow_symlinks=False)
        if ((moved.st_dev, moved.st_ino) != (mine.st_dev, mine.st_ino) or
                stat.S_IFMT(moved.st_mode) != stat.S_IFMT(info.st_mode) or
                (text is not None and os.readlink(slot, dir_fd=qfd) != text)):
            if rename_noreplace(qfd, slot, fd, name):
                raise Refused('%s was replaced during the purge; the replacement was put back '
                              'and nothing else was deleted' % shown)
            raise Refused('%s was replaced during the purge; the replacement is kept in the '
                           'quarantine %s/%s and nothing else was deleted' % (shown, qname, slot))
        private_entry(moved, owners, shown)
        if stat.S_ISDIR(moved.st_mode):
            os.rmdir(slot, dir_fd=qfd)
        else:
            os.unlink(slot, dir_fd=qfd)
        if held is not None and not stat.S_ISDIR(info.st_mode) and os.fstat(held).st_nlink != 0:
            raise Refused('%s survived its removal under another name' % shown)
    finally:
        if own and held is not None:
            os.close(held)


def open_quarantine(parent_fd, dev):
    """A private 0700 root directory under parent_fd, on device dev."""
    name = '.aegis-quarantine-' + os.urandom(12).hex()
    os.mkdir(name, 0o700, dir_fd=parent_fd)
    qfd = os.open(name, DIRECTORY, dir_fd=parent_fd)
    info = os.fstat(qfd)
    if (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or
            info.st_dev != dev):
        os.close(qfd)
        raise Refused('the purge quarantine is not a private directory on the target device')
    return qfd, name


def close_quarantine(parent_fd, quarantine):
    """rmdir the empty quarantine; parent_fd is a root-owned closed directory."""
    qfd, name = quarantine
    try:
        if os.listdir(qfd):
            raise Refused('the purge quarantine %s still holds entries; they were kept' % name)
        held, named = os.fstat(qfd), os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino):
            raise Refused('the purge quarantine %s changed; it was kept' % name)
        os.rmdir(name, dir_fd=parent_fd)
    finally:
        os.close(qfd)


def open_parent(root, relative, group_ok=()):
    """(fd, leaf, safe) of the parent, reached without following a link; None when absent.

    group_ok names stock ancestors that are group-writable by design (Ubuntu's
    /var/log is root:syslog 0775); they stay root-owned and closed to others.
    safe is a duplicate of the nearest ancestor closed to group and others too:
    the quarantine lives there, where no other account can rename it.
    """
    parts = relative.split('/')
    if not relative or any(part in ('', '.', '..') for part in parts):
        raise Refused('%r is not a plain relative path' % relative)
    fd = os.open(root, DIRECTORY)
    safe = None
    try:
        closed_directory(fd, 'the purge root')
        safe = os.dup(fd)
        for depth, part in enumerate(parts[:-1]):
            shown = '/' + '/'.join(parts[:depth + 1])
            try:
                child = os.open(part, DIRECTORY, dir_fd=fd)
            except FileNotFoundError:
                os.close(fd)
                os.close(safe)
                return None
            except OSError:
                raise Refused('%s is a link or not a directory' % shown)
            os.close(fd)
            fd = child
            # An ancestor may be its own mount (/var, /etc); only the target
            # itself must share its parent's device (inspect).
            info = closed_directory(fd, shown, shown[1:] in group_ok)
            if not stat.S_IMODE(info.st_mode) & 0o022:
                os.close(safe)
                safe = os.dup(fd)
        return fd, parts[-1], safe
    except BaseException:
        os.close(fd)
        if safe is not None:
            os.close(safe)
        raise


def release(plan):
    for fd in (plan[0], plan[5]):
        try:
            os.close(fd)
        except OSError:
            pass


def inspect(root, relative, points, real_root, directory=True, links=(), group_ok=(),
            any_link=False):
    """Preflight one target; None when absent. links: (path, text) pairs of the
    product's own links, which are unlinked; any other link refuses."""
    opened = open_parent(root, relative, group_ok)
    if opened is None:
        return None
    parent, leaf, safe = opened
    try:
        owners = path_owners(root, relative, points, real_root)
        try:
            info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            os.close(parent)
            os.close(safe)
            return None
        if stat.S_ISLNK(info.st_mode):
            raise Refused('/%s is a symbolic link' % relative)
        if directory and not stat.S_ISDIR(info.st_mode):
            raise Refused('/%s is not a directory' % relative)
        dev = os.fstat(parent).st_dev
        if info.st_dev != dev:
            raise Refused('/%s is on another device than its parent' % relative)
        if os.fstat(safe).st_dev != dev:
            raise Refused('/%s has no private quarantine on its own device' % relative)
        target = os.path.join(real_root, relative)
        for point in points:
            if point == target or point.startswith(target + '/'):
                raise Refused('/%s holds the mount point %s' % (relative, point))
        if not stat.S_ISDIR(info.st_mode):
            if info.st_uid not in owners:
                raise Refused('/%s is not owned by root or its documented service account'
                              % relative)
            if info.st_nlink != 1:
                raise Refused('/%s has another hard link' % relative)
        else:
            owned_directory(info, owners, '/' + relative)
            base = os.path.dirname(relative)
            for top, dirs, files, dirfd in os.fwalk(leaf, dir_fd=parent, follow_symlinks=False):
                shown = '/' + (base + '/' if base else '') + top
                if os.fstat(dirfd).st_dev != dev:
                    raise Refused('%s is on another device' % shown)
                for name in dirs + files:
                    entry = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
                    private_entry(entry, owners, shown + '/' + name)
                    if stat.S_ISLNK(entry.st_mode):
                        if not any_link and (shown[1:] + '/' + name,
                                             os.readlink(name, dir_fd=dirfd)) not in links:
                            raise Refused('%s/%s is a symbolic link' % (shown, name))
                    elif entry.st_dev != dev:
                        raise Refused('%s/%s is on another device' % (shown, name))
                    elif stat.S_ISDIR(entry.st_mode):
                        owned_directory(entry, owners, shown + '/' + name)
                    elif entry.st_nlink != 1:
                        raise Refused('%s/%s has another hard link' % (shown, name))
        return parent, leaf, dev, (info.st_dev, info.st_ino), relative, safe, owners
    except BaseException:
        os.close(parent)
        os.close(safe)
        raise


def erase_open(fd, dev, shown, links, any_link=False, last=None, owners=None, quarantine=None):
    """Empty an opened directory; every child is re-checked at deletion time.

    last names a leaf removed only after everything else (a manifest that
    must outlive what it describes). owners are the uids a directory below may
    belong to; quarantine is (fd, name) from open_quarantine.
    """
    if os.fstat(fd).st_dev != dev:
        raise Refused('%s changed device during the purge' % shown)
    if owners is None or quarantine is None:
        raise Refused('%s: removal without owners or quarantine' % shown)
    with os.scandir(fd) as entries:
        names = sorted(entry.name for entry in entries)
    if last in names:
        names.remove(last)
        names.append(last)
    for name in names:
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        where = shown + '/' + name
        private_entry(info, owners, where)
        if stat.S_ISLNK(info.st_mode):
            text = os.readlink(name, dir_fd=fd)
            if not any_link and (where[1:], text) not in links:
                raise Refused('%s is a symbolic link' % where)
            remove_held(fd, name, info, where, quarantine, None, text, owners)
        elif info.st_dev != dev:
            raise Refused('%s changed device during the purge' % where)
        elif stat.S_ISDIR(info.st_mode):
            child = os.open(name, DIRECTORY, dir_fd=fd)
            try:
                opened = os.fstat(child)
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise Refused('%s changed during the purge' % where)
                owned_directory(opened, owners, where)
                erase_open(child, dev, where, links, any_link, None, owners, quarantine)
                remove_held(fd, name, info, where, quarantine, child, owners=owners)
            finally:
                os.close(child)
        else:
            remove_held(fd, name, info, where, quarantine, owners=owners)


def erase(parent, leaf, dev, identity, relative, safe, owners, links=(), any_link=False):
    if getattr(owners, 'private', None):
        current = path_owners(owners.root, relative, mount_points(), os.path.realpath(owners.root))
        if current.private != owners.private or current.views != owners.views:
            raise Refused('B-14 private-view changed after preflight')
    info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
    if (info.st_dev, info.st_ino) != identity or stat.S_ISLNK(info.st_mode):
        raise Refused('/%s changed after the preflight' % relative)
    quarantine = open_quarantine(safe, dev)
    try:
        if not stat.S_ISDIR(info.st_mode):
            remove_held(parent, leaf, info, '/' + relative, quarantine, owners=owners)
        else:
            fd = os.open(leaf, DIRECTORY, dir_fd=parent)
            try:
                opened = os.fstat(fd)
                if (opened.st_dev, opened.st_ino) != identity:
                    raise Refused('/%s changed after the preflight' % relative)
                owned_directory(opened, owners, '/' + relative)
                erase_open(fd, dev, '/' + relative, links, any_link, None, owners, quarantine)
                remove_held(parent, leaf, info, '/' + relative, quarantine, fd, owners=owners)
            finally:
                os.close(fd)
    except BaseException:
        # Keep the first refusal; a quarantine still holding a kept
        # replacement stays in place.
        try:
            close_quarantine(safe, quarantine)
        except (Refused, OSError):
            pass
        raise
    close_quarantine(safe, quarantine)
# <<< AEGIS fail-closed tree removal

# Release removal (CHG-2026-11-14-30): argv = mode table root target...; mode
# preflight inspects every target, remove inspects every target and then
# deletes them. The product's own config link is unlinked; /var/log is
# group-writable by design on Ubuntu.
LINKS = (('etc/aegis/client/aegis.toml', 'aegis-client.toml'),)
GROUP_OK = ('var/log',)
# Retained uninstall copies keep copied links (CHG-2026-11-14-32).
COPIES = re.compile(r'var/lib/aegis-auto-(?:passive-)?uninstall-completed-[0-9a-f]{32}')
mode, table, root = sys.argv[1:4]
plans = []
deleting = False
try:
    if mode not in ('preflight', 'remove'):
        raise Refused('unknown removal mode %r' % mode)
    points = mount_points(table)
    real_root = os.path.realpath(root)
    for relative in sys.argv[4:]:
        copy = COPIES.fullmatch(relative) is not None
        plan = inspect(root, relative, points, real_root, False, LINKS, GROUP_OK, copy)
        if plan is not None:
            plans.append((plan, copy))
    if mode == 'remove':
        deleting = True
        for plan, copy in plans:
            erase(*plan, LINKS, copy)
except (Refused, OSError, RecursionError) as error:
    print('AEGIS purge refused: %s. %s' % (
        error, 'Deletion stopped; repeat the purge after fixing it.' if deleting else
        'Nothing was deleted.'), file=sys.stderr)
    sys.exit(1)
finally:
    for plan, _copy in plans:
        release(plan)
PY_FS_PURGE
}


# --- verify ---------------------------------------------------------------

verify_network_clean() {
    # File-prefix fixtures are not a Linux network namespace. Do not inspect
    # or certify the runner's networking as if it belonged to that fixture.
    [[ -z "${ROOT_PREFIX}" ]] || return 0
    local rc=0 output tool
    for tool in iptables-save ip6tables-save; do
        if ! command -v "${tool}" >/dev/null 2>&1; then
            echo "verify=unmeasured check=${tool}"
            rc=1
        elif ! output="$("${tool}" 2>/dev/null)"; then
            echo "verify=unmeasured check=${tool}"
            rc=1
        elif [[ "${output}" == *AEGIS_WIDE* ]]; then
            echo "verify=leftover check=${tool}"
            rc=1
        fi
    done
    if command -v nft >/dev/null 2>&1; then
        if ! output="$(nft list tables 2>/dev/null)"; then
            echo "verify=unmeasured check=nft"
            rc=1
        elif [[ "${output}" == *aegis_wide* || "${output}" == *aegis_device_guard* || "${output}" == *aegis_legacy_tun_guard* || "${output}" == *aegis_removal_barrier* ]]; then
            echo "verify=leftover check=nft"
            rc=1
        fi
    fi
    if ! output="$(ip -o link show 2>/dev/null)"; then
        echo "verify=unmeasured check=interfaces"
        rc=1
    elif [[ "${output}" == *aegis-tun* ]]; then
        echo "verify=leftover check=tun"
        rc=1
    fi
    for tool in -4 -6; do
        if ! output="$(ip "${tool}" rule show 2>/dev/null)"; then
            echo "verify=unmeasured check=policy-rules${tool}"
            rc=1
        elif grep -Eq 'fwmark (0x)?1(/[^ ]+)? .*lookup 100( |$)' <<< "${output}"; then
            echo "verify=leftover check=policy-rules${tool}"
            rc=1
        fi
    done
    if [[ -e /etc/resolv.conf.aegis-wide-bak || -L /etc/resolv.conf.aegis-wide-bak ]] \
        || grep -q '^# Managed by aegis' /etc/resolv.conf 2>/dev/null; then
        echo "verify=leftover check=resolver-recovery"
        rc=1
    fi
    return "${rc}"
}

# Purge deletes every regular root file in the identity directory, including a
# NamedTempFile leftover and files outside the old name list, then rmdir.
# A symlink, a hard link, or a failed rmdir refuses the purge. The release
# floor is not part of this sweep. Secret names inside a completed passive
# uninstall copy are removed the same way.
erase_client_secrets() {
    python3 -I -B - "${1:-/}" "${2:-/proc/self/mountinfo}" "${3:-delete}" <<'PY'
# >>> AEGIS fail-closed tree removal (CHG-2026-11-14-21 D3, CHG-2026-11-14-30)
# Byte-identical wherever AEGIS purges a tree (aegis-server postrm and client
# removal hooks, purge-installed-aegis.sh, aegis-ubuntu-uninstall.sh,
# aegis_installer_auto_v2.py); a test pins every copy (CHG-2026-11-14-32).
# Every target is inspected before the first deletion. A link (other than a
# listed product link, or any link where any_link: copies keep links; they are
# unlinked, never followed), another device than the parent, a mount point at
# or below a target, an incomplete or unparsable mount table, an ancestor that
# is not a root-owned directory closed to others, a target or nested directory
# not owned by root or the tree's documented service account (TREE_OWNERS) or
# open to group or others, or a file with another hard link refuses.
# B-14 alone uses journal-bound PathOwners for exact private-view paths; its
# service UID is never added to TREE_OWNERS (CHG-2026-11-15-12, G15).
# Removal never unlinks by name where another account may write: each entry is
# held (O_PATH where the platform has it), renamed into a private 0700 root
# quarantine on the same device, compared there with the held identity and
# only then deleted; a substitute is renamed back with RENAME_NOREPLACE (or
# kept in the quarantine and reported) and the removal refuses
# (CHG-2026-11-14-32, Reviewer_a P1-a).
import os
import pwd
import re
import stat
import sys

MOUNTINFO = '/proc/self/mountinfo'
MOUNTINFO_CAP = 16 << 20
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
HOLD = getattr(os, 'O_PATH', 0)
MOUNT_LINE = re.compile(r'[0-9]+ [0-9]+ [0-9]+:[0-9]+ (\S+) (\S+) \S+( \S+)* - \S+ \S+ \S+')
# Trees a documented service account may own (installer, tmpfiles, sysusers);
# every other target and every directory below it belongs to root.
TREE_OWNERS = {'var/lib/aegis-server': ('aegis',), 'var/lib/aegis': ('aegis',),
               'var/lib/aegis-client': ('aegis', 'aegis-svc'),
               'var/log/aegis-client': ('aegis', 'aegis-svc')}


class Refused(Exception):
    pass


def mount_points(table=MOUNTINFO):
    """Every mount point of the table, read to its end; refuses a partial read."""
    try:
        with open(table, 'rb') as handle:
            raw = handle.read(MOUNTINFO_CAP + 1)
            while len(raw) <= MOUNTINFO_CAP:
                more = handle.read(MOUNTINFO_CAP + 1 - len(raw))
                if not more:
                    break
                raw += more
    except FileNotFoundError:
        if sys.platform.startswith('linux'):
            raise Refused('the mount table %s is unavailable' % table)
        return ()
    if len(raw) > MOUNTINFO_CAP:
        raise Refused('the mount table %s exceeds %d bytes' % (table, MOUNTINFO_CAP))
    if not raw or not raw.endswith(b'\n'):
        raise Refused('the mount table %s is empty or ends in an incomplete line' % table)
    points = []
    for number, line in enumerate(raw.decode('utf-8', 'surrogateescape').split('\n')[:-1], 1):
        match = MOUNT_LINE.fullmatch(line)
        if match is None:
            raise Refused('the mount table %s line %d does not parse' % (table, number))
        points.append(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), match.group(2)))
    return points


def closed_directory(fd, shown, group_ok=False):
    info = os.fstat(fd)
    mode = stat.S_IMODE(info.st_mode)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or mode & 0o002 or
            (mode & 0o020 and not group_ok)):
        raise Refused('%s is not a root-owned directory closed to group and others' % shown)
    return info


def owners_for(relative):
    """root (this euid) plus the documented service accounts of this tree."""
    owners = {os.geteuid()}
    for name in TREE_OWNERS.get(relative, ()):
        try:
            owners.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            pass
    return frozenset(owners)


def owned_directory(info, owners, shown):
    if private_entry(info, owners, shown):
        return
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners or
            stat.S_IMODE(info.st_mode) & 0o022):
        raise Refused('%s is not a directory of root or of its documented service account '
                      'closed to group and others' % shown)


class PathOwners(frozenset):
    """B-14 is an exact metadata capability, never a tree-wide service UID."""
    pass


B14_CLIENT = 'var/lib/aegis-install/client'
B14_VIEW = 'gateway-b14-private-view'
B14_JOURNAL = 'gateway-b14.private-view.json'
B14_IDENTITY = frozenset({'.lock', 'identity.json', 'device-ca.pem', 'device.key',
                          'device.csr', 'device.pem', 'online-request.json',
                          'online-response.json', 'online-completed.json',
                          'online-profile-migration.json', 'bundle-profile.sha256'})


def private_identity(info):
    # Directory size/mtime/nlink change as its checked children are removed.
    stable = (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode)
    return stable if stat.S_ISDIR(info.st_mode) else stable + (
        info.st_nlink, info.st_size, info.st_mtime_ns)


def private_entry(info, owners, shown):
    entries = getattr(owners, 'private', {})
    if shown in entries:
        if private_identity(info) != entries[shown]:
            raise Refused('%s: B-14 private-view metadata changed' % shown)
        return True
    if any(shown.startswith(view + '/') for view in getattr(owners, 'views', ())):
        raise Refused('%s: unjournaled B-14 private-view member' % shown)
    if (getattr(owners, 'relative', None) == B14_CLIENT and
            shown.startswith('/' + B14_CLIENT + '/') and info.st_uid != os.geteuid()):
        raise Refused('%s: service ownership outside the confirmed B-14 private-view' % shown)
    return False


def path_owners(root, relative, points, real_root):
    """Read only the root-private journal, never a private-view payload.

    The specification is stage_private_view/verify_private_view and
    archive_private_view/finalize_private_view_archive in gateway_control.
    Retired names bind to the exact pre-retirement journal serialization.
    Missing retired members allow repeat after an interrupted deletion; ready
    live views require the complete roster. An unknown archive always refuses.
    """
    import grp
    import hashlib
    import json
    owners = PathOwners(owners_for(relative))
    owners.private, owners.views = {}, set()
    owners.root, owners.relative = root, relative
    if relative != B14_CLIENT:
        return owners
    target = os.path.join(real_root, relative)
    if any(point == target or point.startswith(target + '/') for point in points):
        raise Refused('B-14 client tree contains a mount point')
    opened = open_parent(root, relative + '/entry')
    if opened is None:
        return owners
    parent, _leaf, safe = opened
    try:
        names = set(os.listdir(parent))
        candidates = {name for name in names if name.startswith(B14_VIEW)}
        journals = sorted(name for name in names if name.startswith(B14_JOURNAL))
        bound = set()
        for name in journals:
            prior_boot = re.fullmatch(re.escape(B14_JOURNAL) +
                                      r'\.prior-boot\.[0-9a-f]{32}\.[0-9a-f]{24}', name) is not None
            if name != B14_JOURNAL and not re.fullmatch(
                    re.escape(B14_JOURNAL) + r'\.retired\.[0-9a-f]{24}', name) and not prior_boot:
                raise Refused('unknown B-14 private-view journal name')
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                         dir_fd=parent)
            try:
                before = os.fstat(fd)
                if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                        before.st_dev != os.fstat(parent).st_dev or
                        before.st_gid != os.getegid() or before.st_nlink != 1 or
                        stat.S_IMODE(before.st_mode) != 0o600 or before.st_size > 65536):
                    raise Refused('B-14 private-view journal custody changed')
                raw = os.read(fd, 65537)
                if len(raw) != before.st_size or private_identity(os.fstat(fd)) != private_identity(before):
                    raise Refused('B-14 private-view journal changed during read')
            finally:
                os.close(fd)
            owners.private['/' + relative + '/' + name] = private_identity(before)
            def unique(pairs):
                result = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError('duplicate key')
                    result[key] = value
                return result
            journal = json.loads(raw, object_pairs_hook=unique)
            base = {'schema', 'status', 'boot_id', 'uid', 'gid', 'members'}
            extra = {'archive'} if journal.get('status') == 'retired' else set()
            if (set(journal) not in (base | extra, base | extra | {'nonce'}) or
                    journal['schema'] != 'aegis_b14_private_view_v1' or
                    journal['status'] not in ('ready', 'preparing', 'retired') or
                    type(journal['boot_id']) is not str or not journal['boot_id'] or
                    ('nonce' in journal and (type(journal['nonce']) is not str or
                     re.fullmatch(r'[0-9a-f]{24}', journal['nonce']) is None))):
                raise Refused('B-14 private-view journal schema changed')
            account = pwd.getpwnam('aegis-gateway')
            uid, gid = journal['uid'], journal['gid']
            if (type(uid) is not int or type(gid) is not int or uid <= 0 or gid <= 0 or
                    (uid, gid) != (account.pw_uid, account.pw_gid) or uid == os.geteuid() or
                    pwd.getpwuid(uid).pw_name != 'aegis-gateway' or
                    grp.getgrgid(gid).gr_name != 'aegis-gateway'):
                raise Refused('B-14 private-view account changed')
            members = journal['members']
            preparing = journal['status'] == 'preparing'
            fixed = {'client.toml', 'gateway-capability.json', 'gateway-b14.json',
                     'bundle/bundle.json', 'bundle/outer-ca.pem', 'bundle/inner-ca.pem',
                     'bundle/device-ca.pem', 'identity/.lock', 'identity/identity.json',
                     'identity/device.key', 'identity/device.pem', 'identity/bundle-profile.sha256'}
            allowed = fixed | {'identity/' + leaf for leaf in B14_IDENTITY}
            if type(members) is not dict or not fixed <= set(members):
                raise Refused('B-14 private-view member roster is incomplete')
            for key, record in members.items():
                if (key not in allowed or type(record) is not dict or
                        set(record) != {'source', 'source_sha256', 'view_sha256'} or
                        type(record['source']) is not str or not record['source'].startswith('/') or
                        any(type(record[field]) is not str or re.fullmatch(r'[0-9a-f]{64}', record[field]) is None
                            for field in ('source_sha256', 'view_sha256'))):
                    raise Refused('B-14 private-view member record changed')
            if journal['status'] == 'retired':
                archive = journal['archive']
                prefix = '/' + B14_CLIENT + '/' + B14_VIEW + '.retired.'
                if type(archive) is not str or re.fullmatch(re.escape(prefix) + r'[0-9a-f]{24}', archive) is None:
                    raise Refused('B-14 private-view archive path changed')
                view, tag = archive.rsplit('/', 1)[1], archive.rsplit('.', 1)[1]
                original = {key: value for key, value in journal.items() if key != 'archive'}
                tags = {}
                for status in ('ready', 'preparing'):
                    original['status'] = status
                    tags[status] = hashlib.sha256((json.dumps(original, sort_keys=True) + '\n').encode()).hexdigest()[:24]
                if tag not in tags.values() or (not prior_boot and
                        name not in (B14_JOURNAL, B14_JOURNAL + '.retired.' + tag)):
                    raise Refused('B-14 private-view archive is not bound to its journal')
                preparing = tag == tags['preparing']
                partial = True
            else:
                if name != B14_JOURNAL:
                    raise Refused('B-14 private-view live journal has a retired name')
                pending = B14_VIEW + '.retired.' + hashlib.sha256(raw).hexdigest()[:24]
                view = B14_VIEW if B14_VIEW in names else pending
                partial = journal['status'] == 'preparing' or view == pending
            if view in bound or (journal['status'] == 'retired' and B14_VIEW in names and B14_JOURNAL == name):
                raise Refused('B-14 private-view has conflicting journals')
            bound.add(view)
            shown = '/' + relative + '/' + view
            owners.views.add(shown)
            if view not in names:
                if journal['status'] in ('preparing', 'retired'):
                    continue  # before first mkdir, or after archive removal
                raise Refused('B-14 private-view disappeared')
            target = os.path.join(real_root, relative, view)
            if any(point == target or point.startswith(target + '/') for point in points):
                raise Refused('B-14 private-view contains a mount point')
            vfd = os.open(view, DIRECTORY, dir_fd=parent)
            try:
                top = os.fstat(vfd)
                if (top.st_dev != os.fstat(parent).st_dev or top.st_uid != os.geteuid() or
                        top.st_gid != os.getegid() or stat.S_IMODE(top.st_mode) != 0o700):
                    raise Refused('B-14 private-view root custody changed')
                owners.private[shown] = private_identity(top)
                directories = {'content', 'content/bundle', 'content/identity', 'content/state', 'content/log'}
                expected = directories | {'content/' + key for key in members}
                seen = set()
                for walk, dirs, files, dfd in os.fwalk('.', dir_fd=vfd, follow_symlinks=False):
                    for leaf in dirs + files:
                        rel = (walk[2:] + '/' if walk != '.' else '') + leaf
                        info = os.stat(leaf, dir_fd=dfd, follow_symlinks=False)
                        mutable = rel.rsplit('/', 1)[0] in ('content/state', 'content/log')
                        directory = rel in directories
                        mode = stat.S_IMODE(info.st_mode)
                        custody = (info.st_uid, info.st_gid) == (uid, gid)
                        if preparing:
                            custody = custody or (info.st_uid, info.st_gid) == (os.geteuid(), os.getegid())
                        if (info.st_dev != top.st_dev or not custody or
                                (rel not in expected and not mutable) or
                                (directory and (not stat.S_ISDIR(info.st_mode) or mode != 0o700)) or
                                (not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                                 (mode & 0o7133 if mutable else mode != 0o600)))):
                            raise Refused('B-14 private-view member custody changed')
                        owners.private[shown + '/' + rel] = private_identity(info)
                        seen.add(rel)
                if not partial and not expected <= seen:
                    raise Refused('B-14 private-view member disappeared')
            finally:
                os.close(vfd)
        if candidates - bound:
            raise Refused('B-14 private-view has an unknown or unjournaled archive')
    except (ValueError, TypeError, KeyError, AttributeError) as error:
        raise Refused('B-14 private-view journal/account is invalid') from error
    finally:
        os.close(parent)
        os.close(safe)
    return owners


def rename_noreplace(src_fd, src, dst_fd, dst):
    """renameat2(RENAME_NOREPLACE) (macOS: renameatx_np RENAME_EXCL); False if absent."""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        call = getattr(libc, 'renameat2', None)
        flag = 1
        if call is None:
            call, flag = getattr(libc, 'renameatx_np', None), 4
        if call is None:
            return False
        return call(src_fd, os.fsencode(src), dst_fd, os.fsencode(dst), flag) == 0
    except (OSError, AttributeError, TypeError):
        return False


def hold(fd, name, info, shown):
    """An fd on the entry itself, never following it; None where impossible."""
    if HOLD:
        held = os.open(name, HOLD | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    elif stat.S_ISREG(info.st_mode):
        held = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                       dir_fd=fd)
    else:
        return None
    mine = os.fstat(held)
    if (mine.st_dev, mine.st_ino) != (info.st_dev, info.st_ino):
        os.close(held)
        raise Refused('%s changed before its removal' % shown)
    return held


def remove_held(fd, name, info, shown, quarantine, held=None, text=None, owners=None):
    """Delete fd/name only once it sits in the private quarantine as the original.

    info is the lstat the caller checked; held (an fd on the original) is
    opened here when not given. A substitute found in the quarantine is put
    back under its name with RENAME_NOREPLACE, or kept in the quarantine, and
    the removal refuses: no object other than the original is ever deleted.
    """
    if not stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode) and info.st_nlink != 1:
        raise Refused('%s has another hard link' % shown)
    qfd, qname = quarantine
    own = held is None
    if own:
        held = hold(fd, name, info, shown)
    try:
        if text is not None and os.readlink(name, dir_fd=fd) != text:
            raise Refused('%s changed before its removal' % shown)
        mine = os.fstat(held) if held is not None else info
        if (mine.st_dev, mine.st_ino) != (info.st_dev, info.st_ino):
            raise Refused('%s changed before its removal' % shown)
        private_entry(mine, owners, shown)
        slot = os.urandom(12).hex()
        os.rename(name, slot, src_dir_fd=fd, dst_dir_fd=qfd)
        moved = os.stat(slot, dir_fd=qfd, follow_symlinks=False)
        if ((moved.st_dev, moved.st_ino) != (mine.st_dev, mine.st_ino) or
                stat.S_IFMT(moved.st_mode) != stat.S_IFMT(info.st_mode) or
                (text is not None and os.readlink(slot, dir_fd=qfd) != text)):
            if rename_noreplace(qfd, slot, fd, name):
                raise Refused('%s was replaced during the purge; the replacement was put back '
                              'and nothing else was deleted' % shown)
            raise Refused('%s was replaced during the purge; the replacement is kept in the '
                           'quarantine %s/%s and nothing else was deleted' % (shown, qname, slot))
        private_entry(moved, owners, shown)
        if stat.S_ISDIR(moved.st_mode):
            os.rmdir(slot, dir_fd=qfd)
        else:
            os.unlink(slot, dir_fd=qfd)
        if held is not None and not stat.S_ISDIR(info.st_mode) and os.fstat(held).st_nlink != 0:
            raise Refused('%s survived its removal under another name' % shown)
    finally:
        if own and held is not None:
            os.close(held)


def open_quarantine(parent_fd, dev):
    """A private 0700 root directory under parent_fd, on device dev."""
    name = '.aegis-quarantine-' + os.urandom(12).hex()
    os.mkdir(name, 0o700, dir_fd=parent_fd)
    qfd = os.open(name, DIRECTORY, dir_fd=parent_fd)
    info = os.fstat(qfd)
    if (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or
            info.st_dev != dev):
        os.close(qfd)
        raise Refused('the purge quarantine is not a private directory on the target device')
    return qfd, name


def close_quarantine(parent_fd, quarantine):
    """rmdir the empty quarantine; parent_fd is a root-owned closed directory."""
    qfd, name = quarantine
    try:
        if os.listdir(qfd):
            raise Refused('the purge quarantine %s still holds entries; they were kept' % name)
        held, named = os.fstat(qfd), os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino):
            raise Refused('the purge quarantine %s changed; it was kept' % name)
        os.rmdir(name, dir_fd=parent_fd)
    finally:
        os.close(qfd)


def open_parent(root, relative, group_ok=()):
    """(fd, leaf, safe) of the parent, reached without following a link; None when absent.

    group_ok names stock ancestors that are group-writable by design (Ubuntu's
    /var/log is root:syslog 0775); they stay root-owned and closed to others.
    safe is a duplicate of the nearest ancestor closed to group and others too:
    the quarantine lives there, where no other account can rename it.
    """
    parts = relative.split('/')
    if not relative or any(part in ('', '.', '..') for part in parts):
        raise Refused('%r is not a plain relative path' % relative)
    fd = os.open(root, DIRECTORY)
    safe = None
    try:
        closed_directory(fd, 'the purge root')
        safe = os.dup(fd)
        for depth, part in enumerate(parts[:-1]):
            shown = '/' + '/'.join(parts[:depth + 1])
            try:
                child = os.open(part, DIRECTORY, dir_fd=fd)
            except FileNotFoundError:
                os.close(fd)
                os.close(safe)
                return None
            except OSError:
                raise Refused('%s is a link or not a directory' % shown)
            os.close(fd)
            fd = child
            # An ancestor may be its own mount (/var, /etc); only the target
            # itself must share its parent's device (inspect).
            info = closed_directory(fd, shown, shown[1:] in group_ok)
            if not stat.S_IMODE(info.st_mode) & 0o022:
                os.close(safe)
                safe = os.dup(fd)
        return fd, parts[-1], safe
    except BaseException:
        os.close(fd)
        if safe is not None:
            os.close(safe)
        raise


def release(plan):
    for fd in (plan[0], plan[5]):
        try:
            os.close(fd)
        except OSError:
            pass


def inspect(root, relative, points, real_root, directory=True, links=(), group_ok=(),
            any_link=False):
    """Preflight one target; None when absent. links: (path, text) pairs of the
    product's own links, which are unlinked; any other link refuses."""
    opened = open_parent(root, relative, group_ok)
    if opened is None:
        return None
    parent, leaf, safe = opened
    try:
        owners = path_owners(root, relative, points, real_root)
        try:
            info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            os.close(parent)
            os.close(safe)
            return None
        if stat.S_ISLNK(info.st_mode):
            raise Refused('/%s is a symbolic link' % relative)
        if directory and not stat.S_ISDIR(info.st_mode):
            raise Refused('/%s is not a directory' % relative)
        dev = os.fstat(parent).st_dev
        if info.st_dev != dev:
            raise Refused('/%s is on another device than its parent' % relative)
        if os.fstat(safe).st_dev != dev:
            raise Refused('/%s has no private quarantine on its own device' % relative)
        target = os.path.join(real_root, relative)
        for point in points:
            if point == target or point.startswith(target + '/'):
                raise Refused('/%s holds the mount point %s' % (relative, point))
        if not stat.S_ISDIR(info.st_mode):
            if info.st_uid not in owners:
                raise Refused('/%s is not owned by root or its documented service account'
                              % relative)
            if info.st_nlink != 1:
                raise Refused('/%s has another hard link' % relative)
        else:
            owned_directory(info, owners, '/' + relative)
            base = os.path.dirname(relative)
            for top, dirs, files, dirfd in os.fwalk(leaf, dir_fd=parent, follow_symlinks=False):
                shown = '/' + (base + '/' if base else '') + top
                if os.fstat(dirfd).st_dev != dev:
                    raise Refused('%s is on another device' % shown)
                for name in dirs + files:
                    entry = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
                    private_entry(entry, owners, shown + '/' + name)
                    if stat.S_ISLNK(entry.st_mode):
                        if not any_link and (shown[1:] + '/' + name,
                                             os.readlink(name, dir_fd=dirfd)) not in links:
                            raise Refused('%s/%s is a symbolic link' % (shown, name))
                    elif entry.st_dev != dev:
                        raise Refused('%s/%s is on another device' % (shown, name))
                    elif stat.S_ISDIR(entry.st_mode):
                        owned_directory(entry, owners, shown + '/' + name)
                    elif entry.st_nlink != 1:
                        raise Refused('%s/%s has another hard link' % (shown, name))
        return parent, leaf, dev, (info.st_dev, info.st_ino), relative, safe, owners
    except BaseException:
        os.close(parent)
        os.close(safe)
        raise


def erase_open(fd, dev, shown, links, any_link=False, last=None, owners=None, quarantine=None):
    """Empty an opened directory; every child is re-checked at deletion time.

    last names a leaf removed only after everything else (a manifest that
    must outlive what it describes). owners are the uids a directory below may
    belong to; quarantine is (fd, name) from open_quarantine.
    """
    if os.fstat(fd).st_dev != dev:
        raise Refused('%s changed device during the purge' % shown)
    if owners is None or quarantine is None:
        raise Refused('%s: removal without owners or quarantine' % shown)
    with os.scandir(fd) as entries:
        names = sorted(entry.name for entry in entries)
    if last in names:
        names.remove(last)
        names.append(last)
    for name in names:
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        where = shown + '/' + name
        private_entry(info, owners, where)
        if stat.S_ISLNK(info.st_mode):
            text = os.readlink(name, dir_fd=fd)
            if not any_link and (where[1:], text) not in links:
                raise Refused('%s is a symbolic link' % where)
            remove_held(fd, name, info, where, quarantine, None, text, owners)
        elif info.st_dev != dev:
            raise Refused('%s changed device during the purge' % where)
        elif stat.S_ISDIR(info.st_mode):
            child = os.open(name, DIRECTORY, dir_fd=fd)
            try:
                opened = os.fstat(child)
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise Refused('%s changed during the purge' % where)
                owned_directory(opened, owners, where)
                erase_open(child, dev, where, links, any_link, None, owners, quarantine)
                remove_held(fd, name, info, where, quarantine, child, owners=owners)
            finally:
                os.close(child)
        else:
            remove_held(fd, name, info, where, quarantine, owners=owners)


def erase(parent, leaf, dev, identity, relative, safe, owners, links=(), any_link=False):
    if getattr(owners, 'private', None):
        current = path_owners(owners.root, relative, mount_points(), os.path.realpath(owners.root))
        if current.private != owners.private or current.views != owners.views:
            raise Refused('B-14 private-view changed after preflight')
    info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
    if (info.st_dev, info.st_ino) != identity or stat.S_ISLNK(info.st_mode):
        raise Refused('/%s changed after the preflight' % relative)
    quarantine = open_quarantine(safe, dev)
    try:
        if not stat.S_ISDIR(info.st_mode):
            remove_held(parent, leaf, info, '/' + relative, quarantine, owners=owners)
        else:
            fd = os.open(leaf, DIRECTORY, dir_fd=parent)
            try:
                opened = os.fstat(fd)
                if (opened.st_dev, opened.st_ino) != identity:
                    raise Refused('/%s changed after the preflight' % relative)
                owned_directory(opened, owners, '/' + relative)
                erase_open(fd, dev, '/' + relative, links, any_link, None, owners, quarantine)
                remove_held(parent, leaf, info, '/' + relative, quarantine, fd, owners=owners)
            finally:
                os.close(fd)
    except BaseException:
        # Keep the first refusal; a quarantine still holding a kept
        # replacement stays in place.
        try:
            close_quarantine(safe, quarantine)
        except (Refused, OSError):
            pass
        raise
    close_quarantine(safe, quarantine)
# <<< AEGIS fail-closed tree removal
import re
from pathlib import Path

# CHG-2026-11-14-32: every secret-erase target (device identity, retained
# uninstall copies, enrollment archives) is checked here, then inspected by the
# fail-closed removal above before the first one goes. A retained copy keeps
# copied links: they are unlinked, never followed. Mode 'check' runs every
# check and inspection without deleting: the purge calls it before its own
# first deletion, so a refusal here never leaves a half-purged host.
root = Path(sys.argv[1])
table = sys.argv[2]
mode = sys.argv[3]
if mode not in ("check", "delete"):
    raise SystemExit("unknown secret-erase mode; purge refused")
skip = os.environ.get("AEGIS_UNINSTALL_SKIP_ROOT_CHECK") == "1"
owner = os.geteuid() if skip else 0

def fail(message):
    raise SystemExit(message)

def owned(info):
    if info.st_uid != owner:
        return False
    if owner == 0:
        return info.st_gid == 0
    return info.st_gid == os.getegid()

def secret_name(name):
    return (name == "device.key" or name.endswith(".key") or name.startswith(".tmp")
            or name in ("online-ca-transition.json", "hard-link.json"))

def check_receipt(top):
    if top.is_symlink() or not top.is_dir():
        fail("retained uninstall copy is not a directory; purge refused")
    info = top.lstat()
    if not owned(info) or stat.S_IMODE(info.st_mode) & 0o022:
        fail("retained uninstall copy is not a root directory; purge refused")
    for current, dirnames, filenames in os.walk(top, followlinks=False):
        here = Path(current)
        dirnames[:] = [name for name in dirnames if not (here / name).is_symlink()]
        for name in filenames:
            path = here / name
            if not secret_name(path.name):
                continue
            if path.is_symlink():
                fail("retained secret is a link; purge refused")
            row = path.lstat()
            if not stat.S_ISREG(row.st_mode) or row.st_nlink != 1 or not owned(row):
                fail("retained secret is not a regular root file; purge refused")

# A completed uninstall journal (passive DEB copy or typed AUTO archive) keeps
# config, certificate and event-log copies. Purge erases AEGIS data (B-14), so
# each goes whole; the live journal stays the recovery barrier until it ends.
def completed_receipts(parent):
    if parent.is_symlink() or not parent.is_dir():
        return []
    found = [entry for entry in sorted(parent.iterdir()) if re.fullmatch(
        r"aegis-auto-(?:passive-)?uninstall-completed-[0-9a-f]{32}", entry.name)]
    for entry in found:
        check_receipt(entry)
    return found

receipts = completed_receipts(root / "var/lib")
identity = root / "var/lib/aegis-identity/client"
if identity.is_symlink():
    fail("device identity is a symlink; purge refused")
targets = []
if identity.exists():
    info = identity.lstat()
    if not stat.S_ISDIR(info.st_mode) or not owned(info) or stat.S_IMODE(info.st_mode) & 0o022:
        fail("device identity is not a root directory; purge refused")
    for entry in sorted(identity.iterdir()):
        row = entry.lstat()
        if entry.is_symlink() or not stat.S_ISREG(row.st_mode) or row.st_nlink != 1 or not owned(row):
            fail("device identity entry is not a regular root file; purge refused")
    targets.append((identity, False))
targets.extend((entry, True) for entry in receipts)
recovery = root / "var/lib/aegis-gateway-recovery"
if recovery.is_symlink():
    fail("gateway recovery root is a symlink; purge refused")
if recovery.is_dir():
    for entry in sorted(recovery.iterdir()):
        if re.fullmatch(r"gateway-enrollment\.failed\.[0-9a-f]{24}", entry.name) is None:
            continue
        row = entry.lstat()
        if entry.is_symlink() or not stat.S_ISDIR(row.st_mode):
            fail("enrollment archive is not a directory; purge refused")
        targets.append((entry, False))
plans = []
deleting = False
try:
    points = mount_points(table)
    real_root = os.path.realpath(str(root))
    for path, copy in targets:
        plan = inspect(str(root), str(path.relative_to(root)), points, real_root, True, (), (), copy)
        if plan is not None:
            plans.append((plan, copy))
    if mode == "delete":
        deleting = True
        for plan, copy in plans:
            erase(*plan, (), copy)
except (Refused, OSError, RecursionError) as error:
    fail('AEGIS purge refused: %s. %s' % (error, 'Deletion stopped; repeat the purge after fixing it.'
                                           if deleting else 'Nothing was deleted.'))
finally:
    for plan, _copy in plans:
        release(plan)
if mode == "check":
    sys.exit(0)
if recovery.is_dir() and not recovery.is_symlink():
    try:
        recovery.rmdir()
    except OSError:
        pass
# The identity parent left empty goes too (r1203/r1205 kept it, 0700).
if identity.parent.is_dir() and not identity.parent.is_symlink():
    try:
        identity.parent.rmdir()
    except OSError:
        pass
PY
}

# Retention is separate from the selected installation-removal checks.
# Inspect only these standard path entries; never read identity/floor contents.
report_retained_state() {
    echo "removal_scope=client-installation full_erasure=not-claimed"
    local kind path checked status
    for kind in device-identity release-floor; do
        case "${kind}" in
            device-identity) path=/var/lib/aegis-identity/client ;;
            release-floor) path=/var/lib/aegis-install/releases ;;
        esac
        checked="${ROOT_PREFIX}${path}"
        status=not-observed
        if [[ -L "${checked}" ]]; then
            status=symlink
        elif [[ -e "${checked}" ]]; then
            status=present
        fi
        local policy=preserve
        if [[ "${kind}" == device-identity && "${IDENTITY_RETENTION}" == erase ]]; then
            policy=erase
        fi
        printf 'retained_state=%s path=%s status=%s retention=%s\n' "${kind}" "${path}" "${status}" "${policy}"
    done
    echo "retained_state_scope=standard-system-paths custom_identity=not-scanned per_user_state=not-scanned"
}

verify_clean() {
    local leftovers=0 p producer unit lock_path=/run/aegis-auto-install.lock
    # Waiters can already hold an fd to this inode. Never unlink or test it
    # by acquiring flock here, including when called inside a locked purge.
    if [[ -e "${ROOT_PREFIX}$lock_path" || -L "${ROOT_PREFIX}$lock_path" ]]; then
        if [[ "$(stat -c '%A:%u:%g:%h:%s' -- "${ROOT_PREFIX}$lock_path")" == '-rw-------:0:0:1:0' ]]; then
            echo "retained_state=coordination-lock path=$lock_path status=present retention=until-reboot"
        else
            echo "verify=leftover path=$lock_path reason=unexpected-lock-metadata"
            leftovers=$((leftovers + 1))
        fi
    fi
    for p in "${LEFTOVER_PATHS[@]}" "${RECOVERY_PATHS[@]}"; do
        local checked="${ROOT_PREFIX}${p}"
        if [[ -e "${checked}" || -L "${checked}" ]]; then
            echo "verify=leftover path=${p}"
            leftovers=$((leftovers + 1))
        else
            echo "verify=clean path=${p}"
        fi
    done
    for producer in backup_residue data_residue; do
        while IFS= read -r p; do
            echo "verify=leftover path=${p}"
            leftovers=$((leftovers + 1))
        done < <("$producer")
    done
    verify_owned_residue
    leftovers=$((leftovers + RESIDUE_LEFTOVERS))
    if ! verify_network_clean; then
        leftovers=$((leftovers + 1))
    fi
    for unit in "${LEFTOVER_UNITS[@]}"; do
        local status="absent"
        if [[ -z "${ROOT_PREFIX}" ]] && command -v systemctl >/dev/null 2>&1; then
            if systemctl list-unit-files --no-legend 2>/dev/null | \
                    awk '{print $1}' | grep -qx "${unit}.service"; then
                status="enabled-or-disabled"
            fi
            if systemctl is-active --quiet "${unit}.service" 2>/dev/null; then
                status="active"
            fi
        fi
        echo "verify=unit unit=${unit} status=${status}"
        if [[ "${status}" != "absent" ]]; then
            leftovers=$((leftovers + 1))
        fi
    done
    if native_rpm_system && ! residue_rpm_client_absent; then
        echo 'verify=leftover package=frivane-client manager=rpm'
        leftovers=$((leftovers + 1))
    fi
    report_retained_state
    if [[ ${leftovers} -eq 0 ]]; then
        echo "verify=PASS leftovers=0 scope=client-installation full_erasure=not-claimed"
        return 0
    fi
    echo "verify=FAIL leftovers=${leftovers} scope=client-installation full_erasure=not-claimed"
    return 1
}

# Shared purge tail: erase the purge data (device key, completed uninstall
# copies), then verify. PASS only when the purge, the erasure and the verify
# all succeeded; otherwise FAIL after the full verify output.
# Usage: finish_purge <purge-rc> [method]
finish_purge() {
    local purge_rc="$1" method="${2:-}" tables state
    [[ -n "${ROOT_PREFIX}" || ! -x /usr/local/sbin/aegis-removal-barrier ]] || /usr/local/sbin/aegis-removal-barrier profile removal-barrier settle || [[ ! -e /usr/local/sbin/aegis-removal-barrier ]] || purge_rc=$((purge_rc ? purge_rc : 1))
    if [[ ${purge_rc} -ne 0 && "${GUARD_RECOVERED}" == 1 ]]; then
        tables="$(nft list tables 2>/dev/null)" || tables=''
        [[ "${tables}" == *'table inet aegis_device_guard'* ]] || [[ "${tables}" == *'table inet aegis_removal_barrier'* ]] ||
            echo "AEGIS protection is OFF: this purge recovered the device guard and then refused; the client is stopped and this device's traffic is not protected now. Keep the device off untrusted networks, then fix the cause above and run the purge again, or reinstall the client to connect again." >&2
    elif [[ ${purge_rc} -ne 0 ]]; then
        state="$(protection_state 2>/dev/null)" || state=unknown
        if [[ "${STATE_REPORTED:-0}" != 1 ]]; then
            case "${state}" in
                off|partial) say_protection_state "${state}" >&2 ;;
                unreadable) say_protection_state unreadable_purge >&2 ;;
            esac
        fi
    fi
    if [[ "${purge_rc}" == 4 ]]; then
        echo 'retained_identity=recovered purge=not-performed rerun-after-review'
        exit 4
    fi
    if [[ ${purge_rc} -eq 0 ]]; then
        erase_client_secrets "${ROOT_PREFIX:-/}" "$(fs_table)" || purge_rc=$?
        if [[ ${purge_rc} -eq 0 ]]; then
            IDENTITY_RETENTION=erase
            purge_owned_residue || purge_rc=1
        fi
    fi
    echo "--- post-purge verify ---"
    if verify_clean && [[ ${purge_rc} -eq 0 ]]; then
        echo "result=PASS${method:+ method=${method}}"
        exit 0
    fi
    echo "result=FAIL${method:+ method=${method}}"
    exit 1
}

# --- main ------------------------------------------------------------------

# Allows isolated contracts to exercise the real functions with stubbed system
# commands; sourcing never starts a purge.
if [[ -n "${WRAPPER_SOURCE}" && "${WRAPPER_SOURCE}" != "$0" ]]; then
    return 0
fi

if [[ "${ACTION}" == purge-preflight ]]; then
    cleanup_auto_runtime_logs check || exit 1
    erase_client_secrets "${ROOT_PREFIX:-/}" "$(fs_table)" check || exit 1
    preflight_purge_fs_targets || exit 1
    exit 0
fi

# The AUTO V2 route above completed its typed removal. It takes no runtime-log
# cleanup, detection or second purge; its PASS needs the same erasure and verify.
if [[ "${V2_ROUTE_COMPLETED}" == 1 ]]; then
    finish_purge 0 auto-v2
fi

# dpkg prerm calls this after the device guard has disarmed. It restores the
# package's exact passive payload and removes the installer's activation
# state. It does not call dpkg and it does not delete the device key.
# package-handoff-preflight is the same proof with no stop and no disarm.
# The DEB prerm calls these for the explicit device role and, without a
# device guard record, for the legacy full-wide-tun role (root or the F20 split).
if [[ "${ACTION}" == package-handoff-preflight || "${ACTION}" == package-handoff ]]; then
    ROOT_PREFIX=
    # The AUTO helper gives each of these 180 s; read every unit once.
    stage_cache_open
    if [[ -e /var/lib/aegis-install/client/device-guard.conf ||
          -L /var/lib/aegis-install/client/device-guard.conf ]]; then
        EXPLICIT_DEVICE_ROLE=1
    else
        EXPLICIT_LEGACY_ROLE=1
    fi
    if [[ "${ACTION}" == package-handoff-preflight ]]; then
        explicit_role_restore_preflight || exit $?
    else
        explicit_role_package_handoff || exit $?
    fi
    exit 0
fi

if [[ "${ACTION}" == purge ]]; then
    cleanup_auto_runtime_logs check || exit 1
fi

method="$(detect_install_method)"
echo "detect=install_method method=${method}"

if [[ "${ACTION}" == "purge" ]]; then
    purge_rc=0
    # CHG-2026-11-14-32: the final secret erase (identity, retained copies,
    # enrollment archives) is checked, and every sweep target preflighted,
    # before any method deletes anything (each method deletes the AUTO runtime
    # logs first; Reviewer_a P1-b).
    erase_client_secrets "${ROOT_PREFIX:-/}" "$(fs_table)" check || purge_rc=$?
    if [[ ${purge_rc} -eq 0 ]]; then
        preflight_purge_fs_targets || purge_rc=$?
    fi
    if [[ ${purge_rc} -eq 0 ]]; then
    case "${method}" in
        apt)        purge_via_apt || purge_rc=$? ;;
        rpm)        purge_via_rpm || purge_rc=$? ;;
        bootstrap)  purge_via_bootstrap || purge_rc=$? ;;
        source)     purge_manual || purge_rc=$? ;;
        none)
            echo "detect=no_install_found — verify will run anyway"
            ;;
    esac
    fi
    finish_purge "${purge_rc}"
fi

# ACTION == verify
if verify_clean; then
    if [[ "${method}" == "none" ]]; then
        echo "result=PASS_VACUOUS (no client installation detected; scoped checks passed; retained state is outside removal scope)"
    else
        echo "result=PASS"
    fi
    exit 0
else
    echo "result=FAIL"
    exit 1
fi
