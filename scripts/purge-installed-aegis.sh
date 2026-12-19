#!/usr/bin/env bash
# Best-effort purge helper for installed AEGIS residue on Linux hosts.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/purge-installed-aegis.sh <server|client|all> [--force] [--retain-device-identity]

This helper removes installed-product residue for the selected role:
  - binaries
  - systemd units/env files
  - config/state/log directories
  - best-effort wide helper networking residue on client hosts

A client purge erases the device key and the saved enrollment archive. The
release floor stays. Completion is not a claim of full host erasure.

`--retain-device-identity` is an explicit destructive client-cleanup mode. The
installer requests it only after validating an installed device identity; a
direct root caller is responsible for the same admission. It still removes the
selected installation residue, but keeps the enrolled identity and enrollment
recovery archive.

Safety:
  - dry-run by default
  - pass --force to execute
  - exit 4: retained identity journal rolled back; purge not performed (review before retry)

Environment overrides (primarily for tests):
  AEGIS_PURGE_ROOT=/tmp/fake-root
  AEGIS_PURGE_SYSTEMCTL_BIN=/path/to/systemctl
  AEGIS_PURGE_IPTABLES_BIN=/path/to/iptables
  AEGIS_PURGE_IP6TABLES_BIN=/path/to/ip6tables
  AEGIS_PURGE_NFT_BIN=/path/to/nft
  AEGIS_PURGE_IP_BIN=/path/to/ip
  AEGIS_PURGE_PKILL_BIN=/path/to/pkill
  AEGIS_PURGE_USERDEL_BIN=/path/to/userdel
  AEGIS_PURGE_GROUPDEL_BIN=/path/to/groupdel
  AEGIS_PURGE_TMPDIR=/tmp
  AEGIS_PURGE_PRESERVE_PATH=/tmp/aegis-installer-bundle.XXXXXX/extracted/client-bundle
EOF
}

if [[ $# -lt 1 ]]; then
  usage >&2
  exit 1
fi

ROLE="$1"
shift

case "${ROLE}" in
  server|client|all) ;;
  -h|--help)
    usage
    exit 0
    ;;
  *)
    echo "Role must be one of: server, client, all" >&2
    usage >&2
    exit 1
    ;;
esac

FORCE=0
PREFLIGHT_ONLY=0
RETAIN_DEVICE_IDENTITY=0
IDENTITY_RETENTION=preserve
while [[ $# -gt 0 ]]; do
  case "$1" in
    --preflight-only)
      PREFLIGHT_ONLY=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    --retain-device-identity)
      RETAIN_DEVICE_IDENTITY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "${RETAIN_DEVICE_IDENTITY}" -eq 1 &&
      ( "${ROLE}" != client || "${FORCE}" -ne 1 ) ]]; then
  echo "--retain-device-identity requires an executing client purge (--force)" >&2
  exit 2
fi

PURGE_ROOT="${AEGIS_PURGE_ROOT:-/}"
SYSTEMCTL_BIN="${AEGIS_PURGE_SYSTEMCTL_BIN:-systemctl}"
IPTABLES_BIN="${AEGIS_PURGE_IPTABLES_BIN:-iptables}"
IP6TABLES_BIN="${AEGIS_PURGE_IP6TABLES_BIN:-ip6tables}"
NFT_BIN="${AEGIS_PURGE_NFT_BIN:-nft}"
IP_BIN="${AEGIS_PURGE_IP_BIN:-ip}"
PKILL_BIN="${AEGIS_PURGE_PKILL_BIN:-pkill}"
USERDEL_BIN="${AEGIS_PURGE_USERDEL_BIN:-userdel}"
GROUPDEL_BIN="${AEGIS_PURGE_GROUPDEL_BIN:-groupdel}"
PURGE_TMPDIR="${AEGIS_PURGE_TMPDIR:-/tmp}"
PURGE_PRESERVE_PATH="${AEGIS_PURGE_PRESERVE_PATH:-}"

# Temporary cleanup is destructive. Resolve its root once and reject broad or
# ambiguous values before expanding any runtime-family pattern beneath it.
if [[ "${PURGE_TMPDIR}" != /* || ! -d "${PURGE_TMPDIR}" ]]; then
  echo "AEGIS_PURGE_TMPDIR must be an existing absolute directory" >&2
  exit 2
fi
PURGE_TMPDIR="$(cd "${PURGE_TMPDIR}" && pwd -P)"
if [[ "${PURGE_TMPDIR}" == "/" ]]; then
  echo "Refusing to use / as AEGIS_PURGE_TMPDIR" >&2
  exit 2
fi
if [[ "${PURGE_ROOT}" != / && -n "${AEGIS_PURGE_TMPDIR:-}" ]]; then
  # A fake-root cleanup may touch only a private temporary directory owned by
  # this fixture. A sibling is valid when its common parent is itself private.
  python3 - "${PURGE_ROOT}" "${PURGE_TMPDIR}" <<'PY_FAKE_TMP_SCOPE'
import os
import stat
import sys

root = os.path.realpath(sys.argv[1])
temp = os.path.realpath(sys.argv[2])
parent = os.path.dirname(root)
grandparent = os.path.dirname(parent)
info = os.stat(temp, follow_symlinks=False)
if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) & 0o022):
    raise SystemExit('AEGIS_PURGE_TMPDIR is not a private fixture directory')
within_parent = temp == parent or temp.startswith(parent + os.sep)
grand_info = os.stat(grandparent, follow_symlinks=False)
within_private_grandparent = (
    temp.startswith(grandparent + os.sep)
    and stat.S_ISDIR(grand_info.st_mode)
    and grand_info.st_uid == os.geteuid()
    and not stat.S_IMODE(grand_info.st_mode) & 0o022
)
if not (within_parent or within_private_grandparent):
    raise SystemExit('AEGIS_PURGE_TMPDIR escapes fake-root fixture scope')
PY_FAKE_TMP_SCOPE
fi
if [[ -n "${PURGE_PRESERVE_PATH}" ]]; then
  if [[ "${PURGE_PRESERVE_PATH}" != /* || ! -d "${PURGE_PRESERVE_PATH}" ]]; then
    echo "AEGIS_PURGE_PRESERVE_PATH must be an existing absolute directory" >&2
    exit 2
  fi
  PURGE_PRESERVE_PATH="$(cd "${PURGE_PRESERVE_PATH}" && pwd -P)"
fi

TPROXY_CHAIN="${AEGIS_WIDE_TPROXY_CHAIN:-AEGIS_WIDE_TPROXY}"
REDIRECT_CHAIN="${AEGIS_WIDE_REDIRECT_CHAIN:-AEGIS_WIDE}"
REDIRECT_OUTPUT_CHAIN="${AEGIS_WIDE_REDIRECT_OUTPUT_CHAIN:-${REDIRECT_CHAIN}_OUTPUT}"
REDIRECT_PREROUTING_CHAIN="${AEGIS_WIDE_REDIRECT_PREROUTING_CHAIN:-${REDIRECT_CHAIN}_PREROUTING}"
REDIRECT_FILTER_CHAIN="${AEGIS_WIDE_REDIRECT_FILTER_CHAIN:-${REDIRECT_CHAIN}_FILTER}"
REDIRECT_V6_CHAIN="${AEGIS_WIDE_REDIRECT_V6_CHAIN:-${REDIRECT_CHAIN}_V6}"
TPROXY_NFT_TABLE="${AEGIS_WIDE_NFT_TABLE:-aegis_wide_tproxy}"
TPROXY_FWMARK="${AEGIS_WIDE_FWMARK:-1}"
TPROXY_ROUTE_TABLE="${AEGIS_WIDE_ROUTE_TABLE:-100}"
# P0 hygiene: the SSH-exempt nat OUTPUT chain (aegis-wide-enable.sh:303), the
# sysctl drop-in that persisted ip_forward, and the reboot-persistence unit were
# NOT removed by earlier purge — leaving a dangling OUTPUT jump, ip_forward=1
# posture, and an enabled unit pointing at deleted scripts. Names mirror the
# enable/persist scripts.
SSH_EXEMPT_CHAIN="${AEGIS_WIDE_SSH_EXEMPT_CHAIN:-AEGIS_WIDE_SSH_EXEMPT}"
WIDE_SYSCTL_FILE="${AEGIS_WIDE_SYSCTL_FILE:-/etc/sysctl.d/99-aegis-wide.conf}"
WIDE_PERSIST_UNIT="${AEGIS_WIDE_PERSIST_UNIT_NAME:-aegis-wide.service}"
WIDE_TUN_PERSIST_UNIT="${AEGIS_WIDE_TUN_PERSIST_UNIT_NAME:-aegis-wide-tun-firewall.service}"

path_in_root() {
  local rel="$1"
  if [[ "${PURGE_ROOT}" == "/" ]]; then
    printf '%s\n' "${rel}"
  else
    printf '%s/%s\n' "${PURGE_ROOT%/}" "${rel#/}"
  fi
}

# Alternate-root controls may call only explicitly supplied executables beside
# that fixture. Never resolve a default host network/systemd command by PATH.
fake_stub_allowed() {
  local variable="$1" selected="${!1:-}" scope="" parent=""
  [[ "${PURGE_ROOT}" != / && "${selected}" == /* && -f "${selected}" &&
     ! -L "${selected}" && -x "${selected}" ]] || return 1
  scope="$(cd "$(dirname "${PURGE_ROOT}")" && pwd -P)" || return 1
  parent="$(cd "$(dirname "${selected}")" && pwd -P)" || return 1
  [[ "${parent}" == "${scope}" || "${parent}" == "${scope}/"* ]]
}

# The AUTO runtime log root has a deliberately tiny, fixed shape. Validate the
# whole tree before unlinking anything; the Python routine uses directory fds
# and O_NOFOLLOW so a path replacement cannot redirect deletion elsewhere.
cleanup_auto_runtime_logs() {
  local action="$1"
  [[ "$action" == check || "$action" == delete ]] || return 2
  if [[ "$action" == delete && "$FORCE" -eq 0 ]]; then
    info 'dry-run: would remove validated AUTO runtime logs'
    return 0
  fi
  python3 - "$PURGE_ROOT" "$action" <<'PY_AUTO_LOG_CUSTODY'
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

verify_client_stopped_for_log_cleanup() {
  [[ "${PURGE_ROOT}" == / && "${FORCE}" -eq 1 ]] || return 0
  command -v "${SYSTEMCTL_BIN}" >/dev/null 2>&1 || {
    echo 'Cannot inspect client unit before AUTO log cleanup' >&2
    return 1
  }
  local status load='' active='' sub='' main='' control=''
  status="$("${SYSTEMCTL_BIN}" show aegis-client.service --no-pager \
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
  echo 'Client unit state is indeterminate or active; AUTO logs retained' >&2
  return 1
}

verify_passive_generic_handoff() {
  /usr/bin/python3 -I -B - <<'PY_PASSIVE_HANDOFF'
import hashlib
import json
import os
from pathlib import Path
import stat
import types

def need(value):
    if not value:
        raise ValueError('passive package purge handoff refused')

def private(path, maximum):
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=fd)
            info = os.fstat(child)
            need(info.st_uid == info.st_gid == 0 and not stat.S_IMODE(info.st_mode) & 0o022)
            os.close(fd); fd = child
        child = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                        dir_fd=fd)
        try:
            before = os.fstat(child)
            need(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0 and
                 before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600 and
                 0 < before.st_size <= maximum)
            raw = os.read(child, maximum + 1)
            after = os.fstat(child)
            named = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
            need(len(raw) == before.st_size and
                 (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns) ==
                 (after.st_dev, after.st_ino, after.st_mtime_ns, after.st_ctime_ns) and
                 (before.st_dev, before.st_ino) == (named.st_dev, named.st_ino))
            return raw
        finally:
            os.close(child)
    finally:
        os.close(fd)

def pairs(rows):
    value = dict(rows); need(len(value) == len(rows)); return value

root = Path('/var/lib/aegis-auto-uninstall')
intent = json.loads(private(root / 'intent.json', 8192), object_pairs_hook=pairs)
payload_raw = private(root / 'passive-payload.json', 128 << 10)
need(intent.get('schema') == 'aegis_auto_v2_passive_package_removal_v1' and
     hashlib.sha256(payload_raw).hexdigest() == intent.get('payload_sha256'))
payload = json.loads(payload_raw, object_pairs_hook=pairs)
modules = {}
for name in ('aegis_auto_uninstall_journal.py', 'aegis_installer_auto_v2.py'):
    path = root / 'recovery' / name
    raw = private(path, 4 << 20)
    need(hashlib.sha256(raw).hexdigest() == payload['files'][
         'usr/local/lib/aegis/helpers/lib/' + name]['sha256'])
    module = types.ModuleType('aegis_verified_' + name.removesuffix('.py'))
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    modules[name] = module
coordinator = modules['aegis_installer_auto_v2.py']
coordinator.uninstall_journal.module = modules['aegis_auto_uninstall_journal.py']
need(coordinator.verify_passive_generic_handoff(9))
PY_PASSIVE_HANDOFF
}

# The packaged coordinator does not receive --retain-device-identity. Its
# durable, private write-ahead snapshot lives outside every purge target.
# Keep this engine embedded: the coordinator may remove the installed helpers.
retained_identity_journal() {
  python3 -I -B - "${PURGE_ROOT}" "$@" <<'PY_IDENTITY_JOURNAL'
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
action = sys.argv[2]
store = root / 'var/lib/aegis-retain-identity'
active = store / 'active'
done = store / 'done'
LIMIT = 4 * 1024 * 1024

def need(ok):
    if not ok:
        raise ValueError('retained identity journal validation refused')

def exists(path):
    return path.exists() or path.is_symlink()

def info(path, directory=False, private=False):
    st = path.lstat()
    need(st.st_uid == os.geteuid() and
         (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)))
    mode = stat.S_IMODE(st.st_mode)
    need(mode == (0o700 if directory else 0o600) if private else not mode & 0o022)
    if not directory:
        need(st.st_nlink == 1 and st.st_size <= LIMIT)
    return st

def parents(path, create=False):
    # Never traverse a symlink, even above a fixture root. Trust/owner checks
    # begin at that root; live-root operation therefore checks every ancestor.
    chain = list(reversed(path.parents)) + [path]
    for part in chain:
        need(not part.is_symlink())
        if part == root or root in part.parents:
            if not exists(part) and create:
                part.mkdir(mode=0o700)
                os.chmod(part, 0o700)
                sync(part.parent)
            info(part, directory=True)

def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def read(path, private=False):
    before = info(path, private=private)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        need((st.st_dev, st.st_ino) == (before.st_dev, before.st_ino))
        data = b''
        while len(data) <= LIMIT:
            block = os.read(fd, min(65536, LIMIT + 1 - len(data)))
            if not block:
                break
            data += block
        after = os.fstat(fd)
        need(len(data) == st.st_size <= LIMIT and
             (st.st_size, st.st_mtime_ns, st.st_ctime_ns) ==
             (after.st_size, after.st_mtime_ns, after.st_ctime_ns))
        return data
    finally:
        os.close(fd)

def write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            count = os.write(fd, view)
            need(0 < count <= len(view))
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    # Check the bytes actually stored, not just the write() return values.
    need(read(path, private=True) == data)

def live_for(rel):
    need(isinstance(rel, str))
    parts = rel.split('/')
    need(all(p not in ('', '.', '..') for p in parts))
    if parts[0] == 'identity':
        return (root / 'var/lib/aegis-identity/client').joinpath(*parts[1:])
    need(len(parts) >= 2 and parts[0] == 'recovery' and
         re.fullmatch(r'gateway-enrollment\.failed\.[0-9a-f]{24}', parts[1]))
    return (root / 'var/lib/aegis-gateway-recovery').joinpath(*parts[1:])

def digest(data):
    return hashlib.sha256(data).hexdigest()

def unique(pairs):
    result = {}
    for k, v in pairs:
        need(k not in result)
        result[k] = v
    return result

def load(transaction):
    info(transaction, directory=True, private=True)
    obj = json.loads(read(transaction / 'intent.json', private=True), object_pairs_hook=unique)
    need(isinstance(obj, dict) and set(obj) == {'version', 'root', 'records'} and
         obj['version'] == 1 and obj['root'] == str(root))
    records = obj['records']
    need(isinstance(records, list) and len(records) <= 64)
    seen = set()
    allowed = {'intent.json', 'restore.tmp'} if transaction == active else {'intent.json'}
    if exists(transaction / 'restore.tmp'):
        info(transaction / 'restore.tmp', private=True)
    for index, item in enumerate(records):
        need(isinstance(item, dict) and item.get('type') in ('dir', 'file'))
        fields = {'path', 'type', 'origin'}
        if item['type'] == 'file':
            fields |= {'sha256', 'size'}
        need(set(item) == fields)
        live = live_for(item['path'])
        need(item['origin'] == str(live) and item['path'] not in seen)
        # Directory closure prevents unrecorded paths from being manufactured.
        parent = item['path'].rsplit('/', 1)[0]
        need(item['path'] == 'identity' or
             re.fullmatch(r'recovery/gateway-enrollment\.failed\.[0-9a-f]{24}', item['path']) or
             parent in seen)
        seen.add(item['path'])
        if item['type'] == 'file':
            need(type(item['size']) is int and 0 <= item['size'] <= LIMIT and
                 isinstance(item['sha256'], str) and re.fullmatch('[0-9a-f]{64}', item['sha256']))
            source = transaction / ('f%03d' % index)
            allowed.add(source.name)
            if exists(source):
                data = read(source, private=True)
                need(len(data) == item['size'] and digest(data) == item['sha256'])
            if not exists(source) or transaction == done:
                parents(live.parent)
                data = read(live, private=True)
                need(len(data) == item['size'] and digest(data) == item['sha256'])
    need({p.name for p in transaction.iterdir()} <= allowed)
    return records

def cleanup_done():
    if not exists(done):
        return
    info(done, directory=True, private=True)
    if exists(done / 'intent.json'):
        records = load(done)  # Also verify ALL live bytes before deleting ANY snapshot.
        for index, item in enumerate(records):
            source = done / ('f%03d' % index)
            if item['type'] == 'file' and exists(source):
                source.unlink()
        sync(done)
        need({p.name for p in done.iterdir()} == {'intent.json'})
        (done / 'intent.json').unlink()
        sync(done)
    need(not list(done.iterdir()))
    done.rmdir()
    sync(store)

def restore():
    cleanup_done()
    if not exists(active):
        return
    records = load(active)  # Validate the entire snapshot before any mutation.
    temporary = active / 'restore.tmp'
    if exists(temporary):
        temporary.unlink()  # A previous interrupted copy; the snapshot is intact.
        sync(active)
    for index, item in enumerate(records):
        live = live_for(item['path'])
        parents(live.parent, create=True)
        need(live.parent.stat().st_dev == store.stat().st_dev)
        if item['type'] == 'dir':
            if not exists(live):
                live.mkdir(mode=0o700)
                os.chmod(live, 0o700)
                sync(live.parent)
            info(live, directory=True)
            continue
        source = active / ('f%03d' % index)
        if exists(live):
            # Never silently replace a foreign/new identity, or an unsafe file.
            data = read(live, private=True)
            need(len(data) == item['size'] and digest(data) == item['sha256'])
        if exists(source):
            # Copy with write-all + readback, then atomically publish. Keep the
            # original snapshot through every restore write/fsync/crash cut.
            write(temporary, read(source, private=True))
            os.replace(temporary, live)
            sync(live.parent)
            sync(active)
            # journal-checkpoint: restore
        fd = os.open(live, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        sync(live.parent)
        data = read(live, private=True)
        need(len(data) == item['size'] and digest(data) == item['sha256'])
    # Only durable, verified live files authorize snapshot cleanup in done.
    # journal-checkpoint: restored
    os.rename(active, done)
    sync(store)
    cleanup_done()

def snapshot():
    need(not exists(active) and not exists(done))
    records = []
    payloads = []

    def add(rel, path):
        need(len(records) < 64)
        parents(path.parent)
        st = path.lstat()
        directory = stat.S_ISDIR(st.st_mode)
        info(path, directory=directory, private=not directory)
        need(st.st_dev == store.stat().st_dev)
        item = {'path': rel, 'origin': str(path), 'type': 'dir' if directory else 'file'}
        index = len(records)
        records.append(item)
        if directory:
            for child in sorted(path.iterdir()):
                add(rel + '/' + child.name, child)
        else:
            need(len(payloads) < 32)
            data = read(path)
            item.update(sha256=digest(data), size=len(data))
            payloads.append((index, data))

    identity = root / 'var/lib/aegis-identity/client'
    parents(identity.parent)
    if exists(identity):
        info(identity, directory=True)
        add('identity', identity)
    recovery = root / 'var/lib/aegis-gateway-recovery'
    if exists(recovery):
        parents(recovery)
        for child in sorted(recovery.iterdir()):
            if re.fullmatch(r'gateway-enrollment\.failed\.[0-9a-f]{24}', child.name):
                info(child, directory=True)
                add('recovery/' + child.name, child)
    # Incomplete preparation is deliberately fail-closed; no coordinator ran.
    active.mkdir(mode=0o700)
    os.chmod(active, 0o700)
    sync(store)
    for index, data in payloads:
        write(active / ('f%03d' % index), data)
    sync(active)
    intent = json.dumps({'version': 1, 'root': str(root), 'records': records},
                        separators=(',', ':')).encode('ascii')
    write(active / 'intent.tmp', intent)
    os.rename(active / 'intent.tmp', active / 'intent.json')
    sync(active)
    sync(store)
    need(load(active) == records)  # Verify lengths, hashes and intent before handoff.
    # journal-checkpoint: snapshot

try:
    need(root.is_absolute() and (root == Path('/') or os.geteuid() == root.stat().st_uid))
    need('..' not in root.parts and not str(root).startswith('//'))
    if root == Path('/'):
        need(os.geteuid() == 0)
    install_raw = os.environ.get('AEGIS_BOOT_POLICY_INSTALL_FD')
    install_fds = () if install_raw is None else (int(install_raw),)
    if action == 'run' and sys.argv[3] == '0' and not exists(store):
        sys.exit(subprocess.call(sys.argv[4:], pass_fds=install_fds))
    parents(store.parent, create=action == 'run')
    if not exists(store) and action == 'recover':
        sys.exit(0)
    if not exists(store):
        store.mkdir(mode=0o700)
        os.chmod(store, 0o700)
        sync(store.parent)
    info(store, directory=True, private=True)
    need({p.name for p in store.iterdir()} <= {'lock', 'active', 'done'})
    lock = store / 'lock'
    if not exists(lock):
        need(action == 'run')
        write(lock, b'identity-retention-lock-v1\n')
        sync(store)
    info(lock, private=True)
    fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW)
    need(os.fstat(fd).st_ino == lock.lstat().st_ino)
    if action == 'owned':
        inherited = int(os.environ['AEGIS_RETAIN_IDENTITY_LOCK_FD'])
        need(64 <= inherited <= 1024)
        held = os.fstat(inherited)
        need((held.st_dev, held.st_ino) == (os.fstat(fd).st_dev, os.fstat(fd).st_ino))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            need(False)  # Merely opening a matching file is not lock custody.
        fcntl.flock(inherited, fcntl.LOCK_EX | fcntl.LOCK_NB)
        load(active)
        sys.exit(0)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    need(not (exists(active) and exists(done)))
    if action == 'check':
        need(not exists(active) and not exists(done))
    elif action == 'recover':
        restore()
    else:
        need(action == 'run' and sys.argv[3] in ('0', '1'))
        # Pending work must never be mistaken for a new destructive request.
        need(not exists(active) and not exists(done))
        retain = sys.argv[3] == '1'
        environment = dict(os.environ)
        environment.pop('AEGIS_RETAIN_IDENTITY_LOCK_FD', None)
        inherited = ()
        if retain:
            snapshot()
            # Stay clear of the coordinator's reserved InstallLock descriptors.
            child_fd = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 64)
            environment['AEGIS_RETAIN_IDENTITY_LOCK_FD'] = str(child_fd)
            inherited = (child_fd,)
        rc = subprocess.call(sys.argv[4:], pass_fds=(*inherited, *install_fds), env=environment)
        # journal-checkpoint: coordinator
        if retain:
            restore()
        sys.exit(rc if rc >= 0 else 128 - rc)
except (OSError, ValueError, KeyError, TypeError, RecursionError):
    # Do not print exception data: malformed JSON or paths may contain secrets.
    sys.exit('retained identity journal refused; private recovery evidence kept')
PY_IDENTITY_JOURNAL
}

recover_retained_client_identity() {
  retained_identity_journal recover
}

run_packaged_client_uninstall() {
  local rc=0
  # Before even the retaining journal's mkdir/snapshot, not just before Stop.
  bash "${BASH_SOURCE[0]}" client --preflight-only || return $?
  retained_identity_journal run "${RETAIN_DEVICE_IDENTITY}" \
    /usr/bin/python3 -I -B \
    /usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py uninstall || rc=$?
  if [[ "${rc}" -eq 0 ]]; then
    echo "removal_scope=selected-installation role=${ROLE} full_erasure=not-claimed"
  fi
  return "${rc}"
}

# Recovery is an explicit rollback-only invocation, even without --retain.
# Do not resume deletion after returning the device identity to its live path.
if [[ "${PREFLIGHT_ONLY}" == 0 ]]; then
IDENTITY_JOURNAL_OWNED=0
if [[ -n "${AEGIS_RETAIN_IDENTITY_LOCK_FD:-}" ]]; then
  bash "${BASH_SOURCE[0]}" client --preflight-only
  retained_identity_journal owned
  IDENTITY_JOURNAL_OWNED=1
  # This is the nested purge of an admitted G7 retaining transaction. Its live
  # identity and enrollment archives are checked but never deletion targets.
  RETAIN_DEVICE_IDENTITY=1
fi
if [[ "${ROLE}" == client || "${ROLE}" == all ]]; then
  if [[ "${IDENTITY_JOURNAL_OWNED}" == 0 ]] &&
     [[ -e "${PURGE_ROOT%/}/var/lib/aegis-retain-identity/active" ||
        -L "${PURGE_ROOT%/}/var/lib/aegis-retain-identity/active" ||
        -e "${PURGE_ROOT%/}/var/lib/aegis-retain-identity/done" ||
        -L "${PURGE_ROOT%/}/var/lib/aegis-retain-identity/done" ||
        -L "${PURGE_ROOT%/}/var/lib/aegis-retain-identity" ]]; then
    [[ "${FORCE}" == 1 ]] || {
      echo 'Pending retained identity journal requires --force recovery; purge refused' >&2
      exit 1
    }
    recover_retained_client_identity
    echo 'retained_identity=recovered purge=not-performed rerun-after-review'
    exit 4
  fi
  if [[ "${IDENTITY_JOURNAL_OWNED}" == 0 &&
        -e "${PURGE_ROOT%/}/var/lib/aegis-retain-identity" ]]; then
    # Even check may create the journal's lock inode. Admit all purge targets
    # first; recovery above is deliberately the only rollback-only exception.
    bash "${BASH_SOURCE[0]}" client --preflight-only
    retained_identity_journal check
  fi
fi
fi # rollback-only journal entry is skipped by read-only preflight
# V2 private owners and their independent guard actors are not part of the
# legacy purge transaction below. Its StopUnit and guard-recovery calls do not
# share the V2 InstallLock, so even a completed stop-current cannot authorize
# deleting the actor sources or releasing the device guard in this process.
# Refuse before the first recovery or residue deletion, including dry-run and
# alternate roots; a later typed serial purge must own the entire transition.
V2_TERMINAL_HANDOFF=0
if [[ "${PREFLIGHT_ONLY}" == 0 ]]; then
if [[ "$ROLE" == client || "$ROLE" == all ]]; then
  if [[ "$PURGE_ROOT" == / && "$FORCE" == 1 && "$ROLE" == client && -x /usr/bin/dpkg-query &&
        ! -e /var/lib/aegis-auto-uninstall && ! -L /var/lib/aegis-auto-uninstall ]]; then
    if package_state="$(/usr/bin/dpkg-query --show --showformat='${db:Status-Status}' frivane-client 2>/dev/null)"; then
      if [[ "$package_state" != not-installed ]]; then
        run_packaged_client_uninstall
        exit $?
      fi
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
    /etc/systemd/system/aegis-device-dhcp-refresh.service \
    /etc/systemd/system/aegis-device-dhcp-refresh.timer \
    /etc/systemd/system/aegis-foreign-policy-monitor.service \
    /etc/systemd/system/aegis-auto-clean-shutdown.service; do
    selected="$(path_in_root "$selected")"
    if [[ -e "$selected" || -L "$selected" ]]; then
      # The coordinator distinguishes a package's exact inactive templates
      # from an activated V2 owner. Only its durable handoff can authorize the
      # package operation; alternate roots and previews retain the refusal.
      if [[ "$PURGE_ROOT" == / && "$FORCE" == 1 && "$ROLE" == client ]]; then
        run_packaged_client_uninstall
        exit $?
      fi
      echo 'AUTO V2 ownership requires its typed serial stop and guard teardown; generic purge refused before mutation.' >&2
      exit 1
    fi
  done
  for failed_gateway_transaction in "$(path_in_root /var/lib/aegis-install/client)"/gateway-b14.transaction.json.failed.*; do
    if [[ -e "$failed_gateway_transaction" || -L "$failed_gateway_transaction" ]]; then
      echo 'B-14 failed gateway transaction evidence requires typed forensic recovery before generic purge.' >&2
      exit 1
    fi
  done
  for failed_gateway_stage in "$(path_in_root /var/lib/aegis-install/client)"/gateway-b14.*-stage.json.failed.*; do
    if [[ -e "$failed_gateway_stage" || -L "$failed_gateway_stage" ]]; then
      echo 'B-14 failed gateway stage evidence requires typed forensic recovery before generic purge.' >&2
      exit 1
    fi
  done
  if [[ "$PURGE_ROOT" == / && "$V2_TERMINAL_HANDOFF" == 0 ]] && command -v "$NFT_BIN" >/dev/null 2>&1; then
    tables="$("$NFT_BIN" list tables)" || {
      echo 'B-14 gateway table inspection refused before generic purge.' >&2
      exit 1
    }
    if grep -Eq '^table (inet aegis_b14_(gateway|emergency|failsafe)|bridge aegis_b14_ports)$' <<< "$tables"; then
      echo 'B-14 gateway kernel ownership requires typed opt-out before generic purge.' >&2
      exit 1
    fi
  fi
  if [[ -e /var/lib/aegis-auto-uninstall || -L /var/lib/aegis-auto-uninstall ]]; then
    [[ "$PURGE_ROOT" == / && "$FORCE" == 1 ]] || {
      echo 'AUTO V2 terminal purge requires the live root and explicit --force' >&2
      exit 1
    }
    if [[ -e /var/lib/aegis-auto-uninstall/passive-payload.json ||
          -L /var/lib/aegis-auto-uninstall/passive-payload.json ]]; then
      verify_passive_generic_handoff || exit 1
    else
      version="$(/usr/bin/dpkg-query --show --showformat='${Version}' frivane-client)" || exit 1
      /usr/bin/python3 -I -B \
        /usr/local/lib/aegis/helpers/lib/aegis_auto_uninstall_journal.py \
        verify-generic-handoff "$version" || {
          echo 'AUTO V2 generic handoff verification refused before generic purge' >&2
          exit 1
        }
    fi
    V2_TERMINAL_HANDOFF=1
  fi
  if [[ -e "$(path_in_root /boot/aegis-auto-terminal)" ||
        -L "$(path_in_root /boot/aegis-auto-terminal)" ]]; then
    [[ "$V2_TERMINAL_HANDOFF" == 1 && -n "${version:-}" ]] || {
      echo 'AUTO terminal BOOT store requires typed verified handoff' >&2
      exit 1
    }
  fi
fi

if [[ "$ROLE" == client || "$ROLE" == all ]]; then
  cleanup_auto_runtime_logs check
fi


# This gate precedes common residue removal and all role dispatch. No generic
# client/all purge may erase selected history, helpers, units or native journals.
if [[ "$ROLE" == client || "$ROLE" == all ]]; then
  for selected in \
    /var/lib/aegis-install/client/relay-geneva-profile.json \
    /var/lib/aegis-install/client/relay-geneva-install-intent.json \
    /var/lib/aegis-install/client/relay-geneva-teardown.json \
    /var/lib/aegis-install/client/relay-geneva-guard-state.json \
    /var/lib/aegis-install/client/relay-geneva-guard-intent.json \
    /usr/local/lib/aegis/aegis-relay-geneva-profile.sh \
    /etc/systemd/system/aegis-client.service.d/25-relay-geneva-profile.conf \
    /run/aegis-relay-geneva; do
    selected="$(path_in_root "$selected")"
    if [[ -e "$selected" || -L "$selected" ]]; then
      echo 'Selected relay ownership requires its separately reviewed teardown; generic purge refused before mutation.' >&2
      exit 1
    fi
  done
fi

fi # not the read-only preflight entry (no delegation or journal writes)

info() {
  printf '%s\n' "$*"
}

warn() {
  printf 'WARN: %s\n' "$*" >&2
}

run_cmd() {
  if [[ "${FORCE}" -eq 0 ]]; then
    printf '[dry-run] %q' "$1"
    shift
    while [[ $# -gt 0 ]]; do
      printf ' %q' "$1"
      shift
    done
    printf '\n'
    return 0
  fi
  "$@"
}

run_best_effort() {
  if [[ "${FORCE}" -eq 0 ]]; then
    run_cmd "$@"
    return 0
  fi
  "$@" >/dev/null 2>&1 || true
}

preserve_is_in_temp_target() {
  local target="$1"
  [[ -n "${PURGE_PRESERVE_PATH}" ]] || return 1
  case "${PURGE_PRESERVE_PATH}" in
    "${target}"|"${target}"/*) return 0 ;;
    *) return 1 ;;
  esac
}

preserve_is_in_temp_family() {
  local family_prefix="$1"
  [[ -n "${PURGE_PRESERVE_PATH}" ]] || return 1
  case "${PURGE_PRESERVE_PATH}" in
    "${PURGE_TMPDIR}/${family_prefix}"*) return 0 ;;
    *) return 1 ;;
  esac
}

purge_runtime_temp_artifacts() {
  if [[ "${PURGE_ROOT}" != / ]]; then
    [[ -n "${AEGIS_PURGE_TMPDIR:-}" ]] || return 0
  fi
  local target=""
  local had_nullglob=0
  # Bash 3.2 + set -u treats an empty array expansion as unbound. Seed one
  # inert entry so the loop is portable on the macOS contract runner.
  local targets=("")

  shopt -q nullglob && had_nullglob=1
  shopt -s nullglob
  targets=(
    ""
    "${PURGE_TMPDIR}"/aegis-wide-*
    "${PURGE_TMPDIR}"/aegis-relay-*
    "${PURGE_TMPDIR}"/aegis-client-*
    "${PURGE_TMPDIR}"/aegis-smoke-*
  )
  [[ "${had_nullglob}" -eq 1 ]] || shopt -u nullglob

  for target in "${targets[@]}"; do
    [[ -n "${target}" ]] || continue
    if preserve_is_in_temp_target "${target}"; then
      info "Preserving validated installer input during temporary cleanup."
      continue
    fi
    run_best_effort rm -rf "${target}"
  done
}

repeat_delete_best_effort() {
  local max_attempts="$1"
  shift
  local attempt=0
  while (( attempt < max_attempts )); do
    if [[ "${FORCE}" -eq 0 ]]; then
      run_cmd "$@"
      return 0
    fi
    if ! "$@" >/dev/null 2>&1; then
      return 0
    fi
    attempt=$((attempt + 1))
  done
}

# CHG-2026-11-14-30: fail-closed removal, the same routine as the aegis-server
# postrm (CHG-2026-11-14-21 D3). The mount table is the kernel's; a fake-root
# test may name a fixture table inside its own scope.
FS_PURGE_TABLE=/proc/self/mountinfo
if [[ -n "${AEGIS_PURGE_MOUNTINFO:-}" ]]; then
  if [[ "${PURGE_ROOT}" == / || "${AEGIS_PURGE_MOUNTINFO}" != /* || -L "${AEGIS_PURGE_MOUNTINFO}" ||
        ! -f "${AEGIS_PURGE_MOUNTINFO}" ]]; then
    echo "AEGIS_PURGE_MOUNTINFO is honoured only for a fake root and a regular file" >&2
    exit 2
  fi
  FS_PURGE_TABLE="${AEGIS_PURGE_MOUNTINFO}"
fi

root_relative() {
  local target="$1"
  if [[ "${PURGE_ROOT}" == / ]]; then
    printf '%s\n' "${target#/}"
  else
    printf '%s\n' "${target#"${PURGE_ROOT%/}"/}"
  fi
}

fs_purge() {
  local mode="$1"
  shift
  python3 -I -B - "${mode}" "${FS_PURGE_TABLE}" "${PURGE_ROOT}" "$@" <<'PY_FS_PURGE'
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

remove_path() {
  local target="$1"
  if [[ -e "${target}" || -L "${target}" ]]; then
    if [[ "${FORCE}" -eq 0 ]]; then
      run_cmd rm -rf "${target}"
      return 0
    fi
    fs_purge remove "$(root_relative "${target}")"
  fi
}

# Every remove_path target of the selected role, root-relative. Preflighted
# together before the first deletion (a contract test keeps this list complete).
purge_fs_targets() {
  local entry
  if [[ "${ROLE}" == server || "${ROLE}" == all ]]; then
    printf '%s\n' /usr/local/bin/aegis-server /usr/bin/aegis-server \
      /etc/systemd/system/aegis-server.service /usr/lib/systemd/system/aegis-server.service \
      /etc/default/aegis-server /etc/aegis/server /var/lib/aegis-server \
      /var/lib/aegis-install/server /var/lib/aegis \
      /usr/lib/systemd/system-preset/90-aegis-server.preset /usr/lib/sysusers.d/aegis-server.conf \
      /usr/lib/tmpfiles.d/aegis-server.conf
  fi
  if [[ "${ROLE}" == client || "${ROLE}" == all ]]; then
    printf '%s\n' "/etc/systemd/system/${WIDE_PERSIST_UNIT}" "/usr/lib/systemd/system/${WIDE_PERSIST_UNIT}" \
      "/etc/systemd/system/${WIDE_TUN_PERSIST_UNIT}" "/usr/lib/systemd/system/${WIDE_TUN_PERSIST_UNIT}" \
      "${WIDE_SYSCTL_FILE}" \
      /usr/local/bin/aegis-client /usr/local/bin/aegis-debian13 /usr/bin/aegis-client /usr/lib/aegis \
      /etc/systemd/system/aegis-client.service /etc/systemd/system/aegis-client.service.d \
      /etc/systemd/system/aegis-client-capture.service \
      /usr/lib/systemd/system/aegis-client.service /usr/lib/systemd/system/aegis-client.service.d \
      /etc/default/aegis-client /etc/aegis/client /var/lib/aegis-client \
      /var/lib/aegis-install/client /var/lib/aegis-install/auto-client /var/log/aegis-client \
      /run/aegis-client /var/lib/aegis-client-capture \
      /usr/local/lib/aegis /usr/lib/systemd/system-preset/90-aegis-client.preset \
      /usr/lib/tmpfiles.d/aegis-client.conf \
      /run/aegis-client \
      /var/lib/aegis-install/boot-backup /var/lib/aegis-install/initrd-policy.lock
    for entry in "$(path_in_root /var/lib/aegis-install)"/boot-backup-removed-*; do
      [[ "$(basename "${entry}")" =~ ^boot-backup-removed-[0-9a-f]{24}$ ]] || continue
      printf '/%s\n' "$(root_relative "${entry}")"
    done
  fi
  if [[ "${ROLE}" != server ]]; then
    # CHG-2026-11-14-32: the secret erase (identity, retained copies,
    # enrollment archives) is preflighted with the role.
    printf '%s\n' /var/lib/aegis-identity/client
    for entry in "$(path_in_root /var/lib)"/aegis-auto-*uninstall-completed-* \
                 "$(path_in_root /var/lib/aegis-gateway-recovery)"/gateway-enrollment.failed.*; do
      [[ "$(basename "${entry}")" =~ ^(aegis-auto-(passive-)?uninstall-completed-[0-9a-f]{32}|gateway-enrollment\.failed\.[0-9a-f]{24})$ ]] || continue
      printf '/%s\n' "$(root_relative "${entry}")"
    done
  fi
  if [[ "${ROLE}" == all ]]; then
    printf '%s\n' /etc/aegis
  fi
  printf '%s\n' /usr/lib/systemd/system-preset/90-aegis.preset /usr/lib/sysusers.d/aegis.conf \
    /usr/lib/tmpfiles.d/aegis.conf /usr/share/aegis
}

preflight_fs_targets() {
  local line targets=()
  while IFS= read -r line; do
    targets+=("${line#/}")
  done < <(purge_fs_targets)
  fs_purge preflight "${targets[@]}"
}

# Classic archives need the owner manifest's parsed list; only the package hooks
# erase them. Without the package they stay private and are kept.
remove_boot_policy_backups() {
  local entry
  for entry in "$(path_in_root /var/lib/aegis-install)"/boot-backup-removed-*; do
    [[ "$(basename "${entry}")" =~ ^boot-backup-removed-[0-9a-f]{24}$ ]] || continue
    remove_path "${entry}"
  done
  remove_path "$(path_in_root /var/lib/aegis-install/boot-backup)"
  remove_path "$(path_in_root /var/lib/aegis-install/initrd-policy.lock)"
}

role_install_present() {
  local role="$1"
  case "${role}" in
    server)
      [[ -e "$(path_in_root /usr/local/bin/aegis-server)" || \
         -e "$(path_in_root /usr/bin/aegis-server)" || \
         -e "$(path_in_root /etc/systemd/system/aegis-server.service)" || \
         -e "$(path_in_root /usr/lib/systemd/system/aegis-server.service)" || \
         -d "$(path_in_root /etc/aegis/server)" ]]
      ;;
    client)
      [[ -e "$(path_in_root /usr/local/bin/aegis-client)" || \
         -e "$(path_in_root /usr/bin/aegis-client)" || \
         -e "$(path_in_root /etc/systemd/system/aegis-client.service)" || \
         -e "$(path_in_root /usr/lib/systemd/system/aegis-client.service)" || \
         -d "$(path_in_root /etc/aegis/client)" ]]
      ;;
    *) return 1 ;;
  esac
}

delete_system_account_if_present() {
  local account="$1" uid=""
  [[ "${PURGE_ROOT}" == "/" ]] || return 0
  uid="$(id -u "${account}" 2>/dev/null || true)"
  [[ -n "${uid}" ]] || return 0
  # Never delete a human/login account that merely shares an AEGIS name.
  [[ "${uid}" -lt 1000 ]] || return 0
  run_best_effort "${USERDEL_BIN}" -r "${account}"
  if getent group "${account}" >/dev/null 2>&1; then
    run_best_effort "${GROUPDEL_BIN}" "${account}"
  fi
}

stop_disable_unit() {
  local unit="$1"
  if [[ "${PURGE_ROOT}" != / ]]; then
    fake_stub_allowed AEGIS_PURGE_SYSTEMCTL_BIN || return 0
  fi
  if ! command -v "${SYSTEMCTL_BIN}" >/dev/null 2>&1; then
    warn "${SYSTEMCTL_BIN} is unavailable; skipping systemd stop/disable for ${unit}"
    return 0
  fi
  run_best_effort "${SYSTEMCTL_BIN}" stop "${unit}"
  run_best_effort "${SYSTEMCTL_BIN}" disable "${unit}"
}

systemd_cleanup() {
  if [[ "${PURGE_ROOT}" != / ]]; then
    fake_stub_allowed AEGIS_PURGE_SYSTEMCTL_BIN || return 0
  fi
  if ! command -v "${SYSTEMCTL_BIN}" >/dev/null 2>&1; then
    return 0
  fi
  run_best_effort "${SYSTEMCTL_BIN}" daemon-reload
  # A bare reset-failed clears every failed unit on the machine, including a
  # co-located server and units this package does not ship. Name only the
  # selected role. Bash 3.2 with set -u rejects an empty array, so the list
  # is seeded with one skipped entry.
  local unit
  local -a units=("")
  if [[ "${ROLE}" == server || "${ROLE}" == all ]]; then
    units+=(aegis-server.service)
  fi
  if [[ "${ROLE}" == client || "${ROLE}" == all ]]; then
    units+=(
      "${WIDE_PERSIST_UNIT}"
      "${WIDE_TUN_PERSIST_UNIT}"
      aegis-client.service
      aegis-client-capture.service
      aegis-device-egress-guard.service
      aegis-legacy-tun-guard.service
      aegis-auto-config.service
      aegis-auto-capture-topology.service
      aegis-auto-guardian-watchdog.service
      aegis-auto-guardian.service
      aegis-auto-gateway-authority.service
      aegis-auto-gateway-apply.service
      aegis-auto-gateway-optout.service
      aegis-auto-gateway-recover.service
      aegis-auto-gateway-boot-recover.service
      aegis-auto-gateway-boot-fence.service
      aegis-auto-gateway-sockets.service
      aegis-auto-gateway-identity.service
      aegis-auto-gateway-identity.timer
      aegis-auto-terminal-observer.service
      aegis-auto-terminal-transition.service
      aegis-auto-trace-rollback-actor.service
      aegis-auto-trace-rollback.service
      aegis-auto-trace-rollback.timer
      aegis-auto-witness-topology.service
      aegis-foreign-policy-monitor.service
      aegis-auto-clean-shutdown.service
      aegis-device-dhcp-refresh.service
      aegis-device-dhcp-refresh.timer
      aegisgateway.slice
    )
  fi
  for unit in "${units[@]}"; do
    [[ -n "${unit}" ]] || continue
    run_best_effort "${SYSTEMCTL_BIN}" reset-failed "${unit}"
  done
}

delete_xtables_jumps() {
  local firewall="$1"
  local table="$2"
  local chain="$3"
  local parent="$4"
  local rule=""
  local -a parts=()

  if ! command -v "${firewall}" >/dev/null 2>&1; then
    return 0
  fi

  while IFS= read -r rule; do
    [[ -n "${rule}" ]] || continue
    read -r -a parts <<< "${rule}"
    [[ "${parts[0]:-}" == "-A" ]] || continue
    parts[0]="-D"
    run_best_effort "${firewall}" -t "${table}" "${parts[@]}"
  done < <("${firewall}" -t "${table}" -S "${parent}" 2>/dev/null | awk -v target="${chain}" '$0 ~ ("-j " target "$")')
}

prepare_client_recovery() {
  [[ "${FORCE}" == 1 ]] || return 0
  local snapshot legacy resolver current
  snapshot="$(path_in_root /var/lib/aegis-install/client/wide-sysctl-original.txt)"
  legacy="$(path_in_root /var/lib/aegis/wide-sysctl-original.txt)"
  resolver="$(path_in_root /var/lib/aegis-install/client/resolver-original.json)"
  current="$(path_in_root /etc/resolv.conf)"
  local resolver_legacy="$(path_in_root /etc/resolv.conf.aegis-wide-bak)"
  if [[ ! -e "$snapshot" && ! -L "$snapshot" && ! -e "$legacy" && ! -L "$legacy" && ! -e "$resolver" && ! -L "$resolver" && ! -e "$resolver_legacy" && ! -L "$resolver_legacy" ]]; then
    return 0
  fi
  # Validate and retain recovery before systemd can execute any old ExecStop.
  # No old daemon-owned metadata is accepted as root authority.
  # shellcheck source=scripts/lib/root-state.sh
  . "$(dirname "${BASH_SOURCE[0]}")/lib/root-state.sh"
  aegis_root_state_init || return 1
  if [[ -e "$legacy" || -L "$legacy" ]]; then
    aegis_root_sysctl_check "$legacy" || return 1
    if [[ ! -e "$snapshot" ]]; then
      aegis_root_read "$legacy" | aegis_root_write "$snapshot" || return 1
    fi
    aegis_root_remove "$legacy" || return 1
  fi
  if [[ -e "$snapshot" || -L "$snapshot" ]]; then
    aegis_root_sysctl_check "$snapshot" || return 1
    PURGE_SYSCTL_RECOVERY="$(aegis_root_read "$snapshot")" || return 1
  fi
  if [[ -e "$resolver_legacy" || -L "$resolver_legacy" ]]; then
    aegis_root_state resolver-save --path "$resolver_legacy" --snapshot "$resolver" || return 1
    rm -f -- "$resolver_legacy" || return 1
  fi
  aegis_root_state resolver-check --path "$current" --snapshot "$resolver" || return 1
  PURGE_RESOLVER_RECOVERY="$resolver"
}

# The client records each IPv6 WAN exclude pin in a private ledger under
# /run/aegis-client before it adds the route; its next start deletes the pins
# of a client that died. After uninstall there is no next start, so delete the
# recorded pins here and then the ledgers. Callers stop the client first, so
# every ledger belongs to a dead owner. Only lines with the client's owned pin
# shape are considered: `<IPv6>/128` or `::ffff:0:0/96`, `via <gw> dev <dev>`.
# A ledger with `proto 242` holds pins the client added with that routing
# protocol; they are deleted with it, so a route of the same prefix, gateway
# and device and another protocol is never touched. A ledger without a proto
# line is from an earlier build: its pins are untagged (protocol boot), are
# never deleted here, and keep the ledger while they are listed. A ledger goes
# only once each of its pins is deleted or confirmed absent. A pin that may
# remain (a renamed WAN device keeps the route under its new name, so the
# delete fails) keeps its ledger and the directory for the next purge, and the
# purge ends incomplete. The F20 capture owner keeps ledgers of the same
# format for its own pins in /var/lib/aegis-client-capture; they are handled
# the same way once the owner is stopped.
AEGIS_EXCLUDE_ROUTE_PROTO=242
AEGIS_UNTAGGED_PIN_PROTO=3
PURGE_EXCLUDE_LEDGERS_KEPT=0
PURGE_EXCLUDE_LEDGER_DIRS_KEPT=""

owned_not_shared_writable() {
  python3 -I -B -c 'import os, sys
st = os.lstat(sys.argv[1])
sys.exit(0 if st.st_uid == os.geteuid() and not st.st_mode & 0o022 else 1)' "$1"
}

# 0 when `ip -6 route show exact <prefix> proto <proto>` lists no route via
# <gateway> on any device; 1 when it lists one or the table cannot be read.
exclude_pin_confirmed_absent() {
  local prefix="$1" gateway="$2" proto="$3" listing
  listing="$("${IP_BIN}" -6 route show exact "${prefix}" proto "${proto}" 2>/dev/null)" || return 1
  ! awk -v gateway="${gateway}" '
    { for (i = 1; i < NF; i++) if ($i == "via" && $(i + 1) == gateway) listed = 1 }
    END { exit !listed }' <<<"${listing}"
}

# 0 once the recorded tagged pin is deleted or confirmed absent.
delete_exclude_pin() {
  local prefix="$1" gateway="$2" device="$3"
  if [[ "${FORCE}" -eq 0 ]]; then
    run_cmd "${IP_BIN}" -6 route del "${prefix}" via "${gateway}" dev "${device}" \
      proto "${AEGIS_EXCLUDE_ROUTE_PROTO}"
    return 0
  fi
  if "${IP_BIN}" -6 route del "${prefix}" via "${gateway}" dev "${device}" \
    proto "${AEGIS_EXCLUDE_ROUTE_PROTO}" >/dev/null 2>&1; then
    return 0
  fi
  exclude_pin_confirmed_absent "${prefix}" "${gateway}" "${AEGIS_EXCLUDE_ROUTE_PROTO}"
}

reap_client_exclude_ledgers() {
  reap_exclude_ledger_dir /run/aegis-client
  reap_exclude_ledger_dir /var/lib/aegis-client-capture
}

reap_exclude_ledger_dir() {
  local dir file line tag prefix via gateway devkw device rest keep tagged kept_before
  dir="$(path_in_root "$1")"
  kept_before="${PURGE_EXCLUDE_LEDGERS_KEPT}"
  [[ -d "${dir}" && ! -L "${dir}" ]] || return 0
  if ! owned_not_shared_writable "${dir}"; then
    warn "not trusting ${dir}: wrong owner or writable by others"
    return 0
  fi
  while IFS= read -r -d '' file; do
    owned_not_shared_writable "${file}" || continue
    if grep -qxF "proto ${AEGIS_EXCLUDE_ROUTE_PROTO}" "${file}" &&
       [[ "$(grep -c '^proto ' "${file}")" -eq 1 ]]; then
      tagged=1
    elif grep -q '^proto ' "${file}"; then
      warn "keeping ${file}: it records pins of another protocol"
      PURGE_EXCLUDE_LEDGERS_KEPT=$((PURGE_EXCLUDE_LEDGERS_KEPT + 1))
      continue
    else
      tagged=0
    fi
    keep=0
    while IFS= read -r line || [[ -n "${line}" ]]; do
      read -r tag prefix via gateway devkw device rest <<<"${line}"
      [[ "${tag}" == route && "${via}" == via && "${devkw}" == dev && -z "${rest}" ]] || continue
      [[ "${prefix}" == '::ffff:0:0/96' || "${prefix}" =~ ^[0-9A-Fa-f:.]+/128$ ]] || continue
      [[ "${gateway}" =~ ^[A-Za-z0-9:.%-]{1,64}$ ]] || continue
      [[ "${device}" =~ ^[A-Za-z0-9._:-]{1,15}$ && "${device}" != *..* ]] || continue
      if [[ "${tagged}" -eq 1 ]]; then
        if ! delete_exclude_pin "${prefix}" "${gateway}" "${device}"; then
          warn "IPv6 WAN exclude pin ${prefix} via ${gateway} dev ${device} was neither deleted nor confirmed absent; keeping ${file}"
          keep=1
        fi
      elif [[ "${FORCE}" -eq 0 ]] ||
           ! exclude_pin_confirmed_absent "${prefix}" "${gateway}" "${AEGIS_UNTAGGED_PIN_PROTO}"; then
        warn "an untagged IPv6 WAN exclude pin of an earlier client build may remain: ${prefix} via ${gateway} dev ${device}; it is not deleted automatically. Check it and delete it by hand (ip -6 route del ${prefix} via ${gateway} dev ${device}); keeping ${file}"
        keep=1
      fi
    done < "${file}"
    if [[ "${keep}" -eq 0 ]]; then
      remove_path "${file}"
    else
      PURGE_EXCLUDE_LEDGERS_KEPT=$((PURGE_EXCLUDE_LEDGERS_KEPT + 1))
    fi
  done < <(find "${dir}" -maxdepth 1 -type f -name 'ipv6-exclude-routes*' ! -name '.*' -print0)
  if [[ "${PURGE_EXCLUDE_LEDGERS_KEPT}" -eq "${kept_before}" ]]; then
    remove_path "${dir}"
  else
    PURGE_EXCLUDE_LEDGER_DIRS_KEPT="${PURGE_EXCLUDE_LEDGER_DIRS_KEPT:+${PURGE_EXCLUDE_LEDGER_DIRS_KEPT},}$1"
    warn "keeping ${dir}: $((PURGE_EXCLUDE_LEDGERS_KEPT - kept_before)) ledger(s) still record IPv6 WAN exclude pins; delete those routes, then run the purge again"
  fi
}

cleanup_client_networking() {
  if [[ ! "${ROLE}" =~ ^(client|all)$ ]]; then
    return 0
  fi
  if [[ "${PURGE_ROOT}" != / ]]; then
    for variable in AEGIS_PURGE_SYSTEMCTL_BIN AEGIS_PURGE_IPTABLES_BIN \
      AEGIS_PURGE_IP6TABLES_BIN AEGIS_PURGE_NFT_BIN AEGIS_PURGE_IP_BIN \
      AEGIS_PURGE_PKILL_BIN; do
      fake_stub_allowed "$variable" || return 0
    done
  fi

  local nm_dns_conf="/run/NetworkManager/conf.d/90-aegis-wide-dns.conf"
  if [[ "${PURGE_ROOT}" == / && -f "${nm_dns_conf}" ]] &&
     grep -q '^# Managed by Aegis wide DNS preview$' "${nm_dns_conf}" 2>/dev/null; then
    run_best_effort rm -f "${nm_dns_conf}"
    run_best_effort systemctl reload NetworkManager
  fi

  delete_xtables_jumps "${IPTABLES_BIN}" nat "${REDIRECT_OUTPUT_CHAIN}" OUTPUT
  delete_xtables_jumps "${IPTABLES_BIN}" nat "${REDIRECT_OUTPUT_CHAIN}" PREROUTING
  delete_xtables_jumps "${IPTABLES_BIN}" nat "${REDIRECT_PREROUTING_CHAIN}" OUTPUT
  delete_xtables_jumps "${IPTABLES_BIN}" nat "${REDIRECT_PREROUTING_CHAIN}" PREROUTING
  run_best_effort "${IPTABLES_BIN}" -t nat -F "${REDIRECT_OUTPUT_CHAIN}"
  run_best_effort "${IPTABLES_BIN}" -t nat -X "${REDIRECT_OUTPUT_CHAIN}"
  run_best_effort "${IPTABLES_BIN}" -t nat -F "${REDIRECT_PREROUTING_CHAIN}"
  run_best_effort "${IPTABLES_BIN}" -t nat -X "${REDIRECT_PREROUTING_CHAIN}"

  # Fail-closed leak chains (IPv4 filter + IPv6 reject). MUST be removed or an
  # uninstall would leave the host's IPv6 egress permanently blocked.
  delete_xtables_jumps "${IPTABLES_BIN}" filter "${REDIRECT_FILTER_CHAIN}" OUTPUT
  run_best_effort "${IPTABLES_BIN}" -t filter -F "${REDIRECT_FILTER_CHAIN}"
  run_best_effort "${IPTABLES_BIN}" -t filter -X "${REDIRECT_FILTER_CHAIN}"
  delete_xtables_jumps "${IP6TABLES_BIN}" filter "${REDIRECT_V6_CHAIN}" OUTPUT
  run_best_effort "${IP6TABLES_BIN}" -t filter -F "${REDIRECT_V6_CHAIN}"
  run_best_effort "${IP6TABLES_BIN}" -t filter -X "${REDIRECT_V6_CHAIN}"

  delete_xtables_jumps "${IPTABLES_BIN}" mangle "${TPROXY_CHAIN}" PREROUTING
  run_best_effort "${IPTABLES_BIN}" -t mangle -F "${TPROXY_CHAIN}"
  run_best_effort "${IPTABLES_BIN}" -t mangle -X "${TPROXY_CHAIN}"

  delete_xtables_jumps "${IP6TABLES_BIN}" mangle "${TPROXY_CHAIN}" PREROUTING
  run_best_effort "${IP6TABLES_BIN}" -t mangle -F "${TPROXY_CHAIN}"
  run_best_effort "${IP6TABLES_BIN}" -t mangle -X "${TPROXY_CHAIN}"

  run_best_effort "${NFT_BIN}" delete table ip "${TPROXY_NFT_TABLE}"
  run_best_effort "${NFT_BIN}" delete table ip6 "${TPROXY_NFT_TABLE}"

  if command -v "${IP_BIN}" >/dev/null 2>&1; then
    repeat_delete_best_effort 8 "${IP_BIN}" rule del fwmark "${TPROXY_FWMARK}" lookup "${TPROXY_ROUTE_TABLE}"
    repeat_delete_best_effort 8 "${IP_BIN}" -6 rule del fwmark "${TPROXY_FWMARK}" lookup "${TPROXY_ROUTE_TABLE}"
    repeat_delete_best_effort 8 "${IP_BIN}" route del local 0.0.0.0/0 dev lo table "${TPROXY_ROUTE_TABLE}"
    repeat_delete_best_effort 8 "${IP_BIN}" -6 route del local ::/0 dev lo table "${TPROXY_ROUTE_TABLE}"
    reap_client_exclude_ledgers
  fi

  # P0: the SSH-exempt nat OUTPUT chain (aegis-wide-enable.sh) — a dangling
  # `-j AEGIS_WIDE_SSH_EXEMPT` jump survives uninstall without this.
  delete_xtables_jumps "${IPTABLES_BIN}" nat "${SSH_EXEMPT_CHAIN}" OUTPUT
  run_best_effort "${IPTABLES_BIN}" -t nat -F "${SSH_EXEMPT_CHAIN}"
  run_best_effort "${IPTABLES_BIN}" -t nat -X "${SSH_EXEMPT_CHAIN}"

  # P0: restore DNS-preview resolver state (symmetric with aegis-wide-disable.sh).
  # Without this, uninstalling while dns=preview was active leaves the host with
  # /etc/resolv.conf pointing at the now-gone 127.0.0.1:53 fake-IP listener and
  # systemd-resolved stopped → permanently broken name resolution after purge.
  if [[ -n "${PURGE_RESOLVER_RECOVERY:-}" ]]; then
    aegis_root_state resolver-restore --path "$(path_in_root /etc/resolv.conf)" --snapshot "$PURGE_RESOLVER_RECOVERY" || return 1
  fi
  if [[ "${PURGE_ROOT}" == "/" ]] && command -v "${SYSTEMCTL_BIN}" >/dev/null 2>&1; then
    "${SYSTEMCTL_BIN}" is-enabled systemd-resolved >/dev/null 2>&1 && \
      run_best_effort "${SYSTEMCTL_BIN}" start systemd-resolved
  fi

  # P0: remove the sysctl drop-in that persisted ip_forward=1 (and reload), so the
  # host's forwarding posture returns to its pre-wide value after uninstall.
  remove_path "$(path_in_root "${WIDE_SYSCTL_FILE}")"
  if [[ "${PURGE_ROOT}" == "/" ]] && command -v sysctl >/dev/null 2>&1; then
    run_best_effort sysctl --system
    if [[ -n "${PURGE_SYSCTL_RECOVERY:-}" ]]; then
      while IFS='=' read -r key value; do
        [[ -z "$key" || "$key" == \#* ]] && continue
        sysctl -wq "${key}=${value}" || return 1
      done <<< "$PURGE_SYSCTL_RECOVERY"
    fi
  fi

  run_best_effort "${PKILL_BIN}" -f "${PURGE_TMPDIR}/aegis-wide-"
  run_best_effort "${PKILL_BIN}" -f "${PURGE_TMPDIR}/aegis-relay-"
  if preserve_is_in_temp_family 'aegis-client-'; then
    info "Preserving validated installer input; skipping client temporary-process sweep."
  else
    run_best_effort "${PKILL_BIN}" -f "${PURGE_TMPDIR}/aegis-client-"
  fi
  run_best_effort "${PKILL_BIN}" -f 'aegis-wide-tproxy'
  purge_runtime_temp_artifacts
}

purge_server_role() {
  stop_disable_unit aegis-server.service

  remove_path "$(path_in_root "/usr/local/bin/aegis-server")"
  remove_path "$(path_in_root "/usr/bin/aegis-server")"
  remove_path "$(path_in_root "/etc/systemd/system/aegis-server.service")"
  remove_path "$(path_in_root "/usr/lib/systemd/system/aegis-server.service")"
  remove_path "$(path_in_root "/etc/default/aegis-server")"
  remove_path "$(path_in_root "/etc/aegis/server")"
  remove_path "$(path_in_root "/var/lib/aegis-server")"
  remove_path "$(path_in_root "/var/lib/aegis-install/server")"
  # P0 (secret hygiene): the bundle-token store and pre-built client bundles live
  # in /var/lib/aegis (config default token_store_path=/var/lib/aegis/bundle-tokens.json),
  # a DIFFERENT dir from /var/lib/aegis-server. Without this, uninstall LEAVES the
  # one-time-token store and client-bundle.tar.gz (which embeds the relay auth_token
  # + CA) on disk. Remove it so no relay credential survives a purge.
  remove_path "$(path_in_root "/var/lib/aegis")"

  # The server and redirect-family client intentionally share the `aegis`
  # system account on a combined host. Preserve it while the client role is
  # still installed; the final role purge owns account removal.
  if ! role_install_present client; then
    delete_system_account_if_present aegis
  fi
}

recover_client_device_guard() {
  local state unit helper tables
  state="$(path_in_root /var/lib/aegis-install/client/device-guard.conf)"
  unit="$(path_in_root /etc/systemd/system/aegis-device-egress-guard.service)"
  if [[ -e "$state" || -L "$state" ]]; then
    if [[ "$FORCE" != 1 ]]; then
      info "Would explicitly recover the device guard before deleting client files"
      return 0
    fi
    # Recovery addresses real kernel/systemd state, never an alternate root.
    [[ "$PURGE_ROOT" == / ]] || { echo 'Device guard recovery requires the live installation root' >&2; return 1; }
    helper="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/aegis-device-egress-guard.sh"
    . "$(dirname "${BASH_SOURCE[0]}")/lib/root-state.sh"
    aegis_root_state_init && aegis_root_trusted_executable "$helper" || return 1
    AEGIS_DEVICE_GUARD_STATE="$state" bash "$helper" recover removal || return 1
  elif [[ -e "$unit" || -L "$unit" ]]; then
    echo 'Device guard ownership has no recovery record; retain all files for explicit recovery' >&2
    return 1
  fi
  if [[ "$FORCE" == 1 && "$PURGE_ROOT" == / ]] && command -v "$NFT_BIN" >/dev/null 2>&1; then
    tables="$("$NFT_BIN" list tables)" || return 1
    if grep -Fxq 'table inet aegis_device_guard' <<< "$tables"; then
      echo 'Device guard remains; refusing to delete recovery files' >&2
      return 1
    fi
  fi
}

recover_client_legacy_tun_guard() {
  local state unit helper tables
  state="$(path_in_root /var/lib/aegis-install/client/legacy-tun-guard.conf)"
  unit="$(path_in_root /etc/systemd/system/aegis-legacy-tun-guard.service)"
  if [[ -e "$state" || -L "$state" || -e "$unit" || -L "$unit" ]]; then
    if [[ "$FORCE" != 1 ]]; then
      info 'Would explicitly disconnect the legacy TUN guard before deleting client files'
      return 0
    fi
    [[ "$PURGE_ROOT" == / ]] || { echo 'Legacy TUN guard recovery requires the live installation root' >&2; return 1; }
    helper="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/aegis-wide-disable.sh"
    . "$(dirname "${BASH_SOURCE[0]}")/lib/root-state.sh"
    aegis_root_state_init && aegis_root_trusted_executable "$helper" || return 1
    bash "$helper" || return 1
  fi
  if [[ "$FORCE" == 1 && "$PURGE_ROOT" == / ]] && command -v "$NFT_BIN" >/dev/null 2>&1; then
    tables="$("$NFT_BIN" list tables)" || return 1
    if grep -Fxq 'table inet aegis_legacy_tun_guard' <<< "$tables"; then
      echo 'Legacy TUN guard remains; refusing to delete recovery files' >&2
      return 1
    fi
  fi
}

purge_client_role() {
  if [[ -e "$(path_in_root /var/lib/aegis-install/boot-backup/manifest.json)" ]]; then
    if [[ "$FORCE" == 1 ]]; then
      [[ "$PURGE_ROOT" == / ]] || { echo 'Initrd recovery requires the live root' >&2; return 1; }
      local inherited=()
      if [[ -n "${AEGIS_BOOT_POLICY_INSTALL_FD:-}" ]]; then
        inherited=(--inherited-install-fd "$AEGIS_BOOT_POLICY_INSTALL_FD")
      fi
      AEGIS_BOOT_POLICY_REMOVAL=package /usr/bin/python3 -I -B \
        "$(dirname "${BASH_SOURCE[0]}")/lib/aegis_initrd_policy.py" uninstall "${inherited[@]}" || {
        echo 'Initrd policy recovery refused; guard and recovery files retained.' >&2; return 1;
      }
      # CHG-2026-11-14-21: the ordinary images are back and reverse-checked;
      # purge also erases the policy's private backups, archives and lock.
      remove_boot_policy_backups
    else
      info 'Would restore the ordinary initrd policy before guard recovery'
    fi
  fi
  # Refuse a changed foreign firewall before disarming the persistent guard.
  # The second check below proves that recovery itself preserved the snapshot.
  if [[ "$FORCE" == 1 && "$PURGE_ROOT" == / && -f /var/lib/aegis-install/client/ufw-before-guard.json ]]; then
    /usr/bin/python3 -I -B "$(dirname "${BASH_SOURCE[0]}")/lib/aegis_auto_foreign_policy.py" \
      --verify-snapshot /var/lib/aegis-install/client/ufw-before-guard.json || {
        echo 'UFW pre-recovery reverse check refused; guard retained.' >&2; return 1;
      }
  fi
  recover_client_legacy_tun_guard || { echo 'Legacy TUN guard recovery failed; client files retained.' >&2; return 1; }
  recover_client_device_guard || { echo 'Device guard recovery failed; client files retained.' >&2; return 1; }
  if [[ "$FORCE" == 1 && "$PURGE_ROOT" == / && -f /var/lib/aegis-install/client/ufw-before-guard.json ]]; then
    /usr/bin/python3 -I -B "$(dirname "${BASH_SOURCE[0]}")/lib/aegis_auto_foreign_policy.py" \
      --verify-snapshot /var/lib/aegis-install/client/ufw-before-guard.json || {
        echo 'UFW reverse check refused; recovery evidence retained.' >&2; return 1;
      }
  fi
  prepare_client_recovery || { echo "Refusing purge of untrusted recovery state; upgrade/migrate with a verified installer first." >&2; return 1; }
  # P0: the reboot-persistence unit (aegis-wide-persist-install.sh) keeps wide
  # sticky across reboots; if left enabled after uninstall it re-invokes deleted
  # scripts every boot. Stop the persistence units first because the generic
  # unit's ExecStop restores the SOCKS config and may restart aegis-client.
  stop_disable_unit "${WIDE_PERSIST_UNIT}"
  stop_disable_unit "${WIDE_TUN_PERSIST_UNIT}"
  stop_disable_unit aegis-client.service
  # F20: the privileged capture owner removes aegis-tun0 and its IPv6 routes
  # when it stops; stop it only after its worker.
  stop_disable_unit aegis-client-capture.service
  verify_client_stopped_for_log_cleanup
  cleanup_auto_runtime_logs delete
  remove_path "$(path_in_root "/etc/systemd/system/${WIDE_PERSIST_UNIT}")"
  remove_path "$(path_in_root "/usr/lib/systemd/system/${WIDE_PERSIST_UNIT}")"
  remove_path "$(path_in_root "/etc/systemd/system/${WIDE_TUN_PERSIST_UNIT}")"
  remove_path "$(path_in_root "/usr/lib/systemd/system/${WIDE_TUN_PERSIST_UNIT}")"

  cleanup_client_networking

  remove_path "$(path_in_root "/usr/local/bin/aegis-client")"
  remove_path "$(path_in_root "/usr/local/bin/aegis-debian13")"
  remove_path "$(path_in_root "/usr/bin/aegis-client")"
  remove_path "$(path_in_root "/usr/lib/aegis")"
  remove_path "$(path_in_root "/etc/systemd/system/aegis-client.service")"
  remove_path "$(path_in_root "/etc/systemd/system/aegis-client-capture.service")"
  # Redirect and full-wide-tun profiles add dedicated-uid/capability drop-ins.
  # Removing only the base unit leaves a non-empty service.d directory that
  # makes a later clean install correctly refuse to overwrite stale policy.
  remove_path "$(path_in_root "/etc/systemd/system/aegis-client.service.d")"
  remove_path "$(path_in_root "/usr/lib/systemd/system/aegis-client.service")"
  remove_path "$(path_in_root "/usr/lib/systemd/system/aegis-client.service.d")"
  remove_path "$(path_in_root "/etc/default/aegis-client")"
  remove_path "$(path_in_root "/etc/aegis/client")"
  remove_path "$(path_in_root "/var/lib/aegis-client")"
  remove_path "$(path_in_root "/var/lib/aegis-install/client")"
  remove_path "$(path_in_root "/var/lib/aegis-install/auto-client")"
  remove_path "$(path_in_root "/var/log/aegis-client")"
  # The typed V2 journal copied and verified this separate ext4 tree before
  # handoff. Never let the legacy or passive path erase an unowned BOOT tree.
  if [[ "$V2_TERMINAL_HANDOFF" == 1 &&
        ( -e /boot/aegis-auto-terminal || -L /boot/aegis-auto-terminal ) ]]; then
    [[ -n "${version:-}" ]] || { echo 'AUTO BOOT retirement lacks active version' >&2; return 1; }
    /usr/bin/python3 -I -B \
      /usr/local/lib/aegis/helpers/lib/aegis_auto_uninstall_journal.py \
      retire-boot-store "$version" || {
        echo 'AUTO BOOT retirement refused; backed bytes retained' >&2
        return 1
      }
  fi

  # This can reload PID1 only after the typed AUTO owners and actors are gone.
  # Keep the helper available until the durable cloud preparation inverse has
  # completed; an interrupted restoration is resumable from the same journal.
  if [[ -e "$(path_in_root /var/lib/aegis-install/cloud-bootstrap-detachment.json)" ||
        -L "$(path_in_root /var/lib/aegis-install/cloud-bootstrap-detachment.json)" ]]; then
    if [[ "$FORCE" == 1 ]]; then
      [[ "$PURGE_ROOT" == / ]] || { echo 'Cloud dependency recovery requires the live root' >&2; return 1; }
      /usr/bin/python3 -I -B "$(dirname "${BASH_SOURCE[0]}")/lib/aegis_initrd_policy.py" restore-cloud --opt-in || {
        echo 'Cloud dependency restoration refused; recovery journal retained.' >&2; return 1;
      }
    else
      info 'Would restore the detached stock cloud bootstrap dependency after AUTO teardown'
    fi
  fi
  # uninstall and restore-cloud open initrd-policy.lock. Purge erases that empty
  # file after the last policy command. The cloud preparation journal stays.
  remove_path "$(path_in_root /var/lib/aegis-install/initrd-policy.lock)"
  if [[ "$V2_TERMINAL_HANDOFF" != 1 ]]; then
    remove_path "$(path_in_root "/usr/local/lib/aegis")"
  fi

  # `aegis-svc` is the dedicated fallback when a human account is named aegis.
  # The regular `aegis` system account is shared with a co-located relay.
  delete_system_account_if_present aegis-svc
  if ! role_install_present server; then
    delete_system_account_if_present aegis
  fi
}

purge_shared_packaging_residue() {
  remove_path "$(path_in_root "/usr/lib/systemd/system-preset/90-aegis.preset")"
  remove_path "$(path_in_root "/usr/lib/sysusers.d/aegis.conf")"
  remove_path "$(path_in_root "/usr/lib/tmpfiles.d/aegis.conf")"
  remove_path "$(path_in_root "/usr/share/aegis")"
}

purge_common_packaging_residue() {
  case "${ROLE}" in
    server)
      remove_path "$(path_in_root "/usr/lib/systemd/system-preset/90-aegis-server.preset")"
      remove_path "$(path_in_root "/usr/lib/sysusers.d/aegis-server.conf")"
      remove_path "$(path_in_root "/usr/lib/tmpfiles.d/aegis-server.conf")"
      # Legacy monolithic package files are safe to remove only when no client
      # role remains on this host.
      role_install_present client || purge_shared_packaging_residue
      ;;
    client)
      remove_path "$(path_in_root "/usr/lib/systemd/system-preset/90-aegis-client.preset")"
      remove_path "$(path_in_root "/usr/lib/tmpfiles.d/aegis-client.conf")"
      role_install_present server || purge_shared_packaging_residue
      ;;
    all)
      remove_path "$(path_in_root "/usr/lib/systemd/system-preset/90-aegis-server.preset")"
      remove_path "$(path_in_root "/usr/lib/systemd/system-preset/90-aegis-client.preset")"
      remove_path "$(path_in_root "/usr/lib/sysusers.d/aegis-server.conf")"
      remove_path "$(path_in_root "/usr/lib/tmpfiles.d/aegis-server.conf")"
      remove_path "$(path_in_root "/usr/lib/tmpfiles.d/aegis-client.conf")"
      purge_shared_packaging_residue
      ;;
  esac
}

remove_parent_dirs_if_empty() {
  local target=""
  for target in "$(path_in_root "/etc/aegis")" "$(path_in_root "/var/lib")" "$(path_in_root "/var/log")"; do
    if [[ -d "${target}" ]] && [[ -z "$(find "${target}" -mindepth 1 -maxdepth 1 2>/dev/null)" ]]; then
      run_cmd rmdir "${target}"
    fi
  done
}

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
    echo "removal_scope=selected-installation role=${ROLE} full_erasure=not-claimed"
    local kind path checked status
    for kind in device-identity release-floor; do
        case "${kind}" in
            device-identity) path=/var/lib/aegis-identity/client ;;
            release-floor) path=/var/lib/aegis-install/releases ;;
        esac
        checked="$(path_in_root "${path}")"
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

info "AEGIS purge scope"
info "-----------------"
info "role: ${ROLE}"
if [[ "${FORCE}" -eq 0 ]]; then
  info "mode: dry-run (pass --force to execute)"
else
  info "mode: destructive purge"
fi
info "root: ${PURGE_ROOT}"

# CHG-2026-11-14-30: links, other devices and mounts refuse before the first deletion.
if [[ "${PREFLIGHT_ONLY}" == 0 && "${FORCE}" -eq 0 && "${PURGE_ROOT}" == / && "${EUID}" -ne 0 ]]; then
  info "dry-run: the removal preflight reads root-only state; run as root to include it"
else
  preflight_fs_targets
  # CHG-2026-11-14-32: the final secret erase is checked and inspected now,
  # before the first deletion of the role purge (Reviewer_a 12:49Z).
  if [[ "${ROLE}" != server ]]; then
    erase_client_secrets "${PURGE_ROOT}" "${FS_PURGE_TABLE}" check
  fi
fi

if [[ "${PREFLIGHT_ONLY}" == 1 ]]; then
  if [[ "${ROLE}" != server ]]; then
    cleanup_auto_runtime_logs check
  fi
  exit 0
fi

case "${ROLE}" in
  server)
    purge_server_role
    ;;
  client)
    purge_client_role
    ;;
  all)
    purge_client_role
    # Client recovery and its log custody still need the shared helper tree.
    # Retire them before the server role removes shared package material.
    purge_server_role
    remove_path "$(path_in_root "/etc/aegis")"
    ;;
esac
purge_common_packaging_residue
systemd_cleanup
remove_parent_dirs_if_empty

if [[ "${FORCE}" -eq 1 && "${ROLE}" != server &&
      "${RETAIN_DEVICE_IDENTITY}" -eq 0 ]]; then
  erase_client_secrets "${PURGE_ROOT}" "${FS_PURGE_TABLE}"
  IDENTITY_RETENTION=erase
fi
report_retained_state
if [[ "${PURGE_EXCLUDE_LEDGERS_KEPT}" -gt 0 ]]; then
  info "AEGIS purge helper incomplete: ipv6_wan_exclude_ledgers_kept=${PURGE_EXCLUDE_LEDGERS_KEPT} paths=${PURGE_EXCLUDE_LEDGER_DIRS_KEPT} scope=selected-installation full_erasure=not-claimed"
  exit 1
fi
info "AEGIS purge helper finished scope=selected-installation full_erasure=not-claimed"
