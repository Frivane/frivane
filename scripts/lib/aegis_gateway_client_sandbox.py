#!/usr/bin/env python3
"""Confine the dedicated non-root gateway process to its private read view."""
import ctypes
import json
import os
from pathlib import Path
import stat
import sys
import time

VIEW = Path('/run/aegis-gateway-view')
STATE = VIEW / 'gateway-b14.json'
SIGNED = VIEW / 'gateway-capability.json'
LOCK = VIEW / 'identity/.lock'
CLIENT_EXE = Path('/usr/local/bin/aegis-client')
# The root helpers publish these (root:<data group> 0660) only after their
# own PID1 proofs. A data client started in the same transaction waits here,
# bounded, instead of failing and spending its unit's restart budget.
HELPER_SOCKETS = (Path('/run/aegis-auto-gateway/authority.sock'),
                  Path('/run/aegis-auto-gateway/fd.sock'))
HELPER_WAIT_SECONDS = 10.0


class Refused(RuntimeError):
    pass


def read_view(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or before.st_gid != os.getegid() or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size > limit):
            raise Refused('gateway private view custody changed')
        raw = os.read(fd, limit + 1)
        after = os.fstat(fd)
        if (len(raw) != before.st_size or before.st_ino != after.st_ino
                or before.st_dev != after.st_dev or before.st_mtime_ns != after.st_mtime_ns):
            raise Refused('gateway private view changed during held read')
        return raw
    finally:
        os.close(fd)


def require_capless_status():
    values = {}
    for line in Path('/proc/self/status').read_text().splitlines():
        key, _, value = line.partition(':')
        if key in ('Uid', 'Gid', 'Groups', 'CapInh', 'CapPrm', 'CapEff', 'CapBnd',
                   'CapAmb', 'NoNewPrivs'):
            if key in values:
                raise Refused('gateway process status duplicated')
            values[key] = value.strip()
    uid, gid = os.geteuid(), os.getegid()
    if (uid == 0 or gid == 0 or set(values) != {
            'Uid', 'Gid', 'Groups', 'CapInh', 'CapPrm', 'CapEff', 'CapBnd',
            'CapAmb', 'NoNewPrivs'}
            or values['Uid'].split() != [str(uid)] * 4
            or values['Gid'].split() != [str(gid)] * 4
            or values['Groups'].split() not in ([], [str(gid)])
            or any(values[key] != '0000000000000000' for key in
                   ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'))
            or values['NoNewPrivs'] != '1'):
        raise Refused('gateway data process retains privileges')

CREATE_VERSION = 1
RULE_PATH_BENEATH = 1
EXECUTE = 1 << 0
WRITE_FILE = 1 << 1
READ_FILE = 1 << 2
READ_DIR = 1 << 3
REMOVE_DIR = 1 << 4
REMOVE_FILE = 1 << 5
MAKE_CHAR = 1 << 6
MAKE_DIR = 1 << 7
MAKE_REG = 1 << 8
MAKE_SOCK = 1 << 9
MAKE_FIFO = 1 << 10
MAKE_BLOCK = 1 << 11
MAKE_SYM = 1 << 12
REFER = 1 << 13
TRUNCATE = 1 << 14
READ_TREE = READ_FILE | READ_DIR
WRITE_TREE = (WRITE_FILE | REMOVE_DIR | REMOVE_FILE | MAKE_DIR | MAKE_REG |
              MAKE_SOCK | MAKE_FIFO | MAKE_SYM | REFER | TRUNCATE)
HANDLED = (EXECUTE | WRITE_FILE | READ_FILE | READ_DIR | REMOVE_DIR |
           REMOVE_FILE | MAKE_CHAR | MAKE_DIR | MAKE_REG | MAKE_SOCK |
           MAKE_FIFO | MAKE_BLOCK | MAKE_SYM | REFER | TRUNCATE)


class Ruleset(ctypes.Structure):
    _fields_ = [('handled_access_fs', ctypes.c_uint64),
                ('handled_access_net', ctypes.c_uint64),
                ('scoped', ctypes.c_uint64)]


class Beneath(ctypes.Structure):
    _fields_ = [('allowed_access', ctypes.c_uint64),
                ('parent_fd', ctypes.c_int), ('reserved', ctypes.c_uint32)]


def syscall_number(name):
    # Landlock's three syscall numbers are common across supported Linux
    # architectures. Refuse an unknown machine rather than guessing an ABI.
    if os.uname().machine not in ('x86_64', 'aarch64'):
        raise Refused('gateway Landlock architecture is unqualified')
    return {'create': 444, 'add': 445, 'restrict': 446}[name]


def available_abi():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc.syscall(syscall_number('create'), ctypes.c_void_p(),
                        ctypes.c_size_t(0), ctypes.c_uint(CREATE_VERSION))


def checked_paths(config_path, bundle_path):
    state = json.loads(read_view(STATE, 65536))
    sidecar = json.loads(read_view(SIGNED, 4096))
    if (state.get('status') not in ('closed', 'active') or
            state.get('config_path') != '/etc/aegis/gateway.json' or
            state.get('client_config') != str(config_path) or
            sidecar.get('bundle_dir') != str(bundle_path) or
            sidecar.get('identity_dir') != str(VIEW / 'identity') or
            config_path != VIEW / 'client.toml' or bundle_path != VIEW / 'bundle'):
        raise Refused('gateway sandbox source is not the installed private generation')
    identity = Path(sidecar['identity_dir'])
    if not identity.is_absolute() or '..' in identity.parts:
        raise Refused('gateway sandbox identity path changed')
    read_view(config_path, 1 << 20)
    for directory in (VIEW, bundle_path, identity):
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_gid != os.getegid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise Refused('gateway sandbox private directory changed')
    lock = LOCK.lstat()
    key = (identity / 'device.key').lstat()
    if (not stat.S_ISREG(lock.st_mode) or lock.st_uid != os.geteuid()
            or lock.st_gid != os.getegid() or stat.S_IMODE(lock.st_mode) != 0o600
            or lock.st_nlink != 1 or lock.st_size != 0 or lock.st_dev != key.st_dev):
        raise Refused('gateway sandbox private lock changed')
    # Only these mutable locations are granted to the data process. The
    # enrollment identity is read-only; its separate PID1 owner renews it.
    rows = {
        '/usr': READ_TREE | EXECUTE,
        '/lib': READ_TREE | EXECUTE,
        '/lib64': READ_TREE | EXECUTE,
        '/var/lib/aegis-client': READ_TREE | WRITE_TREE,
        '/var/log/aegis-client': READ_TREE | WRITE_TREE,
        '/run/aegis-auto-gateway': READ_TREE,
        str(VIEW): READ_TREE,
        str(LOCK): READ_FILE | WRITE_FILE,
        '/proc/self': READ_TREE,
        '/proc/sys/kernel/random/boot_id': READ_FILE,
        '/sys/class/net': READ_TREE,
        '/etc/localtime': READ_FILE,
        '/etc/ssl/certs': READ_TREE,
        '/dev/null': READ_FILE | WRITE_FILE,
        '/dev/urandom': READ_FILE,
        str(STATE): READ_FILE,
        str(SIGNED): READ_FILE,
        str(config_path): READ_FILE,
        str(bundle_path): READ_TREE,
        str(identity): READ_TREE,
    }
    # Never convert absent source paths into broad parent grants. The
    # filesystem check occurs before the ruleset, while root still has read.
    required = (str(STATE), str(SIGNED), str(LOCK),
                str(config_path), str(bundle_path), str(identity),
                '/var/lib/aegis-client', '/var/log/aegis-client')
    if any(not Path(path).exists() for path in required):
        raise Refused('gateway sandbox required path is absent')
    return tuple((Path(path), rights) for path, rights in rows.items()
                 if Path(path).exists())


def restrict(paths):
    libc = ctypes.CDLL(None, use_errno=True)
    syscall = libc.syscall
    syscall.restype = ctypes.c_long
    abi = available_abi()
    if abi < 3:
        raise Refused('gateway needs Landlock ABI 3 or newer')
    rules = Ruleset(HANDLED, 0, 0)
    ruleset = syscall(syscall_number('create'), ctypes.byref(rules),
                      ctypes.c_size_t(ctypes.sizeof(rules)), ctypes.c_uint(0))
    if ruleset < 0:
        raise Refused('gateway Landlock ruleset unavailable')
    try:
        for path, rights in paths:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                row = Beneath(rights, fd, 0)
                if syscall(syscall_number('add'), ctypes.c_int(ruleset),
                           ctypes.c_int(RULE_PATH_BENEATH), ctypes.byref(row),
                           ctypes.c_uint(0)) != 0:
                    raise Refused('gateway Landlock path rule refused')
            finally:
                os.close(fd)
        if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
            raise Refused('gateway no-new-privileges unavailable')
        if syscall(syscall_number('restrict'), ctypes.c_int(ruleset),
                   ctypes.c_uint(0)) != 0:
            raise Refused('gateway Landlock enforcement unavailable')
    finally:
        os.close(ruleset)


def helper_published(path, owner, group):
    try:
        info = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not stat.S_ISSOCK(info.st_mode):
        raise Refused('gateway helper socket path is not a socket')
    return (info.st_uid == owner and info.st_gid == group
            and stat.S_IMODE(info.st_mode) == 0o660)


def wait_for_helpers(paths=HELPER_SOCKETS, seconds=HELPER_WAIT_SECONDS, owner=0,
                     group=None, clock=time.monotonic, sleep=time.sleep):
    group = os.getegid() if group is None else group
    deadline = clock() + seconds
    while not all(helper_published(path, owner, group) for path in paths):
        if clock() >= deadline:
            raise Refused('gateway helper sockets were not published in time')
        sleep(0.05)


def main():
    if len(sys.argv) != 3 or os.geteuid() == 0:
        raise Refused('gateway sandbox needs exact non-root PID1 arguments')
    bundle, config = map(Path, sys.argv[1:])
    require_capless_status()
    wait_for_helpers()
    paths = checked_paths(config, bundle)
    restrict(paths)
    os.execv(str(CLIENT_EXE),
             [str(CLIENT_EXE), '--device-online-bundle', str(bundle),
              '--config', str(config), '--runtime-events-jsonl',
              '/var/log/aegis-client/gateway-events.jsonl'])


if __name__ == '__main__':
    main()
