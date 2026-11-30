#!/usr/bin/env python3
"""Root foreign-policy monitor, independent of the client and guardian.

Subscribe before the first snapshot. Event checks use a leading edge deadline;
continuous traffic cannot postpone the full poll. Revoke never disarms a guard.
Silent full assessments wait on IDLE_POLL_SECONDS; a syscall-only 1 Hz
tripwire covers changes without netlink notifications. Lost events never wait.
Detection bounds and residual socket-grant risks are documented in
docs/operations/linux-foreign-policy-monitor.md.
"""
from __future__ import annotations
import argparse
import ctypes
import types
import contextlib
import errno
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

_LIBC = ctypes.CDLL(None, use_errno=True)

sys.path.insert(0, str(Path(__file__).resolve().parent))
# glibc 2.36 added the wrapper. Ubuntu 22.04's glibc 2.35 has the syscall.
_PIDFD_GETFD_NR = {'x86_64': 438, 'aarch64': 438}


def _pidfd_getfd(lib):
    """Return pidfd_getfd, using the syscall where glibc has no wrapper."""
    if hasattr(lib, 'pidfd_getfd'):
        return lib.pidfd_getfd
    number = _PIDFD_GETFD_NR.get(os.uname().machine)
    if number is None or not hasattr(lib, 'syscall'):
        return None
    syscall = lib.syscall
    syscall.restype = ctypes.c_long

    def pidfd_getfd(pidfd, targetfd, flags):
        return int(syscall(ctypes.c_long(number), ctypes.c_int(int(pidfd)),
                           ctypes.c_int(int(targetfd)), ctypes.c_uint(int(flags))))

    return pidfd_getfd
import aegis_auto_foreign_policy as _foreign_policy
import aegis_auto_guard_policy as _guard_policy
from aegis_auto_foreign_policy import (assess_foreign_policy, check_links, trusted_read,
    ForeignPolicyRefused, PolicyInputUnavailable, PolicySnapshotChanged, need, decode, run)

STATE = Path('/var/lib/aegis-install/client/device-guard.conf')
LOCK = STATE.with_suffix(STATE.suffix + '.lock')
ASSESSMENT_LOCK = STATE.with_suffix(STATE.suffix + '.assessment.lock')
ASSESSMENT_STOP_WAIT = 60.0  # bounded by installed actor lease
# Re-proof interval while an authenticated typed Stop holds the sidecar.
ASSESSMENT_STOP_HOLDER_SLICE = 0.5
INSTALL_LOCK = Path('/run/aegis-auto-install.lock')
DRIFT = STATE.parent / 'foreign-policy-drift.json'
# One-shot restart nonce armed by the guard's client drop-in refresh just
# before it restarts this unit. Its stop handler claims it by rename; any other
# stop (a second one, or a root `systemctl stop` in the client handoff window)
# finds none and revokes.
MONITOR_RESTART_NONCE = STATE.parent / 'foreign-monitor-restart-nonce.json'
MONITOR_RESTART_NONCE_KEYS = frozenset(('schema', 'boot_id', 'unit', 'token',
                                        'created_monotonic_ns', 'deadline_monotonic_ns'))
MONITOR_RESTART_NONCE_WINDOW_NS = 30 * 10**9  # the guard's restart call budget
MONITOR_RESTART_TOKEN = re.compile(r'[0-9a-f]{64}')
BOOT_ID_PATH = Path('/proc/sys/kernel/random/boot_id')
# Design B+ (r20): PID1 shutdown facts used only to classify a refusal.
TERMINAL_TARGETS = frozenset(('reboot.target', 'poweroff.target', 'halt.target', 'kexec.target'))
NONTERMINAL_SHUTDOWN_TARGETS = frozenset(('soft-reboot.target', 'exit.target'))
SHUTDOWN_TARGETS = tuple(sorted(TERMINAL_TARGETS | NONTERMINAL_SHUTDOWN_TARGETS))
SHUTDOWN_EXES = frozenset(('/usr/lib/systemd/systemd-shutdown', '/lib/systemd/systemd-shutdown'))
SYSTEM_STATES = frozenset(('initializing', 'starting', 'running', 'degraded',
                           'maintenance', 'stopping', 'offline', 'unknown'))
READ_ENV = (('PATH', '/usr/sbin:/usr/bin:/sbin:/bin'), ('LANG', 'C'), ('LC_ALL', 'C'))
PID1_READ_SECONDS = 2.0
PID1_OUTPUT_BOUND = 1 << 16
NFT_READ_SECONDS = 3.0
FREEZE_POLL_SECONDS = 0.5
FIRST_UNKNOWN_SECONDS = 1.0   # first classification: only PID1's exec race
FREEZE_UNKNOWN_SECONDS = 5.0  # inside an already confirmed window
# B+ tripwire: the fixed product shape of the owned guard table.
GUARD_TABLE = 'aegis_device_guard'
GUARD_CHAINS = {'incoming': ('filter', 'prerouting', -190, 'accept'),
                'output': ('filter', 'output', 2147483647, 'drop'),
                'forward': ('filter', 'forward', 10, 'drop'),
                'postroute': ('filter', 'postrouting', 2147483647, 'drop')}
GUARD_TABLE_KEYS = frozenset(('family', 'name', 'handle'))
GUARD_CHAIN_KEYS = frozenset(('family', 'table', 'name', 'handle', 'type', 'hook', 'prio', 'policy'))
GUARD_TERMINAL_DROPS = ('output', 'forward', 'postroute')
MANAGER_CGROUPS = frozenset(('system.slice/NetworkManager.service',
                             'system.slice/systemd-networkd.service'))
OWNED_TABLES = frozenset((('ip', 'aegis_auto_redirect'), ('ip', 'aegis_auto_local_redirect'),
                          ('inet', 'aegis_auto_witness')))
RULESET_ARGV = ('nft', '--json', 'list', 'ruleset')
GUARD_ARGV = ('nft', '--json', 'list', 'table', 'inet', GUARD_TABLE)
TABLES_ARGV = ('nft', '--json', 'list', 'tables')
SYS_CLASS_NET = Path('/sys/class/net')
# Closed check_links/bpf_bindings reasons that name a netfilter bypass. Every
# other reason (missing link, failed read, bound) is not positive evidence.
LINK_BYPASS_REASONS = frozenset(('netkit device', 'XDP attachment', 'tc ingress/clsact qdisc',
                                 'capture interface type', 'capture interface owner',
                                 'tc filter', 'forwarding host',
                                 'XDP/netfilter/TCX/netkit BPF link',
                                 'BPF program attached to protected interface'))
HELPER = '/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh'
CAPTURE_HELPER = '/usr/local/lib/aegis/helpers/setup-wide-linux-redirect.sh'
PROC = Path('/proc')
TRANSITION_UNIT = 'aegis-auto-terminal-transition.service'
TRANSITION_SOURCE = Path('/usr/local/lib/aegis/helpers/lib/aegis_auto_boot_transition.py')
TRANSITION_UNIT_FILE = Path('/etc/systemd/system/aegis-auto-terminal-transition.service')
TRANSITION_WAIT_SECONDS = 125.0  # installed oneshot TimeoutStartSec=120s, plus PID1 completion
POLL_SECONDS = 1.0
# A slow reader gets two fresh full proofs, not a partial-output exemption.
# 6 s accommodates a >3 s read; 12 s is shared by both retry assessments.
READ_RETRY_SECONDS = 6.0
READ_RETRY_BUDGET = 12.0
# Silent backstop only. nftables, link and tc still arrive on the sockets
# subscribed before the first snapshot, and MAX_DEBOUNCE still bounds that
# reaction; non-netlink changes have a syscall-only QUIET_POLL_SECONDS tripwire.
# POLL_SECONDS stays the generation-retry budget and is not this
# interval. A 1 Hz full assessment measured 6.5% of a core on an idle guest
# and 8.6% on the reported host; 30s keeps that under half a percent.
IDLE_POLL_SECONDS = 30.0
QUIET_POLL_SECONDS = 1.0
QUIET_FILES = tuple(Path(path) for path in (
    '/proc/sys/net/ipv4/ip_forward', '/proc/sys/net/ipv6/conf/all/forwarding',
    '/proc/net/ip_tables_names', '/proc/net/ip6_tables_names', '/proc/net/arp_tables_names'))
POLICY_WATCH_DIRS = (Path('/etc/ufw'), Path('/etc/default'), STATE.parent)
IN_Q_OVERFLOW = 0x4000
IN_WATCH_LOST = 0x8000 | 0x400 | 0x800  # IGNORED | DELETE_SELF | MOVE_SELF
MAX_DEBOUNCE = 0.100
_BORROW_CONTEXT = None
_ACTOR_MODULE = None
# Device role: a client stop removes aegis-tun0 before its ExecStopPost block
# (a recognised guard writer) retires the capture receipt under the lock.
DEVICE_STOP_WINDOW_SECONDS = 30.0
GUARD_RECOVERY_MARKER = b'capture-recovery-in-progress-v1\n'
_DEVICE_STOP_SINCE = None
_DEVICE_STOP_KEY = None
DEFERRED = object()


def state():
    raw = trusted_read(STATE, 16384)
    fields = {}
    for line in raw.decode('ascii').splitlines():
        k, sep, v = line.partition('=')
        need(sep and k not in fields, 'invalid guard state')
        fields[k] = v
    need(fields.get('armed') in ('0', '1'), 'guard arming unknown')
    return raw, fields


def actor_module():
    global _ACTOR_MODULE
    path=Path('/usr/local/lib/aegis/helpers/lib/aegis_auto_guardian_watchdog.py')
    installation=decode(trusted_read(STATE.parent/'auto-guardian-install.json',1<<20))
    raw=trusted_read(path,1<<20);sha=hashlib.sha256(raw).hexdigest()
    need(sha==installation.get('watchdog_sha256'),'monitor watchdog source differs')
    if _ACTOR_MODULE is not None:
        need(_ACTOR_MODULE[0]==sha,'monitor watchdog generation changed')
        need(sys.modules.get(_ACTOR_MODULE[1].__name__) is _ACTOR_MODULE[1],
             'monitor actor module identity changed')
        _ACTOR_MODULE[1]._own_source()
        return _ACTOR_MODULE[1]
    module=types.ModuleType('aegis_foreign_monitor_watchdog');module.__file__=str(path)
    need(module.__name__ not in sys.modules,'monitor actor module identity already occupied')
    sys.modules[module.__name__]=module
    try:
        exec(compile(raw,str(path),'exec',dont_inherit=True),module.__dict__)
        module._own_source()
    except BaseException:
        if sys.modules.get(module.__name__) is module:sys.modules.pop(module.__name__,None)
        raise
    _ACTOR_MODULE=(sha,module)
    return module


def _actor_facts(unit):
    managers=('NetworkManager.service','systemd-networkd.service')
    need(unit in ('aegis-auto-guardian-watchdog.service','aegis-auto-guardian.service',*managers),
         'unknown monitor OFD actor')
    facts=dict(line.split('=',1) for line in run('systemctl','show',unit,
        '-p','MainPID','-p','ControlPID','-p','ActiveState','-p','InvocationID','-p','ControlGroup').decode().splitlines())
    need(set(facts)=={'MainPID','ControlPID','ActiveState','InvocationID','ControlGroup'} and
         facts['ActiveState'] in (('active','activating') if unit in managers or
             unit == 'aegis-auto-guardian-watchdog.service' else ('active',)) and
         facts['ControlGroup']=='/system.slice/'+unit and
         len(facts['InvocationID'])==32,'monitor OFD actor is not active')
    need(any(int(facts[k])>1 for k in ('MainPID','ControlPID')) if unit in managers else
         int(facts['MainPID'])>1,'monitor OFD actor PID unavailable')
    return facts


def _journal_private(actor):
    journal=decode(trusted_read(actor.JOURNAL,1<<20))
    need(journal.get('boot_id')==Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
         'monitor actor journal boot changed')
    private=journal.get('private_unit')
    need(type(private) is str and actor.PRIVATE.fullmatch(private),
         'monitor actor journal private identity changed')
    return private


def _witness_denied():
    binding=Path(str(STATE)+'.client-binding')
    need(not binding.exists() and not binding.is_symlink(),
         'monitor preclaim witness has client binding')


def _borrow_context(actor, unit, facts, pidfd, transient):
    """Called only after original-OFD/PID1/source/netns authentication above.

    The guardian's DROP witness precedes the watchdog journal. That bounded
    phase may have only the trace-only witness table (one tuple of six rules,
    or the merged witness's two tuples of six rules each), never a client
    grant or an inferred private-unit candidate. Unknown OFD holders are
    still refused.
    """
    context=None
    if transient:
        context={'private_unit':None,'transient':True}
    elif os.path.lexists(actor.JOURNAL):
        journal = decode(trusted_read(actor.JOURNAL, 1 << 20))
        if (unit == 'aegis-auto-guardian-watchdog.service' and
                journal.get('phase') in ('RECOVERING_AFTER_REBOOT', 'RECOVERED') and
                journal.get('recovery_boot_id') == Path('/proc/sys/kernel/random/boot_id').read_text().strip() and
                journal.get('boot_id') != journal.get('recovery_boot_id')):
            _witness_denied()
            context = {'private_unit':None, 'transient':True, 'reboot_deny':True}
        else:
            context={'private_unit':_journal_private(actor),
                     'private_invocation':journal.get('invocation_id'),
                     'private_main_pid':journal.get('private_main_pid')}
    elif unit in ('aegis-auto-guardian.service',
                  'aegis-auto-guardian-watchdog.service'):
        _witness_denied()
        context={'private_unit':None,'witness_only':True}
    if context is not None:
        context.update(actor_pidfd=os.dup(pidfd),actor_unit=unit,actor_facts=facts)
    return context


def _same_actor_or_watchdog_ready(unit, before, after):
    return after == before or (
        unit == 'aegis-auto-guardian-watchdog.service' and
        before.get('ActiveState') == 'activating' and
        after.get('ActiveState') == 'active' and
        set(after) == set(before) and
        all(after[key] == before[key] for key in before if key != 'ActiveState') and
        int(before['MainPID']) > 1 and before['ControlPID'] == '0')


def _borrowed_actor_stable(actor, context, after, fd):
    before=context['actor_facts']
    need(actor._alive(context['actor_pidfd']),
         'monitor leased actor disappeared during snapshot')
    if after == before:return
    # READY=1 advances this exact borrowed watchdog from activating to active.
    # Its process, PID1 invocation, cgroup and original guard OFD must remain
    # unchanged; no other PID1 movement is an admitted policy snapshot.
    need(_same_actor_or_watchdog_ready(context['actor_unit'],before,after),
         'monitor leased actor disappeared during snapshot')
    actor._guard_identity(fd)
    published=decode(trusted_read(actor.JOURNAL,1<<20))
    need(published.get('boot_id') == Path('/proc/sys/kernel/random/boot_id').read_text().strip() and
         published.get('private_unit') == context.get('private_unit') and
         published.get('invocation_id') == context.get('private_invocation') and
         published.get('private_main_pid') == context.get('private_main_pid'),
         'monitor watchdog journal changed during snapshot')
    need(actor._alive(context['actor_pidfd']),
         'monitor leased actor disappeared during snapshot')


class ActorIdentityRefused(ValueError):
    def __init__(self, unit, kind):
        self.actor_kind={'aegis-auto-guardian-watchdog.service':'watchdog',
            'aegis-auto-guardian.service':'guardian','NetworkManager.service':'manager',
            'systemd-networkd.service':'manager'}[unit]
        need(kind in ('pidfd','cgroup','netns'),'unknown actor identity predicate')
        self.identity_failure=kind
        super().__init__('monitor OFD actor identity changed')


class TransitionRevoked(RuntimeError):
    """The transition wait already made the sticky restrictive response."""


def _completed_actor_after_proc_error(actor, pidfd):
    """Only a kernel-confirmed exit can excuse a disappearing /proc leaf.

    No actor FD has been borrowed at this point. A still-live actor remains
    a refusal; the caller's original flock is required before any snapshot.
    """
    if not actor._alive(pidfd):return True
    watcher=select.poll()
    watcher.register(pidfd,select.POLLIN|select.POLLHUP|select.POLLERR)
    watcher.poll(200)
    return not actor._alive(pidfd)


class LeaseUnavailable(RuntimeError):
    """No live authenticated OFD was found during the bounded PID1 walk."""


def _rotation_process_identity(coordinator, pidfd):
    actor = actor_module()
    pid = coordinator['pid']
    need(actor._pidfd_pid(pidfd) == pid and actor._alive(pidfd), 'rotation coordinator not live')
    proc = Path('/proc') / str(pid)
    need(int(proc.joinpath('stat').read_text().rsplit(')', 1)[1].split()[19]) == coordinator['birth'] and
         hashlib.sha256(proc.joinpath('cmdline').read_bytes()).hexdigest() == coordinator['argv_sha256'] and
         proc.joinpath('cgroup').read_text() == coordinator['cgroup'] and
         os.stat(proc/'ns/net').st_ino == os.stat('/proc/self/ns/net').st_ino and
         any(row.split() == ['Uid:', '0', '0', '0', '0'] for row in
             proc.joinpath('status').read_text().splitlines()), 'rotation coordinator identity changed')
    source = Path(coordinator['source'])
    need(hashlib.sha256(trusted_read(source, 4 << 20)).hexdigest() == coordinator['source_sha256'],
         'rotation coordinator retained source changed')
    with (proc/'exe').open('rb') as stream:
        digest = hashlib.sha256(); size = 0
        for block in iter(lambda: stream.read(1 << 20), b''):
            size += len(block); need(size <= 64 << 20, 'rotation interpreter size')
            digest.update(block)
    need(digest.hexdigest() == coordinator['exe_sha256'] and actor._alive(pidfd),
         'rotation coordinator interpreter changed')


def _borrow_rotation_guard():
    """Only the stopped-successor verifier's exact retained coordinator/OFD.

    The intent is produced before FD10 acquisition. It does not admit an
    arbitrary root writer, a new flock, or a private runtime process.
    """
    intent_path = STATE.parent/'auto-guard-rotation-intent.json'
    if not os.path.lexists(intent_path):
        return None
    raw = trusted_read(intent_path, 1 << 20)
    intent = decode(raw)
    need(type(intent) is dict, 'rotation intent invalid')
    coordinator = intent.get('coordinator')
    if coordinator is None:
        return None  # Historical unregistered writers remain refused.
    need(intent.get('schema') == 'aegis_auto_guard_rotation_intent_v1' and
         intent.get('boot_id') == Path('/proc/sys/kernel/random/boot_id').read_text().strip() and
         type(intent.get('successor')) is dict and
         type(intent['successor'].get('next_public_payload_root')) is str and
         Path(intent['successor']['next_public_payload_root']).is_absolute() and
         '..' not in Path(intent['successor']['next_public_payload_root']).parts and
         all(type(intent.get(k)) is int and intent[k] > 0 for k in ('guard_device','guard_inode')) and
         type(coordinator) is dict and set(coordinator) == {
             'pid','birth','argv_sha256','exe_sha256','source','source_sha256','cgroup',
             'install_device','install_inode'} and
         all(type(coordinator[k]) is int and coordinator[k] > 0 for k in
             ('pid','birth','install_device','install_inode')) and
         all(type(coordinator[k]) is str and len(coordinator[k]) == 64 and
             all(c in '0123456789abcdef' for c in coordinator[k]) for k in
             ('argv_sha256','exe_sha256','source_sha256')),
         'rotation coordinator registration invalid')
    # Once a new generation is admitted, this old registration grants nothing.
    if hashlib.sha256(trusted_read(STATE.parent/'auto-guardian-install.json', 1 << 20)).hexdigest() != intent.get('old_install_sha256'):
        return None
    expected_source = str(Path(intent['successor']['next_public_payload_root'])/
                          'scripts/lib/aegis_installer_auto_v2.py')
    need(coordinator['source'] == expected_source, 'rotation coordinator source path changed')
    actor = actor_module()
    try:
        pidfd = os.pidfd_open(coordinator['pid'], 0)
    except ProcessLookupError:
        return None
    borrowed = install = None
    try:
        if not actor._alive(pidfd):
            return None
        _rotation_process_identity(coordinator, pidfd)
        lib = _LIBC
        getfd = _pidfd_getfd(lib)
        need(getfd is not None, 'rotation pidfd_getfd unavailable')
        install = getfd(pidfd, 9, 0)
        if install < 0:
            install = None
            return None
        info = os.fstat(install)
        named = INSTALL_LOCK.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and
             stat.S_IMODE(info.st_mode) == 0o600 and
             (info.st_dev,info.st_ino) == (named.st_dev,named.st_ino) ==
             (coordinator['install_device'],coordinator['install_inode']) and
             actor._exclusive_flock_fdinfo(Path(f'/proc/self/fdinfo/{install}').read_text(), info),
             'rotation install OFD changed')
        borrowed = getfd(pidfd, 10, 0)
        if borrowed < 0:
            borrowed = None
            return None
        try:
            actor._guard_identity(borrowed)
        except (OSError, actor.Refused):
            return None  # The registered coordinator has not acquired FD10.
        need((os.fstat(borrowed).st_dev,os.fstat(borrowed).st_ino) ==
             (intent['guard_device'],intent['guard_inode']), 'rotation guard inode changed')
        _rotation_process_identity(coordinator, pidfd)
        context = {'private_unit':None, 'transient':True, 'rotation':True,
                   'actor_pidfd':os.dup(pidfd), 'coordinator':coordinator,
                   'rotation_intent_sha256':hashlib.sha256(raw).hexdigest()}
        result = borrowed; borrowed = None
        return result, context
    finally:
        for fd in (borrowed, install, pidfd):
            if fd is not None: os.close(fd)


def borrow_actor_guard():
    """Duplicate the original locked OFD; never unlock/reacquire a live lease.

    pidfd_getfd is authenticated against PID1 MainPID, PIDFD, root cgroup/netns,
    source-pinned actor and the exact kernel FLOCK inode. A retained duplicate
    stays usable for emergency block if the original actor dies.
    """
    rotation = _borrow_rotation_guard()
    if rotation is not None:
        return rotation
    actor=actor_module();lib=_LIBC
    getfd=_pidfd_getfd(lib)
    need(getfd is not None,'monitor pidfd_getfd unavailable')
    manager=state()[1]['manager']
    need(manager in ('NetworkManager.service','systemd-networkd.service'),'monitor manager identity')
    for unit in ('aegis-auto-guardian-watchdog.service','aegis-auto-guardian.service',manager):
        try:before=_actor_facts(unit)
        except (OSError,ValueError,subprocess.SubprocessError):continue
        transient=unit==manager
        pid=int(before['ControlPID'] if transient else before['MainPID'])
        if pid<=1:continue
        try:
            pidfd=os.pidfd_open(pid,0)
        except ProcessLookupError:
            # A completed ControlPID/MainPID can disappear after PID1's facts
            # were read. No descriptor or authority has been borrowed yet.
            # Continue the same bounded actor walk; if none remains, the
            # caller must acquire the original flock exclusively or refuse.
            # Permission/resource errors still propagate, and a live unknown
            # writer can never become an unlocked policy assessment.
            continue
        if transient:
            try:
                argv=Path(f'/proc/{pid}/cmdline').read_bytes().rstrip(b'\0').split(b'\0')
                status=Path(f'/proc/{pid}/status').read_text()
                root_uid=any(line.split()==['Uid:','0','0','0','0'] for line in status.splitlines())
            except OSError:
                os.close(pidfd);continue
            # Both installed manager units use these exact source-pinned
            # ControlPID hooks. Networkd's ready hook holds FD9 while waiting
            # for its genuine lease and publishing the pinned DHCP policy.
            actions = (b'bind-manager', b'manager-ready')
            commands = [[shell, HELPER.encode(), action] for shell in
                        (b'/bin/bash', b'/usr/bin/bash') for action in actions]
            if not root_uid or argv not in commands:
                os.close(pidfd);continue
        try:
            # PID1 may publish a helper which finishes after pidfd_open but
            # before proc/cgroup/netns reads. No descriptor or authority has
            # been borrowed yet. Only a kernel-proven exit skips this actor;
            # a live identity/namespace mismatch remains an immediate refusal.
            try:
                if not actor._alive(pidfd):continue
                if actor._pidfd_pid(pidfd)!=pid or not actor._alive(pidfd):
                    raise ActorIdentityRefused(unit,'pidfd')
                if Path(f'/proc/{pid}/cgroup').read_text()!='0::/system.slice/'+unit+'\n':
                    raise ActorIdentityRefused(unit,'cgroup')
                if os.stat(f'/proc/{pid}/ns/net').st_ino!=os.stat('/proc/self/ns/net').st_ino:
                    raise ActorIdentityRefused(unit,'netns')
                descriptors=list(Path(f'/proc/{pid}/fd').iterdir())
                need(len(descriptors)<=4096,'monitor actor FD bound')
            except OSError:
                if _completed_actor_after_proc_error(actor,pidfd):continue
                raise
            except (ValueError,actor.Refused):
                if not actor._alive(pidfd):continue
                raise
            for path in descriptors:
                if not path.name.isdecimal():continue
                try:
                    if path.stat().st_ino!=LOCK.stat().st_ino or path.stat().st_dev!=LOCK.stat().st_dev:continue
                except (FileNotFoundError,ProcessLookupError):continue
                fd=getfd(ctypes.c_int(pidfd),ctypes.c_int(int(path.name)),ctypes.c_uint(0))
                if fd<0:continue
                try:
                    actor._guard_identity(fd)
                    need(actor._alive(pidfd) and _same_actor_or_watchdog_ready(
                         unit,before,_actor_facts(unit)),'monitor OFD actor changed')
                    context=_borrow_context(actor,unit,before,pidfd,transient)
                    if context is None:
                        # A watchdog without an authenticated current journal
                        # has no stable private or reboot-deny witness. Never
                        # lend its OFD as an untracked monitor-owned lock.
                        os.close(fd)
                        continue
                    return fd,context
                except (OSError,ValueError,actor.Refused):os.close(fd)
        finally:os.close(pidfd)
    raise LeaseUnavailable('monitor original guard OFD unavailable')


def _assessment_identity(fd):
    held=os.fstat(fd);named=ASSESSMENT_LOCK.lstat()
    need(stat.S_ISREG(held.st_mode) and held.st_uid==held.st_gid==0 and
         held.st_nlink==1 and stat.S_IMODE(held.st_mode)==0o600 and
         held.st_size==0 and (held.st_dev,held.st_ino)==(named.st_dev,named.st_ino),
         'assessment lock changed')
    return held


def _assessment_holder_substance(row):
    # row[0] is the kernel seq_file position. Inserting or removing any other
    # lock earlier in /proc/locks renumbers it. The holder is the rest.
    return tuple(row[1:])


def _read_assessment_holder_rows(identity):
    raw=Path('/proc/locks').read_bytes()
    need(len(raw)<=1<<20,'assessment lock owner list bound')
    # A short read can tear the last line. Require a trailing newline so a
    # partial snapshot is not treated as a holder list.
    if raw and not raw.endswith(b'\n'):return None
    try:text=raw.decode('ascii')
    except UnicodeDecodeError:return None
    held=[]
    for line in text.splitlines():
        row=line.split()
        if len(row)!=8 or row[1:4]!=['FLOCK','ADVISORY','WRITE']:continue
        parts=row[5].split(':')
        if len(parts)!=3:continue
        try:key=(os.makedev(int(parts[0],16),int(parts[1],16)),int(parts[2]))
        except ValueError:continue
        if key==(identity.st_dev,identity.st_ino):held.append(row)
    return held


def _assessment_holder_rows(identity):
    """Stable FLOCK rows for this inode.

    Two consecutive parses must agree. The seq_file position is not identity,
    and a walk can repeat one WRITE row while other locks change; that repeat
    is one holder. A different PID or range stays a second row. Returned rows
    use a fixed presentation ordinal. PID, type, range and inode stay exact.
    """
    previous=None
    for _ in range(8):
        current=_read_assessment_holder_rows(identity)
        if current is None:continue
        substance=tuple(sorted(set(
            _assessment_holder_substance(row) for row in current)))
        if previous==substance:
            return [['1:',*row] for row in substance]
        previous=substance
    need(False,'assessment lock owner list changed')


def _authenticated_gateway_transaction_holder(identity, rows, deadline):
    """Classify only the installed B-14 PID1 actor's short held transaction.

    This grants a wait, never a snapshot.  On release the monitor must acquire
    the sidecar itself and rederive both complete policy snapshots.
    """
    if not rows:return False
    need(len(rows)==1 and rows[0][6:]==['0','EOF'],
         'gateway assessment holder count or range changed')
    try:pid=int(rows[0][4])
    except ValueError:return False
    if pid<=1:return False
    proc=Path('/proc')/str(pid)
    try:cgroup=(proc/'cgroup').read_text()
    except (FileNotFoundError,ProcessLookupError):return False
    authority='aegis-auto-gateway-authority.service'
    apply_unit='aegis-auto-gateway-apply.service'
    optout_unit='aegis-auto-gateway-optout.service'
    if cgroup=='0::/system.slice/'+authority+'\n':unit=authority
    elif cgroup=='0::/system.slice/'+apply_unit+'\n':unit=apply_unit
    elif cgroup=='0::/system.slice/'+optout_unit+'\n':unit=optout_unit
    else:return False
    import aegis_gateway_policy_verify as gateway_verify
    gateway=gateway_verify.gateway
    state=gateway.STATE
    journal_path=state.with_suffix('.transaction.json')
    need(time.monotonic()<deadline,'gateway assessment wait elapsed')
    # The journal pins every controller source (~5.7 KB); same 64 KiB bound
    # as the controller's own stale-journal retirement.
    try:journal=decode(trusted_read(journal_path,65536))
    except FileNotFoundError:
        if not _assessment_holder_rows(identity):return False
        raise
    need(type(journal) is dict and set(journal)=={
         'schema','boot_id','pid','start','invocation_id','controller_sha256',
         'unit_sha256','state_path','action','config_path','source_hashes',
         'generations'} and
         journal['schema']=='aegis_b14_transaction_v1' and
         journal['action'] in ('serve','close','apply','opt-out') and
         (unit==apply_unit)==(journal['action']=='apply') and
         (unit==optout_unit)==(journal['action']=='opt-out') and
         journal['pid']==pid and journal['state_path']==str(state) and
         journal['boot_id']==Path('/proc/sys/kernel/random/boot_id').read_text().strip() and
         type(journal['start']) is int and journal['start']>0 and
         type(journal['invocation_id']) is str and
         re.fullmatch('[0-9a-f]{32}',journal['invocation_id']),
         'gateway protected transaction journal changed')
    source=Path('/usr/local/lib/aegis/helpers/lib/aegis_gateway_control.py')
    unit_path=Path('/etc/systemd/system')/unit
    need(hashlib.sha256(trusted_read(source,1<<20)).hexdigest()==
         journal['controller_sha256'] and
         hashlib.sha256(trusted_read(unit_path,65536)).hexdigest()==
         journal['unit_sha256'], 'gateway transaction source bytes changed')
    config_path=journal.get('config_path')
    need(type(config_path) is str and Path(config_path).is_absolute() and
         (journal['action']!='apply' or config_path==str(gateway.CONFIG_PATH)),
         'gateway transaction config path changed')
    parsed=gateway.config(Path(config_path))
    parsed['config_path']=config_path
    source_current=gateway.source_hashes(parsed)
    closing_holder=False
    if journal['action']=='opt-out':
        try:closing_state=decode(trusted_read(state,65536))
        except (OSError,ValueError):closing_state=None
        if type(closing_state) is dict and closing_state.get('status')=='closing_units':
            try:
                gateway.closing_transition_snapshot(closing_state)
                phase=closing_state['closing']['phase']
                closing_holder=(journal['source_hashes']==
                                gateway.closing_before_source_manifest(closing_state,phase) and
                                source_current==gateway.source_hashes(closing_state))
            except (OSError,ValueError,gateway.Refused):
                closing_holder=False
    need(type(journal['source_hashes']) is dict and
         (journal['source_hashes']==source_current or closing_holder) and
         type(journal['generations']) is dict and
         set(journal['generations'])=={entry['interface'] for entry in parsed['lan']} and
         all(gateway.generation(name)==record for name,record in
             journal['generations'].items()),
         'gateway source or interface transaction generation changed')
    need(time.monotonic()<deadline,'gateway closing holder wait elapsed')
    try:pidfd=os.pidfd_open(pid,0)
    except ProcessLookupError:
        if not _assessment_holder_rows(identity):return False
        raise
    try:
        def live():
            raw=(proc/'stat').read_text()
            start=int(raw[raw.rfind(')')+2:].split()[19])
            return start==journal['start'] and actor_module()._alive(pidfd)
        if not live() and not _assessment_holder_rows(identity):return False
        need(live(),'gateway holder died or PID generation changed')
        cmdline=(proc/'cmdline').read_bytes()
        expected=(b'/usr/bin/python3\0-I\0-B\0'+str(source).encode()+
                  b'\0'+journal['action'].encode()+b'\0')
        if journal['action']=='apply':
            expected+=b'--config\0'+str(gateway.CONFIG_PATH).encode()+b'\0'
        need(cmdline==expected and os.path.samefile(proc/'exe','/usr/bin/python3') and
             os.stat(proc/'ns/net').st_ino==os.stat('/proc/self/ns/net').st_ino and
             any(line.split()==['Uid:','0','0','0','0'] for line in
                 (proc/'status').read_text().splitlines()),
             'gateway holder executable, namespace or UID changed')
        facts=dict(line.split('=',1) for line in run('systemctl','show',unit,
             '-p','MainPID','-p','ControlPID','-p','ActiveState',
             '-p','InvocationID','-p','ControlGroup').decode().splitlines())
        # serve: Type=simple MainPID. apply/opt-out: Type=oneshot ExecStart,
        # which PID1 also reports as MainPID (ControlPID 0) while activating.
        # close: the authority's ExecStartPre/ExecStopPost control process.
        if journal['action']=='serve':
            expected_role=(facts.get('MainPID')==str(pid) and facts.get('ControlPID')=='0' and
                           facts.get('ActiveState')=='active')
        elif journal['action'] in ('apply','opt-out'):
            expected_role=(facts.get('MainPID')==str(pid) and facts.get('ControlPID')=='0' and
                           facts.get('ActiveState')=='activating')
        else:
            expected_role=(facts.get('ControlPID')==str(pid) and
                           facts.get('ActiveState') in ('activating','deactivating'))
        current_rows=_assessment_holder_rows(identity)
        if not current_rows:return False
        need(set(facts)=={'MainPID','ControlPID','ActiveState','InvocationID','ControlGroup'} and
             expected_role and facts['InvocationID']==journal['invocation_id'] and
             facts['ControlGroup']=='/system.slice/'+unit and
             live() and current_rows==rows and
             time.monotonic()<deadline,
             'gateway PID1 holder or sidecar generation changed')
        return True
    finally:os.close(pidfd)


def _isolated_deny_policy_sha(deadline):
    # The monitor imports foreign_policy before its guardian actor is loaded.
    # Run the installed guardian's existing read-only verifier in a fresh
    # interpreter so its verified_module cache owns every dependency identity.
    remaining=deadline-time.monotonic()
    need(remaining>0,'assessment wait elapsed')
    command=('/usr/bin/python3','-I','-B',
             '/usr/local/lib/aegis/helpers/lib/aegis_auto_guardian.py',
             'read-guard-policy')
    result=subprocess.run(command,capture_output=True,check=False,
                          timeout=min(10.0,remaining),
                          env={'PATH':'/usr/sbin:/usr/bin','LANG':'C','LC_ALL':'C'})
    need(result.returncode==0 and 0<len(result.stdout)<=4096 and
         len(result.stderr)<=4096 and time.monotonic()<deadline,
         'assessment isolated deny readback refused')
    reply=decode(result.stdout)
    need(type(reply) is dict and set(reply)==
         {'state_sha256','policy_sha256','manager_binding_sha256'} and
         all(type(reply[key]) is str and
             re.fullmatch('[0-9a-f]{64}',reply[key]) for key in
             ('state_sha256','policy_sha256')) and
         (reply['manager_binding_sha256'] is None or
          (type(reply['manager_binding_sha256']) is str and
           re.fullmatch('[0-9a-f]{64}',reply['manager_binding_sha256']))),
         'assessment isolated deny reply invalid')
    return reply['state_sha256'],reply['policy_sha256']


def _authenticated_stopped_retirement_holder(identity, deadline):
    """An exact PID1 actor may serialize a protected receipt/nft transition.

    An active guardian with a staged FullTun main binding may hold the sidecar
    while publishing the late numeric grant. This authenticates waiting only;
    the caller still acquires its own lock and performs a full fresh assessment.
    """
    need(time.monotonic()<deadline,'assessment wait elapsed')
    rows=_assessment_holder_rows(identity)
    if not rows:return False  # holder released during the identity walk
    if _authenticated_gateway_transaction_holder(identity,rows,deadline):
        return True
    actor=actor_module()
    installation=decode(trusted_read(STATE.parent/'auto-guardian-install.json',1<<20))
    need(len(rows)==1 and rows[0][6:]==['0','EOF'],
         'unknown assessment lock holder')
    for unit,path,key,unit_path,unit_key in (
        ('aegis-auto-guardian.service',
         Path('/usr/local/lib/aegis/helpers/lib/aegis_auto_guardian.py'),'guardian_sha256',
         Path('/etc/systemd/system/aegis-auto-guardian.service'),'guardian_unit_sha256'),
        ('aegis-auto-guardian-watchdog.service',
         Path('/usr/local/lib/aegis/helpers/lib/aegis_auto_guardian_watchdog.py'),'watchdog_sha256',
         Path('/etc/systemd/system/aegis-auto-guardian-watchdog.service'),'watchdog_unit_sha256')):
        try:facts=_actor_facts(unit)
        except (OSError,ValueError,subprocess.SubprocessError):
            if not _assessment_holder_rows(identity):return False
            continue
        try:pid=int(facts['MainPID'])
        except (KeyError,TypeError,ValueError):
            if not _assessment_holder_rows(identity):return False
            raise
        if rows[0][4]!=str(pid):continue
        try:pidfd=os.pidfd_open(pid,0)
        except ProcessLookupError:
            if not _assessment_holder_rows(identity):return False
            raise
        try:
            need(hashlib.sha256(trusted_read(path,1<<20)).hexdigest()==installation[key] and
                 hashlib.sha256(trusted_read(unit_path,1<<16)).hexdigest()==installation[unit_key],
                 'assessment holder actor changed')
            try:
                alive_before=actor._alive(pidfd)
                cmdline=Path(f'/proc/{pid}/cmdline').read_bytes()
                cgroup=Path(f'/proc/{pid}/cgroup').read_text()
                netns=os.stat(f'/proc/{pid}/ns/net').st_ino
                local_netns=os.stat('/proc/self/ns/net').st_ino
                same_exe=os.path.samefile(f'/proc/{pid}/exe','/usr/bin/python3')
                status=Path(f'/proc/{pid}/status').read_text()
                fresh_facts=_actor_facts(unit)
                alive_after=actor._alive(pidfd)
            except (OSError,ValueError,subprocess.SubprocessError):
                if not _assessment_holder_rows(identity):return False
                raise
            if not (alive_before and alive_after) and not _assessment_holder_rows(identity):
                return False  # dead pidfd, independently reacquire the unheld lock
            need(alive_before and
                 cmdline==(b'/usr/bin/python3\0-I\0-B\0'+str(path).encode()+b'\0serve\0') and
                 cgroup=='0::/system.slice/'+unit+'\n' and
                 netns==local_netns and same_exe and
                 any(line.split()==['Uid:','0','0','0','0'] for line in status.splitlines()) and
                 fresh_facts==facts and alive_after,
                 'assessment holder actor changed')
            current_rows=_assessment_holder_rows(identity)
            if not current_rows:return False  # release is not borrowed authority
            need(current_rows==rows,'assessment holder actor changed')
            boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            intent_path=actor.STOP_INTENT
            intent=None
            if intent_path.exists():intent=decode(trusted_read(intent_path,4096))
            if unit=='aegis-auto-guardian.service' and intent is None:
                # CAPTURE_READY writes its protected receipt before replacing
                # the kernel table and sealing the result. Never inspect that
                # half-state. Only the installed guardian, with the original
                # sidecar flock and an active staged FullTun main generation,
                # can make a monitor wait for the complete transaction.
                main=decode(trusted_read(STATE.parent/'device-guard.conf.main-binding',4096))
                journal=decode(trusted_read(actor.JOURNAL,1<<20))
                need(type(main) is dict and set(main)==
                     {'schema','boot_id','netns_ino','private_unit',
                      'worker_sha256','stage_dev','stage_ino'} and
                     main['schema']=='aegis_device_guard_main_binding_v1' and
                     main['boot_id']==boot and
                     type(main['netns_ino']) is int and
                     main['netns_ino']==os.stat('/proc/self/ns/net').st_ino and
                     type(main['private_unit']) is str and
                     actor.PRIVATE.fullmatch(main['private_unit']) and
                     type(main['worker_sha256']) is str and
                     re.fullmatch('[0-9a-f]{64}',main['worker_sha256']) and
                     type(main['stage_dev']) is int and main['stage_dev']>0 and
                     type(main['stage_ino']) is int and main['stage_ino']>0 and
                     journal.get('schema')=='aegis_auto_watchdog_pending_v1' and
                     journal.get('boot_id')==boot and
                     journal.get('phase')=='LATCHED' and
                     (journal.get('stage_dev'),journal.get('stage_ino'))==
                     (main['stage_dev'],main['stage_ino']) and
                     journal.get('private_unit')==main['private_unit'] and
                     state()[1]['armed']=='1',
                     'assessment active guardian generation changed')
                props=dict(line.split('=',1) for line in run(
                    'systemctl','show',main['private_unit'],
                    '-p','ActiveState','-p','SubState','-p','MainPID',
                    '-p','ControlPID','-p','InvocationID').decode().splitlines())
                need(set(props)=={'ActiveState','SubState','MainPID',
                                  'ControlPID','InvocationID'} and
                     props['ActiveState']=='active' and
                     props['SubState']=='running' and
                     props['MainPID'].isdecimal() and
                     int(props['MainPID'])>1 and
                     props['ControlPID']=='0' and
                     re.fullmatch('[0-9a-f]{32}',props['InvocationID']) and
                     props['InvocationID']==journal.get('invocation_id'),
                     'assessment active guardian private unit changed')
                final_rows=_assessment_holder_rows(identity)
                if not final_rows:
                    # The authenticated capture transaction may finish while
                    # PID1 is read. Release grants no borrowed authority: the
                    # caller must obtain its own lock and assess afresh.
                    return False
                need(final_rows==rows and _actor_facts(unit)==facts and
                     actor._alive(pidfd) and time.monotonic()<deadline,
                     'assessment active guardian holder changed')
                return True
            if (unit=='aegis-auto-guardian.service' and type(intent) is dict and
                    intent.get('phase')=='pending_deny'):
                # Typed Stop (STOP_BEGIN/STOP_CLEAN): the guard block helper
                # revokes the capture and client receipts before its kernel
                # deny batch. A snapshot between the two sees a numeric TUN
                # grant without its receipt; the guardian therefore holds the
                # sidecar for that helper only. Never inspect that half-state:
                # wait only for the installed guardian whose durable current
                # Stop intent names the still deactivating private invocation
                # with a live PID1 Stop hook. Waiting grants nothing; the
                # caller still takes its own lock and assesses in full.
                need(set(intent)=={'schema','boot_id','service','invocation_id','phase'} and
                     intent['schema']=='aegis_auto_stop_intent_v1' and
                     intent['boot_id']==boot and
                     type(intent['service']) is str and
                     actor.PRIVATE.fullmatch(intent['service']) and
                     type(intent['invocation_id']) is str and
                     re.fullmatch('[0-9a-f]{32}',intent['invocation_id']) and
                     state()[1]['armed']=='1',
                     'assessment guardian Stop intent changed')
                props=dict(line.split('=',1) for line in run(
                    'systemctl','show',intent['service'],
                    '-p','ActiveState','-p','SubState','-p','MainPID',
                    '-p','ControlPID','-p','InvocationID').decode().splitlines())
                need(set(props)=={'ActiveState','SubState','MainPID',
                                  'ControlPID','InvocationID'} and
                     props['ActiveState']=='deactivating' and
                     props['SubState'] in ('stop','stop-post') and
                     props['ControlPID'].isdecimal() and
                     int(props['ControlPID'])>1 and
                     props['InvocationID']==intent['invocation_id'],
                     'assessment guardian Stop private unit changed')
                final_rows=_assessment_holder_rows(identity)
                if not final_rows:return False  # caller must take its own flock
                need(final_rows==rows and _actor_facts(unit)==facts and
                     actor._alive(pidfd) and time.monotonic()<deadline,
                     'assessment guardian Stop holder changed')
                # The helper is bounded (6 s). Re-poll only the kernel lock
                # row meanwhile, so a one-vCPU host spends its time on the
                # Stop itself; any change returns to the caller's flock and
                # a fresh complete holder proof.
                until=min(deadline,time.monotonic()+ASSESSMENT_STOP_HOLDER_SLICE)
                while time.monotonic()<until:
                    if _assessment_holder_rows(identity)!=rows:return False
                    time.sleep(min(0.01,max(0,until-time.monotonic())))
                return True
            if unit=='aegis-auto-guardian.service':
                need(type(intent) is dict and
                     set(intent)=={'schema','boot_id','service','invocation_id','phase'} and
                     intent['schema']=='aegis_auto_stop_intent_v1' and
                     intent['boot_id']==boot and intent['phase']=='deny_proven' and
                     type(intent['invocation_id']) is str and
                     re.fullmatch('[0-9a-f]{32}',intent['invocation_id']),
                     'assessment guardian has no stopped deny')
                private=intent['service']
                expected_invocation=intent['invocation_id']
            else:
                journal=decode(trusted_read(actor.JOURNAL,1<<20))
                need(type(journal) is dict and
                     journal.get('schema')=='aegis_auto_watchdog_pending_v1' and
                     type(journal.get('private_unit')) is str and
                     actor.PRIVATE.fullmatch(journal['private_unit']) and
                     journal.get('phase') in
                     ('RECOVERING','RECOVERING_NO_OFD','RECOVERING_AFTER_REBOOT') and
                     type(journal.get('stage_dev')) is int and
                     type(journal.get('stage_ino')) is int,
                     'assessment watchdog recovery journal changed')
                if journal['phase']=='RECOVERING_AFTER_REBOOT':
                    need(journal.get('recovery_boot_id')==boot and
                         journal.get('boot_id')!=boot,
                         'assessment watchdog recovery boot changed')
                else:
                    need(journal.get('boot_id')==boot,
                         'assessment watchdog recovery boot changed')
                private=journal['private_unit']
                expected_invocation=journal.get('invocation_id')
                if intent is not None:
                    need(type(intent) is dict and
                         intent.get('schema')=='aegis_auto_stop_intent_v1' and
                         intent.get('service')==private and
                         ((intent.get('phase')=='deny_proven' and
                           intent.get('boot_id')==boot and
                           type(intent.get('invocation_id')) is str and
                           re.fullmatch('[0-9a-f]{32}',intent['invocation_id'])) or
                          (journal['phase']=='RECOVERING_AFTER_REBOOT' and
                           intent.get('phase') in ('pending_deny','deny_proven') and
                           intent.get('boot_id')==journal['boot_id'] and
                           intent.get('invocation_id')==journal.get('invocation_id'))),
                         'assessment watchdog Stop intent changed')
                    if intent.get('boot_id')==boot:
                        expected_invocation=intent['invocation_id']
            need(type(private) is str and actor.PRIVATE.fullmatch(private),
                 'assessment holder private unit changed')
            props=dict(line.split('=',1) for line in run('systemctl','show',private,
                 '-p','ActiveState','-p','MainPID','-p','ControlPID','-p','InvocationID').decode().splitlines())
            need(set(props)=={'ActiveState','MainPID','ControlPID','InvocationID'} and
                 props['ActiveState'] in ('inactive','failed') and
                 props['MainPID']==props['ControlPID']=='0' and
                 props['InvocationID'] in ('',expected_invocation),
                 'assessment holder private unit still live')
            _witness_denied()
            protected_policy=decode(trusted_read(
                STATE.parent/'auto-guardian-policy.json',4096))
            need(type(protected_policy) is dict and
                 protected_policy.get('schema')=='aegis_auto_guardian_policy_v1' and
                 _isolated_deny_policy_sha(deadline)==(
                     protected_policy.get('state_sha256'),
                     protected_policy.get('policy_sha256')),
                 'assessment holder deny policy changed')
            try:
                post_facts=_actor_facts(unit)
                post_alive=actor._alive(pidfd)
            except (OSError,ValueError,subprocess.SubprocessError):
                if not _assessment_holder_rows(identity):return False
                raise
            if not post_alive and not _assessment_holder_rows(identity):
                return False  # dead pidfd, independently reacquire the unheld lock
            need(post_facts==facts and post_alive,
                 'assessment holder changed during deny')
            need(time.monotonic()<deadline,'assessment wait elapsed')
            current_rows=_assessment_holder_rows(identity)
            if not current_rows:return False  # caller must take its own flock
            need(current_rows==rows,'assessment holder changed during deny')
            return True
        finally:os.close(pidfd)
    if not _assessment_holder_rows(identity):return False
    need(False,'unknown assessment lock holder')


def _acquire_assessment_reservation():
    fd=os.open(ASSESSMENT_LOCK,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        identity=_assessment_identity(fd)
        deadline=time.monotonic()+ASSESSMENT_STOP_WAIT
        while True:
            need(time.monotonic()<deadline,'assessment wait elapsed')
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                _assessment_identity(fd)
                need(actor_module()._exclusive_flock_fdinfo(
                     Path(f'/proc/self/fdinfo/{fd}').read_text(),identity),
                     'assessment lock not held')
                return fd
            except BlockingIOError:
                if not _authenticated_stopped_retirement_holder(identity,deadline):
                    continue  # owner released during exact identity proof
                need(time.monotonic()<deadline,'assessment wait elapsed')
                time.sleep(min(0.01,max(0,deadline-time.monotonic())))
    except BaseException:
        os.close(fd)
        raise


def _ordinary_v1_without_auto_lease():
    raw=trusted_read(STATE,16384)
    lines=[line.partition(b'=') for line in raw.splitlines()]
    schemas=[value for key,sep,value in lines if sep and key==b'schema']
    need(len(schemas)==1,'monitor guard schema changed')
    if schemas[0]!=b'aegis_device_guard_v1':return False
    import aegis_auto_guard_policy as policy
    policy._legacy_state(raw)
    need(not any(os.path.lexists(path) for path in (
        STATE.parent/'auto-guardian-install.json',
        STATE.parent/'auto-guardian-policy.json',
        STATE.parent/'device-guard.conf.auto-lease-split',
        STATE.parent/'auto-stop-intent.json')),
        'v1 state overlaps an AUTO lease')
    return True


AUTO_LEASE_RECORDS = ('auto-guardian-install.json', 'auto-guardian-policy.json',
                      'device-guard.conf.auto-lease-split', 'auto-stop-intent.json',
                      'auto-stage-owner.json', 'auto-guard-rotation-intent.json')


def _ordinary_without_auto_lease():
    """Guard roles whose lock writers are the installed guard hooks only.

    v1 keeps its historical rule. The explicit device role (`install.sh client
    ... --device-id ... --profile full-wide-tun`) commits a v2 guard without
    any AUTO guardian, lease or Stop record; its writers are the client,
    egress-guard, manager and DHCP-refresh hooks. Any AUTO record keeps the
    AUTO path (whose missing install record still refuses). Assessment and
    revocation are identical for both roles; only lock admission differs.
    """
    try:
        if _ordinary_v1_without_auto_lease():
            return True
        raw=trusted_read(STATE,16384)
    except FileNotFoundError:
        # An absent guard state is never an ordinary role: the AUTO path decides, and its own lease and
        # install records still refuse. Every other read failure still raises to the fail-closed caller.
        return False
    lines=[line.partition(b'=') for line in raw.splitlines()]
    schemas=[value for key,sep,value in lines if sep and key==b'schema']
    need(len(schemas)==1,'monitor guard schema changed')
    if schemas[0]!=b'aegis_device_guard_v2':return False
    if any(os.path.lexists(STATE.parent/name) for name in AUTO_LEASE_RECORDS
           if name != 'device-guard.conf.auto-lease-split'):
        return False
    split=STATE.parent/'device-guard.conf.auto-lease-split'
    if os.path.lexists(split):
        # The guard's own explicit recovery writes exactly this marker; any
        # other content keeps the AUTO path.
        try:
            if trusted_read(split,64)!=GUARD_RECOVERY_MARKER:return False
        except (OSError,ValueError):return False
    if any(STATE.parent.glob('auto-guardian-install-passive-*.json')):
        return False
    # Only a complete reviewed v2 state names the device role; anything else
    # stays on the AUTO path, whose missing install record still refuses.
    import aegis_auto_guard_policy as policy
    try:fields=policy.parse_state(raw)
    except policy.PolicyRefused:return False
    return fields['manager'] in ('NetworkManager.service','systemd-networkd.service')


def _ordinary_writers():
    writers=[('aegis-client.service',('bind','capture-bind-legacy','block'),('ControlPID',)),
             ('aegis-device-egress-guard.service',('block',),('ControlPID','MainPID')),
             # Activation failure refreshes deny after this monitor is running. A retry also re-runs
             # preflight and NetworkManager policy preparation while this monitor is already up. The
             # installer must not hold the lock itself; PID1's oneshot does.
             ('aegis-device-guard-block.service',('block','preflight','prepare-nm-policy'),('MainPID','ControlPID'))]
    raw=trusted_read(STATE,16384)
    if b'schema=aegis_device_guard_v2' in raw.splitlines():
        manager=state()[1]['manager']
        need(manager in ('NetworkManager.service','systemd-networkd.service'),
             'device role manager identity')
        # Installed ControlPID hooks (ExecStartPre bind-manager, ExecStartPost
        # manager-ready) and the DHCP-refresh oneshot take FD9 for the v2 role.
        writers.append((manager,('bind-manager','manager-ready'),('ControlPID',)))
        writers.append(('aegis-device-dhcp-refresh.service',('refresh-manager-lease-service',),
                        ('MainPID','ControlPID')))
        # The explicit device role's IPv4 capture: its persistent oneshot holds
        # the guard lock for the whole apply/teardown transaction.
        writers.append(('aegis-wide-tun-firewall.service',('apply','teardown'),
                        ('MainPID','ControlPID'),CAPTURE_HELPER))
    return writers


def _ordinary_v1_writer_alive():
    for writer in _ordinary_writers():
        unit,actions,pid_keys=writer[:3]
        helper=writer[3] if len(writer)>3 else HELPER
        for pid_key in pid_keys:
            try:
                raw=run('systemctl','show',unit,'-p',pid_key,'-p','ControlGroup',
                        '-p','ActiveState')
                facts=dict(line.split('=',1) for line in raw.decode('ascii').splitlines())
                pid=int(facts[pid_key])
                # Type=notify publishes ActiveState=active before ExecStartPost.
                # capture-bind-legacy and manager-ready hold this lock as the
                # unit ControlPID in that window. The main process is not a writer.
                states=('activating','deactivating')
                if pid_key=='ControlPID':
                    states+=('active',)
                if (pid<=1 or facts['ControlGroup']!='/system.slice/'+unit or
                        facts['ActiveState'] not in states):
                    continue
                proc=PROC/str(pid)
                argv=proc.joinpath('cmdline').read_bytes().rstrip(b'\0').split(b'\0')
                expected=[[shell,helper.encode(),action.encode()]
                          for shell in (b'/bin/bash',b'/usr/bin/bash')
                          for action in actions]
                if (argv in expected and
                        proc.joinpath('cgroup').read_text()=='0::/system.slice/'+unit+'\n' and
                        proc.joinpath('ns/net').stat().st_ino==(PROC/'1'/'ns'/'net').stat().st_ino and
                        any(line.split()==['Uid:','0','0','0','0'] for line in
                            proc.joinpath('status').read_text().splitlines())):
                    return True
            except (OSError,ValueError,KeyError,UnicodeError,subprocess.SubprocessError):
                continue
    return False


def _wait_native_removal_writer(fd):
    from aegis_initrd_policy import wait_removal_writer
    return wait_removal_writer(fd)


def _wait_ordinary_v1_writer(fd, original):
    # manager-ready may hold FD9 for its 45 s lease wait plus the pin publication.
    deadline=time.monotonic()+(40 if _ordinary_v1_without_auto_lease() else 100)
    def admitted():
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return False
        named=LOCK.lstat();held=os.fstat(fd)
        need((held.st_dev,held.st_ino)==(named.st_dev,named.st_ino)==
             (original.st_dev,original.st_ino) and
             stat.S_ISREG(named.st_mode) and named.st_uid==0 and
             named.st_nlink==1 and stat.S_IMODE(named.st_mode)==0o600,
             'v1 guard lock changed after writer exit')
        return True
    while not admitted():
        need(time.monotonic()<deadline,'unrecognized or timed-out v1 guard writer')
        if not _ordinary_v1_writer_alive():
            # A writer can release FD9 between the failed flock and this read
            # (bind-manager exits before manager-ready starts). Observe the lock
            # once more: free is admitted; still held needs a writer now.
            if admitted():return
            need(_ordinary_v1_writer_alive(),'unrecognized or timed-out v1 guard writer')
        time.sleep(0.02)


def _transition_facts():
    """Read only the installed oneshot's exact PID1 identity and completion."""
    wanted={'LoadState','ActiveState','SubState','Type','Result','MainPID',
            'ControlPID','InvocationID','ControlGroup','FragmentPath','DropInPaths'}
    rows=run('systemctl','show',TRANSITION_UNIT,*(item for key in sorted(wanted)
        for item in ('-p',key))).decode('ascii').splitlines()
    facts=dict(line.split('=',1) for line in rows)
    completed=(facts.get('ActiveState')=='active' and
               facts.get('SubState')=='exited' and
               facts.get('MainPID')=='0' and facts.get('ControlPID')=='0' and
               facts.get('Result')=='success')
    need(len(rows)==len(wanted) and set(facts)==wanted and
         facts['LoadState']=='loaded' and facts['Type']=='oneshot' and
         (facts['ControlGroup']=='/system.slice/'+TRANSITION_UNIT or
          completed and facts['ControlGroup']=='') and
         facts['FragmentPath']==str(TRANSITION_UNIT_FILE) and
         facts['DropInPaths']=='' and
         re.fullmatch('[0-9a-f]{32}',facts['InvocationID']) is not None,
         'transition PID1 identity changed')
    return facts


def _transition_source():
    installed=decode(trusted_read(STATE.parent/'auto-guardian-install.json',1<<20))
    need(installed.get('schema')=='aegis_auto_guardian_install_v1',
         'transition installed identity invalid')
    for path,key in ((TRANSITION_SOURCE,'terminal_transition_sha256'),
                     (TRANSITION_UNIT_FILE,'terminal_transition_unit_sha256')):
        expected=installed.get(key)
        need(type(expected) is str and re.fullmatch('[0-9a-f]{64}',expected) and
             hashlib.sha256(trusted_read(path,1<<20)).hexdigest()==expected,
             'transition installed source changed')
    # Pin the effective command as well as the file: a unit drop-in or a
    # different running executable must never authorize a foreign lock holder.
    raw=trusted_read(TRANSITION_UNIT_FILE,1<<20)
    expected=('ExecStart=/usr/bin/python3 -I -B '+str(TRANSITION_SOURCE)+
              ' boot-transition\n').encode('ascii')
    need(expected in raw,
         'transition unit command changed')


def _transition_publication(before,after):
    need(all(after[key]==before[key] for key in
         ('InvocationID','FragmentPath','DropInPaths','LoadState','Type')) and
         after['ControlPID']=='0' and after['ActiveState'] in ('activating','active') and
         after['MainPID'] in (before['MainPID'],'0'),
         'transition PID1 completion identity changed')
    if after['ActiveState']=='active':
        need(after['ControlGroup'] in (before['ControlGroup'],'') and
             after['MainPID']=='0' and after['SubState']=='exited' and
             after['Result']=='success',
             'transition PID1 completion refused')
        return True
    need(after['ControlGroup']==before['ControlGroup'] and
         after['SubState']=='start', 'transition PID1 start changed')
    return False


def _transition_sample_after_read(before, current, still_alive):
    """A PIDFD may report exit while PID1 publishes the same oneshot."""
    if current == before:
        return False
    need(not still_alive, 'transition live holder changed')
    _transition_publication(before,current)
    return True


def _revoke_borrowed_transition(fd,pidfd):
    """Block on the proven original OFD before an unknown writer can delay us."""
    durable=blocked=stopped=False
    try:publish_drift(True);durable=True
    except (OSError,ValueError):pass
    env={**os.environ,'AEGIS_AUTO_FORCE_BLOCK':'1',
         'AEGIS_AUTO_HELD_GUARD_FD':str(fd),
         'AEGIS_DEVICE_GUARD_STATE':str(STATE)}
    try:
        result=subprocess.run(['/bin/bash',HELPER,'block'],pass_fds=(fd,),
            env=env,timeout=40,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        blocked=result.returncode==0
    except (OSError,subprocess.SubprocessError):pass
    units={'aegis-client.service','aegis-auto@*.service','aegis-auto-config.service'}
    first_stop=stop_owned_units(units)
    # A transition still running after the first block cannot be allowed to
    # rewrite its receipts or rule state. Stop only this exact authenticated
    # PID1 unit, then retain the borrowed OFD for a final restrictive block.
    unit_stopped=False
    try:
        result=subprocess.run(['systemctl','stop',TRANSITION_UNIT],
            timeout=5,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        unit_stopped=result.returncode==0 and not actor_module()._alive(pidfd)
    except (OSError,subprocess.SubprocessError):pass
    try:
        result=subprocess.run(['/bin/bash',HELPER,'block'],pass_fds=(fd,),
            env=env,timeout=40,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        blocked=blocked and result.returncode==0
    except (OSError,subprocess.SubprocessError):blocked=False
    stopped=stop_owned_units(units)
    owned_deny=False
    if durable and blocked and unit_stopped:
        try:
            _witness_denied()
            _isolated_deny_policy_sha(time.monotonic()+10)
            # A foreign ACCEPT outside our owned table can remain. It is precisely why this sticky incident
            # cannot become an admitted clean policy; only the restrictive owned guard is proved here.
            owned_deny=True
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):pass
    need(durable and blocked and first_stop and stopped and unit_stopped and owned_deny,
         'transition emergency revoke incomplete')


def _wait_authenticated_transition(fd, original):
    """Serialize only the pinned transition's original OFD, then reassess.

    This returns no policy proof. The caller must obtain the named lock or a
    separately authenticated actor lease and run the ordinary full assessment.
    """
    actor=actor_module()
    before=_transition_facts()
    if before['ActiveState']!='activating' or before['SubState']!='start' or \
            before['ControlPID']!='0' or not before['MainPID'].isdecimal() or \
            int(before['MainPID'])<=1:
        raise LeaseUnavailable('transition oneshot MainPID unavailable')
    _transition_source()
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    pid=int(before['MainPID'])
    try:pidfd=os.pidfd_open(pid,0)
    except ProcessLookupError:
        # The caller may only reacquire the original named inode; no proof is
        # returned from a PID that exited between PID1 facts and pidfd_open.
        return
    borrowed=None
    generation=None
    try:
        generation=socket.socket(socket.AF_NETLINK,socket.SOCK_RAW|socket.SOCK_NONBLOCK,12)
        generation.bind((0,0))
        start_generation=get_generation(generation)
        need(actor._alive(pidfd) and actor._pidfd_pid(pidfd)==pid,
             'transition PIDFD changed')
        status=Path(f'/proc/{pid}/status').read_text()
        need(any(line.split()==['Uid:','0','0','0','0'] for line in status.splitlines()) and
             Path(f'/proc/{pid}/cgroup').read_text()=='0::/system.slice/'+TRANSITION_UNIT+'\n' and
             os.stat(f'/proc/{pid}/ns/net').st_ino==os.stat('/proc/self/ns/net').st_ino and
             os.path.samefile(f'/proc/{pid}/exe','/usr/bin/python3') and
             Path(f'/proc/{pid}/cmdline').read_bytes().rstrip(b'\0').split(b'\0')==
             [b'/usr/bin/python3',b'-I',b'-B',str(TRANSITION_SOURCE).encode(),b'boot-transition'],
             'transition process identity changed')
        descriptors=list(Path(f'/proc/{pid}/fd').iterdir())
        need(len(descriptors)<=4096,'transition FD bound')
        lib=_LIBC
        getfd=_pidfd_getfd(lib)
        need(getfd is not None,'transition pidfd_getfd unavailable')
        for path in descriptors:
            if not path.name.isdecimal():continue
            try:entry=path.stat()
            except (FileNotFoundError,ProcessLookupError):continue
            if (entry.st_dev,entry.st_ino)!=(original.st_dev,original.st_ino):continue
            candidate=getfd(ctypes.c_int(pidfd),ctypes.c_int(int(path.name)),ctypes.c_uint(0))
            if candidate<0:continue
            try:
                actor._guard_identity(candidate)
                borrowed=candidate;break
            except (OSError,ValueError,actor.Refused):os.close(candidate)
        need(borrowed is not None and actor._alive(pidfd) and
             _transition_facts()==before and
             Path('/proc/sys/kernel/random/boot_id').read_text().strip()==boot,
             'transition original guard OFD unavailable')
        try:
            _witness_denied()
            # The transition only changes authenticated receipt files. Its wait starts from a full current
            # deny readback. A concurrent receipt rewrite may refuse; it cannot authorize a grant.
            _isolated_deny_policy_sha(time.monotonic()+10)
            need(get_generation(generation)==start_generation,
                 'transition initial deny generation changed')
            deadline=time.monotonic()+TRANSITION_WAIT_SECONDS
            while actor._alive(pidfd):
                need(time.monotonic()<deadline,'transition wait elapsed')
                facts=_transition_facts()
                need(actor._guard_identity(borrowed)==
                     (original.st_dev,original.st_ino) and
                     get_generation(generation)==start_generation and
                     Path('/proc/sys/kernel/random/boot_id').read_text().strip()==boot,
                     'transition holder changed')
                _witness_denied()
                if _transition_sample_after_read(before,facts,actor._alive(pidfd)):
                    break
                select.select([pidfd],[],[],min(0.25,max(0,deadline-time.monotonic())))
            # The kernel can report PIDFD exit before PID1 has published the oneshot's active/exited state.
            # Wait only for that exact same invocation to finish, within the original 125-second deadline.
            while True:
                after=_transition_facts()
                complete=_transition_publication(before,after)
                need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==boot and
                     get_generation(generation)==start_generation,
                     'transition completion boot or nft generation changed')
                _witness_denied()
                if complete:
                    break
                need(time.monotonic()<deadline,
                     'transition PID1 completion unavailable')
                time.sleep(0.05)
            _transition_source()
            _witness_denied()
        except Exception:
            _revoke_borrowed_transition(borrowed,pidfd)
            raise TransitionRevoked('transition wait already revoked') from None
    finally:
        if borrowed is not None:os.close(borrowed)
        if generation is not None:generation.close()
        os.close(pidfd)


def _unverified_holder_sticky():
    # No borrowed authority is available to block under the held OFD. Still
    # make the refusal durable and request owned product Stop immediately;
    # generic revoke will attempt its restrictive block after this refusal.
    try:publish_drift(True)
    except (OSError,ValueError):pass
    stop_owned_units({'aegis-client.service','aegis-auto@*.service',
                      'aegis-auto-config.service'})


@contextlib.contextmanager
def guard_lock(*, reserve_assessment=False):
    global _BORROW_CONTEXT
    fd=os.open(LOCK,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC);context=None
    assessment_fd=None
    try:
        st=os.fstat(fd);named=LOCK.lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and
             stat.S_IMODE(st.st_mode)==0o600 and
             (st.st_dev,st.st_ino)==(named.st_dev,named.st_ino),'guard lock changed')
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            if _ordinary_without_auto_lease():
                if not _wait_native_removal_writer(fd):
                    _wait_ordinary_v1_writer(fd,st)
            else:
                try:
                    borrowed,context=borrow_actor_guard()
                except LeaseUnavailable:
                    # A live terminal transition is a separate, source-pinned oneshot. Its original OFD may
                    # serialize us, but it never lends a policy snapshot while it is writing receipts. A
                    # completed writer can also race the actor walk; then only immediate ownership of this
                    # original inode admits.
                    try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    except BlockingIOError:
                        try:_wait_authenticated_transition(fd,st)
                        except TransitionRevoked:raise
                        except Exception:
                            _unverified_holder_sticky()
                            raise
                        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        except BlockingIOError:
                            try:borrowed,context=borrow_actor_guard()
                            except Exception:
                                _unverified_holder_sticky()
                                raise
                            os.close(fd);fd=borrowed
                    current=LOCK.lstat();held=os.fstat(fd)
                    need((held.st_dev,held.st_ino)==(current.st_dev,current.st_ino)==
                         (st.st_dev,st.st_ino) and stat.S_ISREG(current.st_mode) and
                         current.st_uid==0 and current.st_nlink==1 and
                         stat.S_IMODE(current.st_mode)==0o600,
                         'guard lock changed after writer exit')
                else:
                    os.close(fd);fd=borrowed
        previous=_BORROW_CONTEXT;_BORROW_CONTEXT=context
        try:
            if reserve_assessment:
                if not _ordinary_without_auto_lease():
                    assessment_fd=_acquire_assessment_reservation()
            yield fd
            if context is not None:
                if context.get('rotation'):
                    _rotation_process_identity(context['coordinator'], context['actor_pidfd'])
                    need(hashlib.sha256(trusted_read(STATE.parent/'auto-guard-rotation-intent.json',
                         1 << 20)).hexdigest() == context['rotation_intent_sha256'],
                         'rotation intent changed during assessment')
                    actor_module()._guard_identity(fd)
                    return
                actor=actor_module()
                after=_actor_facts(context['actor_unit'])
                if context.get('transient'):
                    need(all(after[k]==context['actor_facts'][k] for k in
                         ('InvocationID','ControlGroup')),'monitor manager invocation changed')
                    if context.get('reboot_deny'):
                        _witness_denied()
                else:
                    _borrowed_actor_stable(actor,context,after,fd)
                    if context.get('witness_only'):
                        if os.path.lexists(actor.JOURNAL):
                            _journal_private(actor)
                        else:
                            _witness_denied()
        finally:
            try:
                if assessment_fd is not None:
                    identity=_assessment_identity(assessment_fd)
                    need(actor_module()._exclusive_flock_fdinfo(
                         Path(f'/proc/self/fdinfo/{assessment_fd}').read_text(),identity),
                         'assessment lock lost before guard owner revalidation')
            finally:
                try:
                    if assessment_fd is not None:os.close(assessment_fd)
                finally:_BORROW_CONTEXT=previous
    finally:
        if context is not None:os.close(context['actor_pidfd'])
        if fd>=0:os.close(fd)


def stopping_transition_token():
    """Read a typed Stop epoch; this never proves or installs a permission."""
    context = _BORROW_CONTEXT
    if not context or not context.get('private_unit') or context.get('transient'):
        return None
    intent_path = STATE.parent / 'auto-stop-intent.json'
    if not intent_path.exists():
        return None
    actor = actor_module()
    need(actor.STOP_INTENT == intent_path, 'monitor Stop source path changed')
    try:intent = decode(trusted_read(intent_path, 4096))
    except FileNotFoundError:return None  # no candidate; full policy read still mandatory
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    need(set(intent) == {'schema','boot_id','service','invocation_id','phase'} and
         intent['schema'] == 'aegis_auto_stop_intent_v1' and
         intent['boot_id'] == boot and
         intent['service'] == context['private_unit'] and
         intent['invocation_id'] == context.get('private_invocation') and
         type(intent['invocation_id']) is str and
         re.fullmatch('[0-9a-f]{32}', intent['invocation_id']) and
         intent['phase'] in ('pending_deny','deny_proven'),
         'monitor Stop identity changed')
    # The committed barrier already removed the old grant. No candidate is
    # needed, and DISARM may now retire the journal under this borrowed OFD.
    if intent['phase'] == 'deny_proven':return None
    journal = decode(trusted_read(actor.JOURNAL, 1 << 20))
    need(journal.get('boot_id') == boot and
         journal.get('private_unit') == intent['service'] and
         journal.get('invocation_id') == intent['invocation_id'] and
         journal.get('phase') in ('LATCHED','COMMITTED_ACTIVE') and
         journal.get('private_cgroup') == '/system.slice/' + intent['service'] and
         type(journal.get('private_main_pid')) is int and journal['private_main_pid'] > 1,
         'monitor Stop identity changed')
    return (intent['service'], intent['invocation_id'], intent['phase'],
            journal['private_main_pid'])


def manager_candidates(manager, context, fields):
    """Manager views for one borrowed read: none, the receipt, and only while
    the authenticated networkd/NetworkManager ControlPID hook lends FD9, the
    acquisition-only view of the same incarnation.

    That hook publishes a DHCP lease pin as receipt, then nft (r23d). A read
    in between sees the pinned receipt with the acquisition-only rules that
    bind-manager published for this exact boot/state/path/inode/invocation/
    ifindex. Dropping only the pins narrows the expected grant to the
    broadcast/multicast acquisition destinations; the complete kernel
    verifier must still match it exactly. Transient lenders never carry a
    private client, so a read yields at most three pairs (bound 4).
    """
    managers=[None,manager]
    if (type(manager) is dict and type(context) is dict and context.get('transient') is True and
            not context.get('reboot_deny') and context.get('actor_unit')==fields['manager'] and
            manager.get('schema')=='aegis_device_guard_binding_v2' and
            (manager.get('dhcp4_server') is not None or manager.get('dhcp6_server') is not None)):
        managers.append(dict(manager,dhcp4_server=None,dhcp6_server=None))
    return managers


def candidate_pairs(client, managers):
    pairs=[]
    for a in (None,client):
        for b in managers:
            pair={'client':a,'manager':b}
            if pair not in pairs:pairs.append(pair)
    return pairs


def assessment_options(fields):
    context=_BORROW_CONTEXT
    if context is None:return {}
    context.pop('stopping_client_binding', None)
    context.pop('stopping_main_pid', None)
    context.pop('verified_client_binding', None)
    if context.get('reboot_deny'):
        _witness_denied()
    if context.get('witness_only'):
        actor=actor_module()
        if not os.path.lexists(actor.JOURNAL):
            _witness_denied()
            return {'allow_active_trace':True}
        # The ordinary typed lease may have completed its journal while this read was being prepared.
        # Promote only through the same live receipt validation used for every other authenticated lease.
        context['private_unit']=_journal_private(actor)
        published=decode(trusted_read(actor.JOURNAL,1<<20))
        context['private_invocation']=published.get('invocation_id')
        context['private_main_pid']=published.get('private_main_pid')
        context.pop('witness_only')
    raw,_=state();state_sha=hashlib.sha256(raw.rstrip(b'\n')).hexdigest()
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    def candidate(unit):
        need(unit in ('NetworkManager.service','systemd-networkd.service') or
             unit==context['private_unit'],'unknown monitor cgroup candidate')
        facts=dict(line.split('=',1) for line in run('systemctl','show',unit,
            '-p','MainPID','-p','ControlPID','-p','ActiveState','-p','InvocationID','-p','ControlGroup',
            '-p','SubState').decode().splitlines())
        stopping = facts['ActiveState'] == 'deactivating' and unit == context['private_unit']
        if stopping:
            token = stopping_transition_token()
            if token is None:return None
            need(facts.get('SubState') == 'stop' and
                 facts['InvocationID'] == token[1], 'monitor stopping invocation changed')
            if facts['MainPID'] == '0':return None
            need(facts['MainPID'] == str(token[3]), 'monitor stopping Main changed')
        elif facts['ActiveState'] not in ('active','activating'):
            return None
        if not facts['ControlGroup']:return None
        if not any(int(facts[k])>1 for k in ('MainPID','ControlPID')):return None
        path=facts['ControlGroup'].lstrip('/')
        need(path.startswith('system.slice/') and path.rsplit('/',1)[-1]==unit and
             '..' not in path.split('/'),'monitor cgroup candidate differs from PID1')
        binding = {'schema':'aegis_device_guard_binding_v1','boot_id':boot,
                'state_sha256':state_sha,'path':path,
                'inode':str((Path('/sys/fs/cgroup')/path).stat().st_ino),
                'invocation':facts['InvocationID']}
        if unit == fields['manager']:
            manager_path = Path(str(STATE) + '.manager-binding')
            if manager_path.exists() or manager_path.is_symlink():
                actual = decode(trusted_read(manager_path, 4096))
                need(type(actual) is dict and all(actual.get(key) == value
                     for key, value in binding.items() if key != 'schema'),
                     'monitor manager binding changed')
                need(actual.get('schema') == 'aegis_device_guard_binding_v2' and
                     actual.get('ifindex') == int((Path('/sys/class/net') /
                     fields['uplink'] / 'ifindex').read_text().strip()),
                     'monitor manager ifindex changed')
                binding = actual
            else:
                # A manager startup is initially acquisition-only. The
                # first held-lock grant gets its numeric uplink identity.
                binding.update(schema='aegis_device_guard_binding_v2',
                    ifindex=(Path('/sys/class/net') / fields['uplink'] /
                             'ifindex').read_text().strip(),
                    dhcp4_server=None, dhcp6_server=None)
                binding['ifindex'] = int(binding['ifindex'])
        if stopping:
            # Reconstruct only the original, still-live cgroup's old grant while its durable receipt has
            # been revoked ahead of nft block. The complete kernel verifier must still match this candidate.
            context['stopping_client_binding'] = binding
            context['stopping_main_pid'] = token[3]
        return binding
    def current_candidates():
        context.pop('stopping_client_binding', None)
        context.pop('stopping_main_pid', None)
        client=candidate(context['private_unit']) if context['private_unit'] is not None else None
        manager=candidate(fields['manager'])
        return candidate_pairs(client,manager_candidates(manager,context,fields))
    def observed_binding(pair):
        client=decode(pair['client'])if type(pair['client'])is bytes else pair['client']
        need(client is None or context['private_unit'] is None or
             client['path']=='system.slice/'+context['private_unit'],
             'verified client binding differs from original owner')
        # The membership read must use the receipt/candidate which actually verified this kernel snapshot,
        # not a second pathname read after typed Stop has unlinked or replaced that receipt.
        context['verified_client_binding']=dict(client)if client is not None else None
        need(client is None or context.get('private_invocation') in (None,client['invocation']),
             'verified client invocation differs from original owner')
        # REGISTERED precedes BIND_SEAL and the later watchdog LATCH. A durable grant already verified
        # against the complete kernel policy is valid during that interval and while a manager owns the OFD.
        # No journal phase is promoted here; membership brackets PID1 below.
    # Resolve once, after the full verifier has read the durable receipts.
    # Eager resolution would duplicate PID1 queries on every monitor poll.
    return {'binding_candidates':[],
            'binding_candidate_provider':current_candidates,
            'binding_observer':observed_binding,
            'allow_active_trace':not context.get('transient',False)}


def publish_drift(leak_possible):
    # No raw parser input or exception strings enter a journal or receipt.
    value = {'schema': 'aegis_foreign_policy_drift_v1',
             'reason': 'foreign_policy_drift', 'leak_possible': bool(leak_possible),
             'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
             'monotonic_ns': time.monotonic_ns()}
    # Keep the first incident identity across systemd restart/ExecStopPost.
    # A retry may only strengthen leak_possible, never reset its timestamp.
    if DRIFT.exists():
        previous=decode(trusted_read(DRIFT,4096,sync=True))
        need(previous.get('schema')==value['schema'] and
             previous.get('reason')=='foreign_policy_drift' and
             type(previous.get('leak_possible')) is bool, 'invalid sticky drift')
        if previous['leak_possible'] or not leak_possible:return
        value=previous
        value['leak_possible']=True
    raw = (json.dumps(value, sort_keys=True) + '\n').encode()
    tmp = DRIFT.with_name('.foreign-policy-drift-' + os.urandom(16).hex())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, DRIFT)
        d = os.open(DRIFT.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    finally:
        tmp.unlink(missing_ok=True)


def ufw_table_status():
    # Diagnostic follows the restrictive action. It must never prevent block
    # or client stop, and does not turn a lost table into a safe drift.
    try:
        tables=decode(run('nft','--json','list','tables'))['nftables']
        present={(t['table']['family'],t['table']['name']) for t in tables if 'table' in t}
        return 'present' if {('ip','filter'),('ip6','filter')} <= present else 'missing'
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
        return 'unknown'


def stop_owned_units(units):
    need(units=={'aegis-client.service','aegis-auto@*.service',
                 'aegis-auto-config.service'},'unexpected stop unit set')
    # PID1's glob stop returns failure when the AUTO units are not loaded.
    # Enumerate the exact loaded product set first; never count an absent
    # wildcard as a failed client stop or skip a loaded private instance.
    okay=True
    discovered=set()
    try:
        listing=subprocess.run(['systemctl','list-units','--all','--type=service',
            '--plain','--no-legend','--no-pager','aegis-auto@*.service',
            'aegis-auto-config.service'],capture_output=True,timeout=3)
        need(listing.returncode==0 and len(listing.stdout)<=16384,
             'PID1 product unit inventory unavailable')
        for line in listing.stdout.decode('utf-8').splitlines():
            words=line.split()
            unit=words[1] if words and words[0]=='●' else words[0]
            need(unit=='aegis-auto-config.service' or
                 re.fullmatch(r'aegis-auto@[0-9a-f]{64}\.service',unit),
                 'unexpected product unit inventory')
            discovered.add(unit)
    except (OSError,ValueError,IndexError,UnicodeError,subprocess.SubprocessError):
        okay=False
        # If PID1 listing fails, still request the prior fixed glob/exact
        # stops; preserve the failed verification result after those attempts.
        discovered={'aegis-auto@*.service','aegis-auto-config.service'}
    targets={'aegis-client.service'} | discovered
    for unit in sorted(targets):
        try:
            result=subprocess.run(['systemctl','--no-block','stop',unit],
                timeout=3,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            okay=okay and result.returncode==0
        except (OSError,subprocess.SubprocessError):
            okay=False
    return okay


def revoke(*, leak_possible=True):
    # This read is outside flock: purge commits armed=0 while holding that
    # lock, then stops this unit. The stop handler must not wait on purge.
    try:
        if state()[1]['armed']=='0':return
    except (OSError,ValueError):
        stop_owned_units({'aegis-client.service','aegis-auto@*.service','aegis-auto-config.service'})
        raise
    units={'aegis-client.service','aegis-auto@*.service','aegis-auto-config.service'}
    block_ok=False;durable=False;stopped=False
    try:
        with guard_lock() as fd:
            _,fields=state()
            if fields['armed']=='0':return
            # A full disk, damaged receipt or failed journal cannot precede
            # and thereby prevent the restrictive kernel operation.
            try:
                publish_drift(leak_possible);durable=True
            except (OSError,ValueError):
                pass
            env={**os.environ,'AEGIS_AUTO_HELD_GUARD_FD':str(fd),
                 'AEGIS_DEVICE_GUARD_STATE':str(STATE)}
            try:
                result=subprocess.run(['/bin/bash',HELPER,'block'],pass_fds=(fd,),
                    env=env,timeout=40,stdout=subprocess.DEVNULL)
                block_ok=result.returncode==0
            except (OSError,subprocess.SubprocessError):
                pass
    finally:
        # ExecStopPost takes guard flock; release it before asking PID1 to
        # stop every loaded private instance of this single-client product.
        stopped=stop_owned_units(units)
    print(json.dumps({'reason':'foreign_policy_drift','leak_possible':bool(leak_possible),
                      'guard_block_verified':block_ok,'sticky_record_durable':durable,
                      'client_stop_requested':stopped,'ufw_tables':ufw_table_status()}),flush=True)
    need(block_ok and durable and stopped,
         'foreign policy revoke incomplete; client stop requested; leak_possible')
    print(json.dumps({'reason':'foreign_policy_drift','leak_possible':bool(leak_possible),
                      'guard_retained':True}),flush=True)


class CgroupTransition(RuntimeError):
    """PID1 changed an invocation inside a read; never an admitted proof."""


def _process_identity(pid):
    # comm may contain spaces and ')'; fields after the final ')' start at 3.
    raw = (PROC / str(pid) / 'stat').read_text()
    prefix, sep, tail = raw.rpartition(')')
    fields = tail.split()
    need(sep and prefix.startswith(str(pid) + ' (') and len(fields) >= 20,
         'client process stat malformed')
    parent, starttime = int(fields[1]), int(fields[19])
    need(parent >= 0 and starttime >= 0, 'client process identity invalid')
    return parent, starttime


def _no_cgroup_descendants(path):
    rows = [line.split() for line in path.with_name('cgroup.stat').read_text().splitlines()]
    values = [row[1] for row in rows if len(row) == 2 and row[0] == 'nr_descendants']
    need(values == ['0'], 'client cgroup descendants or unavailable descendant count')


def _cgroup_processes(path):
    _no_cgroup_descendants(path)
    members = {int(pid) for pid in path.read_text().split()}
    need(len(members) <= 1024 and all(pid > 0 for pid in members), 'client cgroup process bound')
    identities = {}
    for pid in members:
        try:
            identities[pid] = _process_identity(pid)
        except (FileNotFoundError, ProcessLookupError):
            # cgroup.procs is not a process-lifetime lock. Normal exit between enumeration and stat
            # (including Main/Control) is not policy drift: ENOENT when the exit precedes open(), ESRCH when
            # the task is reaped between open() and read() of /proc/PID/stat. Do not suppress missing cgroup
            # files or other stat read failures.
            continue
    _no_cgroup_descendants(path)
    return identities


def cgroup_members():
    binding = Path(str(STATE) + '.client-binding')
    stopping = _BORROW_CONTEXT.get('stopping_client_binding') if _BORROW_CONTEXT else None
    frozen = _BORROW_CONTEXT is not None and 'verified_client_binding' in _BORROW_CONTEXT
    if frozen:
        value=_BORROW_CONTEXT['verified_client_binding']
        if value is None:return
    elif binding.exists():
        value = decode(trusted_read(binding, 4096))
    elif stopping is not None:
        value = stopping
    else:return
    path = value.get('path')
    need(type(path) is str and path.startswith('system.slice/') and
         '..' not in path.split('/'), 'client cgroup path')
    unit = path.rsplit('/', 1)[-1]
    def facts():
        return dict(l.split('=', 1) for l in run('systemctl', 'show', unit,
            '-p', 'MainPID', '-p', 'ControlPID', '-p', 'ControlGroup',
            '-p', 'InvocationID', '-p', 'ActiveState', '-p', 'SubState').decode().splitlines())
    props = facts()
    original_main = _BORROW_CONTEXT.get('private_main_pid') if frozen else None
    frozen_main = str(original_main) if original_main is not None else props['MainPID']
    prestart_control = props['ControlPID'] if frozen and original_main is None and frozen_main == '0' else None
    if frozen and (props['InvocationID'] != value['invocation'] or props['ControlGroup'] != '/' + path or
            props['MainPID'] != frozen_main or
            not (frozen_main.isdecimal() and int(frozen_main) > 1 or
                 prestart_control is not None and prestart_control.isdecimal() and
                 int(prestart_control) > 1 and props.get('ActiveState') == 'activating' and
                 props.get('SubState') == 'start-pre')):
        raise CgroupTransition('verified cgroup identity changed before membership read')
    # The protected client grant also covers the exact PID1 ExecStartPre.
    # Its Main is not published until BIND returns. Pin this ControlPID and
    # phase for this read; publication of Main needs a complete fresh proof.
    if stopping is not None and (props['InvocationID'] != stopping['invocation'] or
            props['MainPID'] != str(_BORROW_CONTEXT['stopping_main_pid']) or
            props['ControlGroup'] != '/' + path):
        raise CgroupTransition('typed Stop Main changed during membership read')
    procs = Path('/sys/fs/cgroup') / path / 'cgroup.procs'
    # SIGKILL drops the unit cgroup before ExecStopPost finishes. systemd then reports an empty ControlGroup
    # and the procs file is gone. That is our client's death, already inside the stop window: no live member
    # remains. A different ControlGroup, or the same gap while the client is live, stays a refusal.
    if props['ControlGroup'] != '/' + path:
        if (_device_stop_pending() and props.get('ControlGroup') == '' and
                not procs.exists()):
            return set()
        need(False, 'client cgroup identity')
    try:
        identities = _cgroup_processes(procs)
        members = set(identities)
    except FileNotFoundError:
        if stopping is not None or frozen:raise CgroupTransition('verified cgroup removed during read')
        if _device_stop_pending():
            return set()
        raise
    after = facts()
    if frozen and (after['InvocationID'] != value['invocation'] or after['ControlGroup'] != '/' + path or
            after['MainPID'] != frozen_main or prestart_control is not None and
            (after['ControlPID'] != prestart_control or after.get('ActiveState') != 'activating' or
             after.get('SubState') != 'start-pre')):
        raise CgroupTransition('verified cgroup identity changed after membership read')
    if stopping is not None and (after['InvocationID'] != stopping['invocation'] or
            after['MainPID'] != str(_BORROW_CONTEXT['stopping_main_pid']) or
            after['ControlGroup'] != '/' + path):
        raise CgroupTransition('typed Stop Main changed after membership read')
    need(len(props['InvocationID']) == 32 and len(after['InvocationID']) == 32 and
         after['ControlGroup'] == '/' + path, 'client cgroup identity changed')
    if props['InvocationID'] != after['InvocationID']:
        raise CgroupTransition('client cgroup generation changed')
    allowed = {int(row[k]) for row in (props, after) for k in ('MainPID', 'ControlPID') if int(row[k]) > 0}
    need(len(members) <= 1024, 'client cgroup process bound')
    # Admit only descendants of the exact PID1 Main/Control owners. A root
    # process moved into the cgroup has an unrelated parent and is refused.
    pending = members - allowed
    for _ in range(128):
        advanced = set()
        for pid in pending:
            if identities[pid][0] in allowed:
                advanced.add(pid)
                allowed.add(pid)
        if not advanced:
            break
        pending -= advanced
    # SIGKILL leaves the main pid in cgroup.procs as a zombie (ppid 1) while ExecStopPost is still the
    # control process. A zombie cannot hold the TUN or take a foreign action; a live intruder still refuses.
    pending = _live_cgroup_intruders(pending)
    need(not pending, 'unexpected client cgroup process')
    # Do not demand a second identical process census across facts(): ordinary fork/exit is harmless. The
    # tripwire compares against this exact proven snapshot, so a later arrival still triggers a fresh
    # ancestry proof. Only the accepted stable assessment may publish this membership as the quiet
    # tripwire's baseline. Never take a fresh post-proof membership read.
    return procs, frozenset((pid, identity[1]) for pid, identity in identities.items())


def get_generation(sock):
    # NFT_MSG_GETGEN (subsystem NFTABLES=10, message=16), NLM_F_REQUEST.
    seq = int(time.monotonic_ns() & 0xffffffff)
    sock.send(struct.pack('=IHHII', 20, (10 << 8) | 16, 1, seq, 0) +
              struct.pack('!BBH', socket.AF_UNSPEC, 0, 0))
    deadline = time.monotonic() + 0.1
    while True:
        # A scheduler delay must not discard a matching kernel reply already
        # queued before the deadline. Read readiness before testing elapsed time.
        ready, _, _ = select.select([sock], [], [], max(0, deadline - time.monotonic()))
        if not ready:
            break
        data = sock.recv(65536)
        offset = 0
        while offset + 16 <= len(data):
            length, typ, flags, reply_seq, _ = struct.unpack_from('=IHHII', data, offset)
            need(16 <= length <= len(data) - offset, 'netfilter response size')
            if reply_seq == seq:
                need(typ != 2, 'netfilter GETGEN refused')
                need(typ == (10 << 8) | 15 and length >= 24,
                     'netfilter GETGEN response type')
                attrs = data[offset+20:offset+length]
                cursor = 0
                generation = None
                while cursor + 4 <= len(attrs):
                    size, kind = struct.unpack_from('=HH', attrs, cursor)
                    need(4 <= size <= len(attrs)-cursor, 'netfilter generation attribute size')
                    if kind & 0x3fff == 1:  # NFTA_GEN_ID, network byte order
                        need(size == 8 and generation is None, 'netfilter generation attribute')
                        generation = struct.unpack_from('!I', attrs, cursor+4)[0]
                    cursor += (size+3) & ~3
                need(cursor == len(attrs) and generation is not None, 'netfilter generation missing')
                return generation
            offset += (length + 3) & ~3
        if time.monotonic() >= deadline:
            break
    need(False, 'netfilter GETGEN timeout')


def link_identities():
    rows = socket.if_nameindex()
    need(type(rows) is list and len(rows) <= 4096 and
         all(type(index) is int and index > 0 and type(name) is str and
             0 < len(name) <= 15 for index, name in rows) and
         len({index for index, _ in rows}) == len(rows) and
         len({name for _, name in rows}) == len(rows), 'link identity inventory invalid')
    return frozenset(rows)


# systemctl show prints the ExecMainCode enum name. Accept the numeric form too.
_SIGNAL_EXEC_CODES = frozenset(('killed', '2', 'dumped'))
_CLIENT_DEATH_PROPS = ('ActiveState', 'SubState', 'InvocationID', 'MainPID',
                       'Result', 'ExecMainCode', 'ExecMainStatus')


def _client_unit_facts():
    raw = run('systemctl', 'show', 'aegis-client.service',
              *(arg for prop in _CLIENT_DEATH_PROPS for arg in ('-p', prop)))
    return dict(line.split('=', 1) for line in raw.decode('ascii').splitlines() if '=' in line)


def _live_cgroup_intruders(pids):
    """Members that can still act. A zombie or a reaped pid cannot.

    `systemctl kill -s KILL` reparents the dead main pid to PID 1 and leaves
    it in cgroup.procs until PID1 reaps it. That is our client's death, not
    a process that joined the cgroup. A live pid stays an intruder.
    """
    return {pid for pid in pids
            if _main_pid_state({'MainPID': str(pid)}) != 'dead'}


def _main_pid_state(facts):
    """'dead', 'alive', or 'unknown'. A missing MainPID is unknown, not dead."""
    pid = facts.get('MainPID')
    if pid is None:
        return 'unknown'
    if pid == '0':
        return 'dead'
    if not (type(pid) is str and pid.isdecimal() and int(pid) > 1):
        return 'unknown'
    try:
        raw = (PROC / pid / 'stat').read_text()
    except (FileNotFoundError, ProcessLookupError):
        return 'dead'
    _prefix, sep, tail = raw.rpartition(')')
    fields = tail.split()
    if not (sep and fields):
        return 'unknown'
    if fields[0] == 'Z':
        return 'dead'
    return 'alive'


def _own_client_signal_death(facts):
    """Our client died by a signal, or systemd is already restarting that death.

    A clean inactive stop and a live running owner are not this. Callers still
    prove every foreign rule; this only names the vanished TUN of that death.
    It does not stop the unit: Restart=on-failure must be left to run.
    """
    state = facts.get('ActiveState')
    sub = facts.get('SubState')
    if state == 'inactive' or (state == 'active' and sub == 'running' and
                               _main_pid_state(facts) == 'alive'):
        return False
    result = facts.get('Result')
    signal = (result in ('signal', 'core-dump') or
              facts.get('ExecMainCode') in _SIGNAL_EXEC_CODES)
    if signal and state in ('active', 'activating', 'failed', 'deactivating'):
        return True
    if sub == 'auto-restart' and state == 'activating':
        return True
    return (_main_pid_state(facts) == 'dead' and
            state in ('active', 'activating', 'failed', 'deactivating'))


def _device_client_stop_observed():
    """Device role: aegis-tun0 may vanish only when the invocation that owned it is
    gone, stopping, or already dead from its own signal. This authorizes a retry,
    never an admission: the retry must still prove the complete policy and the
    TUN must not reappear. A live owner is still a foreign removal."""
    facts = _client_unit_facts()
    running = facts.get('ActiveState') == 'active' and facts.get('SubState') == 'running'
    # MainPID 0/zombie while systemd still says running is our death, not a
    # third party deleting the TUN out from under a live process.
    if running and not _own_client_signal_death(facts):
        # A restarted client (crash, Restart=on-failure) runs a new invocation; the TUN belonged to the
        # previous one only if its grant receipt is gone or names another invocation.
        binding = Path(str(STATE) + '.client-binding')
        try:
            value = decode(trusted_read(binding, 4096))
        except FileNotFoundError:
            value = None
        need(value is None or (type(value) is dict and
             value.get('invocation') != facts.get('InvocationID')),
             'TUN removal without a device client stop')
    return True


def _stale_capture_receipt(failure):
    """The capture receipt names an aegis-tun0 that no longer exists.

    Recognised only by the policy's own type. The policy decides absence only
    when the if_nametoindex errno says "no such device" (or carries none, as on
    CPython <= 3.13) and the kernel interface list does not name aegis-tun0
    (interface_index); a listed TUN or a failed enumeration refuses. Neither
    message text nor a raw OSError shape is trusted here (CHG-2026-11-14-21).
    """
    return isinstance(failure, _foreign_policy.CaptureInterfaceVanished)


def _device_stop_pending():
    """True inside the bounded v2 window where our own client is the reason the TUN is gone.

    A typed stop is deactivating while ExecStopPost block retires the receipt.
    A signal death (SIGKILL, crash) is the same gap with a different unit state:
    failed/signal, activating/auto-restart, or still active while MainPID is
    already gone. Deferring that stale receipt does not write foreign drift and
    does not stop the unit, so Restart=on-failure can bring our client back.
    The re-proof still refuses a foreign rule. A live owner and a finished
    inactive stop are not this window. Past the window the refusal stands.
    """
    global _DEVICE_STOP_SINCE, _DEVICE_STOP_KEY
    key = None
    try:
        if (_ordinary_without_auto_lease() and not _ordinary_v1_without_auto_lease() and
                os.path.lexists(str(STATE) + '.capture-binding')):
            if _foreign_policy.interface_index('aegis-tun0') is None:
                facts = _client_unit_facts()
                if ((facts.get('ActiveState') == 'deactivating' or
                     _own_client_signal_death(facts)) and
                        re.fullmatch(r'[0-9a-f]{32}', facts.get('InvocationID', ''))):
                    key = facts['InvocationID']
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        key = None
    if key is None:
        _device_stop_reset()
        return False
    now = time.monotonic()
    # The window belongs to this stopping invocation only; a later stop of
    # another invocation starts its own window.
    if _DEVICE_STOP_KEY != key:
        _DEVICE_STOP_KEY, _DEVICE_STOP_SINCE = key, now
    return now - _DEVICE_STOP_SINCE < DEVICE_STOP_WINDOW_SECONDS


def _device_stop_reset():
    global _DEVICE_STOP_SINCE, _DEVICE_STOP_KEY
    _DEVICE_STOP_SINCE = _DEVICE_STOP_KEY = None


_START_CGROUP = Path('/sys/fs/cgroup')
_START_SINCE = _START_KEY = None


def _start_receipt(role):
    path = Path(str(STATE) + '.' + role + '-binding')
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError('binding receipt')
    return trusted_read(path, 4096)


def _start_inflight(failure):
    global _START_SINCE, _START_KEY
    try:
        inner = getattr(failure, 'inner', None)
        text = inner if type(inner) is str else (
            failure.args[0] if failure.args and type(failure.args[0]) is str else '')
        if (not isinstance(failure, ForeignPolicyRefused) or
                isinstance(failure, _foreign_policy.CaptureInterfaceVanished) or
                text not in _guard_policy._START_MESSAGES):
            return None
        raw = run('systemctl', 'show', 'aegis-client.service', *(
            arg for prop in _guard_policy._START_PROPS for arg in ('-p', prop)))
        facts = dict(line.split('=', 1) for line in raw.decode('ascii').splitlines())
        dead = lambda pid: _main_pid_state({'MainPID': pid if type(pid) is str else ''}) == 'dead'
        if set(facts) != set(_guard_policy._START_PROPS) or not _guard_policy.owned_client_start_stop(facts, dead):
            return None
        if text == 'binding marker inventory changed':
            if _start_receipt('client') is not None:
                return None
            state_raw, fields = state()
            client = _guard_policy.synthetic_client_binding(
                state_raw, fields, facts, BOOT_ID_PATH.read_text().strip(), cgroup_root=_START_CGROUP)
            if client is None:
                return None
            spec = {'mode': 'marker', 'facts': facts, 'client': client, 'manager': _start_receipt('manager')}
        elif _start_receipt('capture') is None:
            return None
        else:
            spec = {'mode': 'capture', 'facts': facts}
        now = time.monotonic()
        if _START_KEY != facts['InvocationID']: _START_KEY, _START_SINCE = facts['InvocationID'], now
        if now - _START_SINCE >= DEVICE_STOP_WINDOW_SECONDS: return None
        return spec
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, UnicodeError):
        return None


def owned_tun_stop_proven():
    """Authorize a retry, never a policy admission, after exact owned teardown."""
    if _BORROW_CONTEXT is None and _ordinary_without_auto_lease():
        return _device_client_stop_observed()
    private = _BORROW_CONTEXT.get('private_unit') if _BORROW_CONTEXT else None
    actor = actor_module()
    installation = actor._own_source()
    import aegis_auto_guard_policy as policy
    path = Path(__file__).with_name('aegis_auto_guard_policy.py')
    need(Path(policy.__file__).resolve() == path.resolve() and
         hashlib.sha256(trusted_read(path, 1 << 20)).hexdigest() ==
         installation['guard_policy_source_sha256'], 'Stop policy source changed')
    intent = policy._scoped_read(policy.SCOPED_PARENT / 'auto-stop-intent.json')
    need(type(intent) is dict and type(intent.get('service')) is str and
         re.fullmatch(r'aegis-auto@[0-9a-f]{64}\.service', intent['service']) and
         (private is None or private == intent['service']),
         'TUN removal has no authenticated Stop owner')
    # PID1 may close TUN after the helper has returned its deny ACK. When
    # this monitor owns flock directly, the protected durable Stop intent
    # supplies the owner; an extant borrowed owner must still match exactly.
    return policy.verify_stopping_guard(intent['service'], intent.get('invocation_id'))


def _settled_cgroup_members():
    """PID1 ends or restarts our dead client between two reads: prove the membership again, never skip it."""
    for last in (False, False, True):
        try:
            return cgroup_members()
        except (ValueError, CgroupTransition):
            if last or _BORROW_CONTEXT is not None or not _device_stop_pending():
                raise
        time.sleep(0.05)


def _await_dead_client_tun(failure):
    """A killed client's last threads close its TUN after its main process is dead: bounded, admits nothing.
    A TUN that stays keeps the refusal, and one that goes needs the full owned-stop proof."""
    for _ in range(25):
        if not (isinstance(failure, ForeignPolicyRefused) and failure.args == ('capture interface owner',) and
                _foreign_policy.interface_index('aegis-tun0') is not None):
            return
        time.sleep(0.02)


def stable_assessment(gen, baseline=None):
    """Retry transactions/transitions and bounded unavailable (timeout) reads.

    Stable unsafe input, unknown lock holders and exhausted budgets still
    revoke. No failed proof is returned or cached as an admission. A B+
    tripwire baseline is refreshed only from an admitted proof's own ruleset
    snapshot, after both locks are released; it never admits anything.
    """
    retry_deadline = None
    read_retry_deadline = None
    removed_owned_tun = False
    for attempt in range(3):
        accepted = False
        budget = (contextlib.nullcontext() if read_retry_deadline is None else
                  _foreign_policy.read_budget(READ_RETRY_SECONDS, read_retry_deadline))
        with budget, guard_lock(reserve_assessment=True):
            if read_retry_deadline is not None:
                need(time.monotonic() < read_retry_deadline, 'policy read retry budget exhausted')
            snapshot_started = time.monotonic_ns()
            links_before = link_identities()
            need(not removed_owned_tun or not any(name == 'aegis-tun0' for _, name in links_before),
                 'stopped TUN reappeared during policy read')
            before = get_generation(gen)
            _, fields = state()
            if fields['armed'] == '0':
                return None
            failure = None
            try:
                with _ruleset_capture() as rulesets:
                    proof = assess_foreign_policy(fields['uplink'],
                        mode=fields.get('capture_profile', 'full-wide-tun'), require_guard=True,
                        allow_stopped_local_display_transition=True,
                        **assessment_options(fields))
                admitted_cgroup = _settled_cgroup_members()
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                failure = error
            after = get_generation(gen)
            if isinstance(failure, PolicySnapshotChanged):
                # This remains a failed proof.  Fingerprints distinguish a concurrent owned transition from
                # a parser/readback defect without publishing addresses, comments or rule contents.
                failure.generation_before = before
                failure.generation_after = after
            _await_dead_client_tun(failure)
            links_after = link_identities()
            gone_tun = {row for row in links_before - links_after if row[1] == 'aegis-tun0'}
            link_transition = bool(gone_tun)
            if link_transition:
                need(len(gone_tun) == 1 and links_before - links_after == gone_tun and
                     not links_after - links_before, 'unowned concurrent link mutation')
                owned_tun_stop_proven()
                removed_owned_tun = True
            pid1_transition = (isinstance(failure, CgroupTransition) and
                               _BORROW_CONTEXT is not None and
                               _BORROW_CONTEXT.get('private_unit') is not None)
            read_timeout = isinstance(failure, subprocess.TimeoutExpired)
            if before == after and not pid1_transition and not link_transition and not read_timeout:
                if failure is not None:
                    stale = _stale_capture_receipt(failure) and _device_stop_pending()
                    inflight = None if stale else _start_inflight(failure)
                    if not stale and inflight is None:
                        raise failure
                    proof_failure = None
                    try:
                        options = dict(assessment_options(fields))
                        if inflight is not None and inflight['mode'] == 'marker':
                            options['binding_candidates'] = [*list(options.get('binding_candidates') or []), {'client': inflight['client'], 'manager': inflight['manager']}]
                        elif inflight is not None:
                            options['pending_capture'] = True
                        assess_foreign_policy(fields['uplink'],
                            mode=fields.get('capture_profile', 'full-wide-tun'), require_guard=True,
                            allow_stopped_local_display_transition=True,
                            stale_capture_ok=stale, **options)
                        if inflight is not None:
                            need(_guard_policy.start_stop_quiet(inflight['facts'], _START_CGROUP, PROC), 'unexpected client cgroup process')
                        else:
                            _settled_cgroup_members()
                    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                        proof_failure = error
                    proof_generation = get_generation(gen)
                    if proof_generation == after:
                        if proof_failure is not None:
                            raise proof_failure
                        return DEFERRED
                    after = proof_generation
                else:
                    if removed_owned_tun:
                        need(not any(name == 'aegis-tun0' for _, name in links_after),
                             'stopped TUN reappeared during policy read')
                        owned_tun_stop_proven()
                    # POLL_SECONDS is the generation-retry budget, not a deadline for the existing bounded
                    # policy commands. A retry begun before that boundary may finish later. Its complete
                    # fresh proof is valid only under this unchanged kernel generation and the same
                    # revalidated guard owner, exactly like the first pass.
                    accepted = True
            if accepted and read_retry_deadline is not None:
                need(time.monotonic() <= read_retry_deadline, 'policy read retry budget exhausted')
        if accepted:
            # The guard owner was revalidated on exit above. No extra nft read
            # and no work under either lock: only these already-read bytes.
            _refresh_baseline(baseline, rulesets, links_after)
            # The shutdown-only baseline has a closed four-field contract.
            # The live event loop explicitly opts in to membership tracking.
            if baseline is not None and 'cgroup' in baseline:
                baseline['cgroup'] = admitted_cgroup
            _device_stop_reset()
            return proof
        # The scheduling interval does not expire the initial full snapshot. Start the same bounded retry
        # window at the first observed mutation, after releasing/revalidating that read's original guard
        # owner. This permits one fresh proof even when the initial complete read took >1s. Further
        # mutations share this deadline and the existing three-pass cap. Stable unsafe input still raises
        # above immediately, without a retry.
        now = time.monotonic()
        print(json.dumps({'event':'foreign_policy_retry','attempt':attempt + 1,
            'nft_changed':before != after,'owned_tun_removed':link_transition,
            'pid1_transition':pid1_transition,'read_timeout':read_timeout,
            'snapshot_ns':time.monotonic_ns() - snapshot_started,
            'monotonic_ns':time.monotonic_ns()},sort_keys=True),file=sys.stderr,flush=True)
        if read_timeout:
            if read_retry_deadline is None:
                read_retry_deadline = now + READ_RETRY_BUDGET
            need(attempt < 2 and now < read_retry_deadline,
                 'policy read retry budget exhausted')
            # Each failed reader and all prefetched siblings have been reaped.
            # Retry the entire proof with the guard still armed; never reuse its
            # output or refresh a baseline from the failed assessment.
            continue
        if retry_deadline is None:
            retry_deadline = now + POLL_SECONDS
        need(attempt < 2 and now < retry_deadline,
             'netfilter generation did not stabilize within poll budget')
    raise AssertionError('unreachable assessment retry')


# Design B+ (r20): shutdown-aware refusal classification.
#
# A refusal is recorded and revoked exactly as before unless PID1 itself proves a real terminal shutdown
# (reboot, poweroff, halt or kexec) and no client grant is live. While that proof holds the monitor is
# silent: no file, kernel, stdout or journal write and no lock, so a manager stopping inside the shutdown
# leaves no false sticky drift. The guard has no stop job and its kernel deny stays until systemd-shutdown;
# the next boot reassesses before any bind. Positive evidence that the deny was loosened inside the window
# (the tripwire) is still recorded, and revoke re-applies the deny.


def _trace(event, **fields):
    """No-op seam. Never on a decision path; the product writes nothing here."""
    return None


@contextlib.contextmanager
def _ruleset_capture():
    """Keep the bytes of the assessment's own ruleset reads; no extra read."""
    captured = []
    original = _foreign_policy.run

    def capture(*argv):
        raw = original(*argv)
        if tuple(argv) == RULESET_ARGV:
            captured.append(raw)
        return raw
    _foreign_policy.run = capture
    try:
        yield captured
    finally:
        _foreign_policy.run = original


def _pid1_exe_is_shutdown():
    """PID1 has exec'd systemd-shutdown: no manager, job or cancel remains."""
    try:
        return os.readlink('/proc/1/exe') in SHUTDOWN_EXES
    except OSError:
        return False


def _pid1_read(*argv):
    result = subprocess.run(('/usr/bin/systemctl', *argv), capture_output=True,
                            stdin=subprocess.DEVNULL, timeout=PID1_READ_SECONDS,
                            check=False, env=dict(READ_ENV))
    need(result.returncode == 0 and len(result.stdout) <= PID1_OUTPUT_BOUND,
         'PID1 shutdown readback unavailable')
    return result.stdout.decode('ascii')


def _system_state():
    text = _pid1_read('show', '-p', 'SystemState')
    need(text.startswith('SystemState=') and text.endswith('\n') and
         text.count('\n') == 1 and text[len('SystemState='):-1] in SYSTEM_STATES,
         'PID1 SystemState readback')
    return text


def shutdown_verdict():
    """Return 'confirmed', 'denied' or 'unknown'. Read-only; grants nothing.

    confirmed: PID1 is systemd-shutdown, or SystemState is exactly 'stopping',
    exactly one of reboot/poweroff/halt/kexec.target is pending (start job)
    or reached, no soft-reboot or exit target is pending or reached, and
    SystemState is unchanged after the reads. denied: any other complete
    readback (running, degraded, maintenance, starting, a cancelled, failed
    or conflicting terminal job, soft-reboot, two terminal targets). unknown:
    a failed, slow or malformed readback, or SystemState offline/unknown.
    """
    if _pid1_exe_is_shutdown():
        return 'confirmed'
    try:
        first = _system_state()
        value = first[len('SystemState='):-1]
        if value in ('offline', 'unknown'):
            return 'unknown'
        if value != 'stopping':
            return 'denied'
        # Only the six shutdown targets are listed, so many stop jobs with
        # long unit names cannot push this readback past its bound.
        jobs = _pid1_read('list-jobs', '--no-legend', '--plain', '--full',
                          '--no-pager', '--', *SHUTDOWN_TARGETS)
        ids, units, pending = set(), set(), set()
        for line in jobs.splitlines():
            row = line.split()
            need(len(row) == 4 and re.fullmatch('[1-9][0-9]*', row[0]) is not None and
                 row[0] not in ids and row[1] in SHUTDOWN_TARGETS and
                 row[1] not in units and row[3] in ('waiting', 'running'),
                 'PID1 shutdown job row')
            ids.add(row[0])
            units.add(row[1])
            if row[2] == 'start':
                pending.add(row[1])
        reached, seen = set(pending), []
        text = _pid1_read('show', *SHUTDOWN_TARGETS, '-p', 'Id', '-p', 'ActiveState')
        for block in text.strip('\n').split('\n\n'):
            facts = dict(line.split('=', 1) for line in block.split('\n'))
            need(set(facts) == {'Id', 'ActiveState'}, 'PID1 target readback')
            seen.append(facts['Id'])
            if facts['ActiveState'] in ('active', 'activating'):
                reached.add(facts['Id'])
        need(sorted(seen) == list(SHUTDOWN_TARGETS), 'PID1 target readback')
        if (reached & NONTERMINAL_SHUTDOWN_TARGETS or
                len(reached & TERMINAL_TARGETS) != 1):
            return 'denied'
        # PID1 may have moved on during the reads: the answer must still hold.
        return 'confirmed' if _system_state() == first else 'unknown'
    except Exception:
        return 'unknown'


def _items(value):
    """nft JSON as (kind, object) pairs; metainfo is dropped."""
    need(type(value) is dict and set(value) == {'nftables'} and
         type(value['nftables']) is list, 'nft JSON shape')
    items = []
    for item in value['nftables']:
        need(type(item) is dict and len(item) == 1, 'nft JSON item')
        kind, obj = next(iter(item.items()))
        need(type(kind) is str and type(obj) is dict, 'nft JSON item')
        if kind != 'metainfo':
            items.append((kind, obj))
    return items


def _nft_items(argv):
    result = subprocess.run(argv, capture_output=True, stdin=subprocess.DEVNULL,
                            timeout=NFT_READ_SECONDS, check=False, env=dict(READ_ENV))
    need(result.returncode == 0, 'nft readback unavailable')
    return _items(decode(result.stdout))


def _owner(kind, obj):
    return (obj.get('family'), obj.get('name') if kind == 'table' else obj.get('table'))


def _is_cgroupv2(left):
    return (type(left) is dict and type(left.get('socket')) is dict and
            left['socket'].get('key') == 'cgroupv2')


def _cgroup_id(value):
    """nft prints a cgroupv2 operand as its path, or as its id once pruned."""
    if type(value) is int and value > 0:
        return value
    need(type(value) is str and 0 < len(value) <= 4096, 'guard cgroup operand')
    if re.fullmatch('[1-9][0-9]*', value):
        return int(value)
    parts = value.split('/')
    need('\0' not in value and '' not in parts and '.' not in parts and '..' not in parts,
         'guard cgroup operand')
    return os.stat('/sys/fs/cgroup/' + value, follow_symlinks=False).st_ino


def _canonical(value):
    """Comparison form: no handle, index or counter values; cgroup ids."""
    if type(value) is list:
        return [_canonical(item) for item in value]
    if type(value) is dict:
        match = value.get('match') if set(value) == {'match'} else None
        if type(match) is dict and _is_cgroupv2(match.get('left')):
            body = {key: _canonical(item) for key, item in match.items() if key != 'right'}
            body['right'] = ['cgroupv2-id', _cgroup_id(match.get('right'))]
            return {'match': body}
        return {key: (None if key == 'counter' else _canonical(item))
                for key, item in value.items() if key not in ('handle', 'index')}
    return value


def _rule_row(obj):
    """(canonical text, ends in accept) of one rule; its chain is the key."""
    row = _canonical({key: item for key, item in obj.items() if key != 'chain'})
    expr = row.get('expr')
    accept = type(expr) is list and bool(expr) and expr[-1] == {'accept': None}
    return (json.dumps(row, sort_keys=True, separators=(',', ':')), accept)


class _Loosened(Exception):
    """Positive evidence that the owned deny lost a restriction."""


def _guard_rules(items):
    """Rule objects per guard chain; _Loosened on any non-product shape.

    Baseline-free: the table is missing or carries flags (dormant) or other
    fields, holds an object kind the product never renders (named set, map,
    counter, flowtable...), its chains differ from the four fixed base chains
    (type, hook, priority, policy), or a terminal output/forward/postroute
    drop is gone.
    """
    rows = [(kind, obj) for kind, obj in items if _owner(kind, obj) == ('inet', GUARD_TABLE)]
    tables = [obj for kind, obj in rows if kind == 'table']
    if len(tables) != 1 or not set(tables[0]) <= GUARD_TABLE_KEYS:
        raise _Loosened('guard table')
    chains, rules = {}, {name: [] for name in GUARD_CHAINS}
    for kind, obj in rows:
        if kind == 'table':
            continue
        if kind == 'chain' and obj.get('name') not in chains and set(obj) <= GUARD_CHAIN_KEYS:
            chains[obj.get('name')] = tuple(obj.get(key) for key in ('type', 'hook', 'prio', 'policy'))
        elif kind == 'rule' and obj.get('chain') in rules:
            rules[obj['chain']].append(obj)
        else:
            raise _Loosened('guard object')
    if chains != GUARD_CHAINS:
        raise _Loosened('guard chains')
    for name in GUARD_TERMINAL_DROPS:
        tail = rules[name][-1:]
        if not tail or _canonical(tail[0].get('expr')) not in (
                [{'counter': None}, {'drop': None}], [{'drop': None}]):
            raise _Loosened('guard terminal drop')
    return rules


def _guard_view(items):
    return {name: [_rule_row(obj) for obj in objs]
            for name, objs in _guard_rules(items).items()}


def _only_accepts_removed(current, assessed):
    """current keeps the assessed order and every dropped row ended in accept."""
    position = 0
    for row in current:
        while position < len(assessed) and assessed[position][0] != row[0]:
            if not assessed[position][1]:
                return False
            position += 1
        if position == len(assessed):
            return False
        position += 1
    return all(row[1] for row in assessed[position:])


def guard_loosened(items, assessed):
    """True only on positive evidence that the guard lost a restriction.

    Removing accept rules (the client grant, a stopped manager's DHCP
    exception) is restrictive. Any non-product shape, an added or reordered
    rule, or a removed rule that does not end in accept is loosening. Without
    a usable comparison (no baseline, a cgroup pruned between nft's read and
    this stat) only the baseline-free checks decide.
    """
    try:
        rules = _guard_rules(items)
    except _Loosened:
        return True
    if assessed is None:
        return None
    try:
        current = {name: [_rule_row(obj) for obj in objs] for name, objs in rules.items()}
    except Exception:
        return None
    return not all(_only_accepts_removed(current[name], assessed.get(name, []))
                   for name in GUARD_CHAINS)


def _reroute_view(items):
    """Base chains outside the guard that can move a packet after the guard
    accepted it (route or nat at output; any ingress/egress or netdev hook),
    each with its exact chain object and canonical rule rows."""
    chains = {}
    for kind, obj in items:
        if kind != 'chain' or 'hook' not in obj or _owner(kind, obj) == ('inet', GUARD_TABLE):
            continue
        if (obj.get('family') == 'netdev' or obj.get('hook') in ('ingress', 'egress') or
                (obj.get('hook') == 'output' and
                 (obj.get('type') in ('route', 'nat') or
                  type(obj.get('prio')) is int and obj['prio'] >= 2147483647))):
            key = (obj.get('family'), obj.get('table'), obj.get('name'))
            need(key not in chains, 'duplicate rerouting chain')
            chains[key] = (json.dumps(obj, sort_keys=True, separators=(',', ':')), [])
    for kind, obj in items:
        key = (obj.get('family'), obj.get('table'), obj.get('chain'))
        if kind == 'rule' and key in chains:
            chains[key][1].append(_rule_row(obj)[0])
    return chains


def _subsequence(current, assessed):
    remaining = iter(assessed)
    return all(any(row == old for old in remaining) for row in current)


def reroute_loosened(items, assessed):
    """True on a rerouting chain or rule absent from the last assessed ruleset.

    The r18 assessment refuses every foreign non-filter chain, so a new one
    inside the window is never admitted state. Without a baseline only the
    product-owned redirect/witness tables are admitted by name.
    """
    try:
        current = _reroute_view(items)
    except Exception:
        return None
    for key, (chain, rows) in current.items():
        if assessed is None:
            if key[:2] in OWNED_TABLES:
                continue
            return True
        if key not in assessed or assessed[key][0] != chain or \
                not _subsequence(rows, assessed[key][1]):
            return True
    return False


def links_loosened(uplink):
    """True only when the product's own link reader names a netfilter bypass."""
    if type(uplink) is not str:
        return None
    try:
        check_links(uplink)
    except ForeignPolicyRefused as error:
        # Subclasses (unavailable input, changed snapshot) are never evidence.
        if type(error) is ForeignPolicyRefused and len(error.args) == 1 and \
                error.args[0] in LINK_BYPASS_REASONS:
            return True
        return None
    except Exception:
        return None
    return False


def link_names_loosened(fields, assessed):
    """True when a protected link name now names another link.

    The deny accepts by interface name (lo, the capture TUN, the uplink's
    DHCP/ND/management replies). A recreated or renamed link carrying one of
    those names after the last assessment is positive evidence. Without a
    baseline, a capture-interface name that is not a TUN device is.
    """
    names = {'lo', 'aegis-tun0'}
    for key in ('uplink', 'capture_interface'):
        if type(fields.get(key)) is str:
            names.add(fields[key])
    try:
        current = link_identities()
    except Exception:
        return None
    if assessed is not None:
        return any(name in names and (index, name) not in assessed for index, name in current)
    captures = {'aegis-tun0', fields.get('capture_interface')}
    for index, name in current:
        if name not in captures:
            continue
        base = SYS_CLASS_NET / name
        try:
            flags = int((base / 'tun_flags').read_text().strip(), 16)
        except FileNotFoundError:
            try:
                same = int((base / 'ifindex').read_text().strip()) == index
            except (OSError, ValueError):
                same = False
            if same:
                return True
            continue
        except (OSError, ValueError):
            return None
        if flags & 0x3 != 0x1:
            return True
    return False


def live_client_grant(items):
    """False only when no guard rule names a live non-manager cgroup.

    A cgroup removed after its grant is printed by nft as its id; nothing
    can match it any more. None (unreadable) is never proof of no grant.
    """
    if items is None:
        return None
    for kind, obj in items:
        if kind != 'rule' or _owner(kind, obj) != ('inet', GUARD_TABLE):
            continue
        if type(obj.get('expr')) is not list:
            return None
        for statement in obj['expr']:
            match = statement.get('match') if type(statement) is dict else None
            if type(match) is not dict or not _is_cgroupv2(match.get('left')):
                continue
            right = match.get('right')
            if (type(right) is int and right > 0) or (
                    type(right) is str and re.fullmatch('[1-9][0-9]*', right)):
                continue
            if type(right) is not str or right.startswith('/') or '..' in right.split('/'):
                return None
            if right in MANAGER_CGROUPS:
                continue
            if os.path.isdir('/sys/fs/cgroup/' + right):
                return True
    return False


def _window_view():
    """(items, complete): the ruleset, else the guard table, else a proven absence."""
    try:
        return _nft_items(RULESET_ARGV), True
    except Exception:
        pass
    try:
        return _nft_items(GUARD_ARGV), False
    except Exception:
        pass
    try:
        tables = _nft_items(TABLES_ARGV)
    except Exception:
        return None, False
    if any(kind == 'table' and _owner(kind, obj) == ('inet', GUARD_TABLE) for kind, obj in tables):
        return None, False
    return tables, False


def _freeze_fields():
    try:
        fields = state()[1]
    except Exception:
        return {}
    return {key: fields.get(key) for key in ('uplink', 'capture_interface')}


def tripwire(items, complete, baseline, fields):
    """Name of the first check with positive evidence, else None.

    Every failed or partial read is no evidence; nothing here raises.
    """
    checks = []
    if items is not None:
        checks.append(('guard', lambda: guard_loosened(items, baseline.get('guard'))))
        if complete:
            checks.append(('reroute', lambda: reroute_loosened(items, baseline.get('reroute'))))
    checks.append(('links', lambda: links_loosened(fields.get('uplink'))))
    checks.append(('link_names', lambda: link_names_loosened(fields, baseline.get('links'))))
    for name, check in checks:
        try:
            if check() is True:
                return name
        except Exception:
            pass
    return None


def _refresh_baseline(baseline, rulesets, links):
    """Last good tripwire baseline from an admitted proof's own snapshot."""
    if baseline is None or not rulesets:
        return
    raw = rulesets[-1]
    if raw == baseline.get('raw') and links == baseline.get('links'):
        return
    try:
        items = _items(decode(raw))
        guard = _guard_view(items)
        reroute = _reroute_view(items)
    except Exception:
        return  # a failed capture never clears or weakens the last good one
    baseline.update(raw=raw, guard=guard, reroute=reroute, links=links)


def shutdown_freeze(baseline):
    """Classify one refusal. Return (reason, frozen): why it must be recorded now.

    A live or unprovable client grant returns first, from one nft read and
    before any PID1 read, so a slow or hung PID1 cannot delay that revoke.
    Only without a grant is PID1 asked. While PID1 keeps confirming a real
    terminal shutdown and the tripwire stays silent this never returns: no
    assessment, revoke, kernel or file write, no stdout/journal output and
    no lock. systemd-shutdown's SIGTERM then ends the process; PID1 is no
    longer a manager, so no ExecStopPost runs. A grant seen again at freeze
    entry, a cancelled, failed or conflicting shutdown, isolate/rescue or
    soft-reboot, an unreadable PID1 or tripwire evidence returns, and the
    caller records the suppressed refusal; nothing is re-assessed or cleared.
    Unreadable PID1 is counted from the first unknown verdict: 1 s first and
    5 s inside a window, plus the 2 s bound of each systemctl read, so about
    4.5 s at most before a no-grant refusal is recorded.
    """
    fields = _freeze_fields()
    items, _complete = _window_view()
    if live_client_grant(items) is not False:
        _trace('not_shutdown', reason='grant')
        return 'grant', False
    unknown_since = None
    limit = FIRST_UNKNOWN_SECONDS
    frozen = False
    while True:
        verdict = shutdown_verdict()
        if verdict == 'confirmed':
            unknown_since = None
            items, complete = _window_view()
            if not frozen:
                # Suppress only when no client grant can still pass the guard;
                # a grant may have appeared while PID1 was being read.
                if live_client_grant(items) is not False:
                    _trace('not_shutdown', reason='grant')
                    return 'grant', False
                frozen = True
                limit = FREEZE_UNKNOWN_SECONDS
                _trace('freeze_enter')
            hit = tripwire(items, complete, baseline, fields)
            if hit is not None:
                _trace('freeze_exit', reason='tripwire', check=hit)
                return 'tripwire', True
        elif verdict == 'denied':
            _trace('freeze_exit' if frozen else 'not_shutdown', reason='denied')
            return 'denied', frozen
        else:
            now = time.monotonic()
            if unknown_since is None:
                unknown_since = now
            elif now - unknown_since >= limit:
                _trace('freeze_exit' if frozen else 'not_shutdown', reason='unknown')
                return 'unknown', frozen
        time.sleep(FREEZE_POLL_SECONDS)


def rotation_stop_authorized():
    """A typed stopped successor may retire this generation's monitor only.

    The original registered coordinator OFD stays exclusive. The guardian
    independently checks complete deny and a bounded PID1 resume timer.
    """
    try:
        with guard_lock() as fd:
            if not _BORROW_CONTEXT or not _BORROW_CONTEXT.get('rotation'):
                return False
            actor_module()._own_source()
            helper = '/usr/local/lib/aegis/helpers/lib/aegis_auto_guardian.py'
            result = subprocess.run(['/usr/bin/python3','-I','-B',helper,
                'verify-rotation-monitor-stop',str(fd)], pass_fds=(fd,),
                capture_output=True, timeout=20)
            need(result.returncode == 0 and len(result.stdout) <= 4096,
                 'rotation monitor stop not proved')
            proof = decode(result.stdout)
            need(proof == {'schema':'aegis_rotation_monitor_quiesced_v1',
                 'intent_sha256':_BORROW_CONTEXT['rotation_intent_sha256'],
                 'deny_proven':True,'independent_resume_seconds':600},
                 'rotation monitor stop reply changed')
            print(json.dumps({'event':'quiesced_for_rotation',
                  'intent_sha256':proof['intent_sha256']}), flush=True)
            return True
    except Exception:
        # A malformed or unavailable quiescence proof always takes ordinary
        # revoke, including failures not expected by the normal parser.
        return False


def refusal_coordinates(error):
    """Closed source coordinates only; never exception text or parser input."""
    root=Path(__file__).resolve().parent
    sources={str(root/name):label for name,label in (
        ('aegis_auto_foreign_monitor.py','monitor'),
        ('aegis_auto_foreign_policy.py','foreign_policy'),
        ('aegis_auto_guard_policy.py','guard_policy'))}
    source='unknown';line=0;trace=error.__traceback__
    while trace is not None:
        label=sources.get(trace.tb_frame.f_code.co_filename)
        if label is not None and trace.tb_frame.f_code.co_name not in('need','_need') and 1<=trace.tb_lineno<=10000:
            source=label;line=trace.tb_lineno
        trace=trace.tb_next
    result = {'event':'foreign_policy_refused','source':source,'line':line}
    # A fixed phrase from our own PolicyRefused, never parser input or a rule.
    # Anything outside this alphabet is dropped, including the sentinel tests.
    inner = getattr(error, 'inner', None)
    if type(inner) is str and re.fullmatch(r'[a-z0-9 ]{1,80}', inner):
        result['check'] = inner
    if isinstance(error,ActorIdentityRefused):
        result.update(actor_kind=error.actor_kind,identity_failure=error.identity_failure)
    if isinstance(error,PolicyInputUnavailable):
        result.update(policy_input=error.command_tag, input_failure=error.failure_tag,
                      input_exit=error.exit_status)
    if isinstance(error,PolicySnapshotChanged):
        result.update(snapshot_first_sha256=error.first_sha256,
                      snapshot_second_sha256=error.second_sha256,
                      snapshot_changed_index=error.changed_index,
                      snapshot_first_kind=error.first_kind,
                      snapshot_second_kind=error.second_kind,
                      snapshot_foreign_changed=error.foreign_changed,
                      snapshot_owned_changes=error.owned_changes)
        for name in ('generation_before', 'generation_after'):
            value = getattr(error, name, None)
            if type(value) is int and 0 <= value <= 0xffffffff:
                result[name] = value
    return result


def _bpf_call(command, raw):
    """Read-only BPF syscall, with room for modern output union extensions."""
    number = {'x86_64': 321, 'aarch64': 280}.get(os.uname().machine)
    if number is None:
        raise OSError(errno.ENOSYS, 'unsupported bpf syscall architecture')
    need(len(raw) <= 256, 'BPF attribute bound')
    buf = ctypes.create_string_buffer(raw.ljust(256, b'\0'))
    result = _LIBC.syscall(ctypes.c_long(number), ctypes.c_int(command),
                           ctypes.byref(buf), ctypes.c_uint(256))
    if result < 0:
        raise OSError(ctypes.get_errno(), 'BPF tripwire input unavailable')
    return result, buf.raw[:256]


def _bpf_link_inventory():
    """Full live ID tuple; forbidden link types alarm even without a baseline."""
    deadline = time.monotonic() + POLL_SECONDS
    for attempt in range(3):
        try:
            return _bpf_link_inventory_once()
        except FileNotFoundError:
            # A link can disappear between GET_NEXT_ID and GET_FD_BY_ID.
            # Discard the partial census and restart, never publish it as empty.
            if attempt == 2 or time.monotonic() >= deadline:
                raise
    raise AssertionError('unreachable BPF link inventory retry')


def _bpf_link_inventory_once():
    current = 0
    ids = []
    for _ in range(16384):
        try:
            _, raw = _bpf_call(31, struct.pack('=III', current, 0, 0))
        except OSError as error:
            if error.errno == errno.ENOENT:
                return tuple(ids)
            raise
        next_id = struct.unpack_from('=I', raw, 4)[0]
        need(next_id > current, 'BPF link inventory did not advance')
        current = next_id
        ids.append(current)
        fd, _ = _bpf_call(30, struct.pack('=III', current, 0, 0))
        try:
            info = ctypes.create_string_buffer(256)
            _, raw = _bpf_call(15, struct.pack('=IIQ', fd, 256, ctypes.addressof(info)))
            need(struct.unpack_from('=I', raw, 4)[0] >= 4, 'BPF link info truncated')
            need(struct.unpack_from('=I', info.raw)[0] not in (6, 10, 11, 13),
                 'XDP/netfilter/TCX/netkit BPF link')
        finally:
            os.close(fd)
    raise ValueError('BPF link inventory bound')


def _bpf_interface_inventory():
    # BPF_PROG_ATTACH can attach TCX/netkit without allocating any bpf_link.
    # Query live protected ifindexes on every tick, not just global link IDs.
    _, fields = state()
    names = {'lo', fields['uplink']}
    links = link_identities()
    need(names <= {name for _, name in links}, 'protected BPF interface missing')
    names.add('aegis-tun0')  # optional only when no capture interface exists
    values = []
    for index, name in sorted(links):
        if name not in names:
            continue
        for attach in (37, 46, 47, 54, 55):
            try:
                _, raw = _bpf_call(16, struct.pack('=IIIIQII', index, attach, 0, 0, 0, 0, 0))
            except OSError as error:
                # Match the full policy's narrowly reviewed unsupported hooks.
                if (error.errno in (errno.EINVAL, errno.EOPNOTSUPP) or
                        attach in (54, 55) and error.errno == errno.ENXIO):
                    values.append((index, attach, 'unsupported'))
                    continue
                raise
            count = struct.unpack_from('=I', raw, 24)[0]
            need(count == 0, 'BPF program attached to protected interface')
            values.append((index, attach, count, struct.unpack_from('=Q', raw, 56)[0]))
    return tuple(values)


def _legacy_getsockopt(sock, level, option, raw):
    buf = ctypes.create_string_buffer(raw, len(raw))
    size = ctypes.c_uint(len(raw))
    if _LIBC.getsockopt(ctypes.c_int(sock.fileno()), ctypes.c_int(level), ctypes.c_int(option),
                        ctypes.byref(buf), ctypes.byref(size)) < 0:
        raise OSError(ctypes.get_errno(), 'legacy table query unavailable')
    need(size.value == len(raw), 'legacy table query truncated')
    return buf.raw


def _legacy_inventory(files):
    """GET_INFO + GET_ENTRIES, excluding only per-rule traffic counters.

    UAPI ip{,6}_tables.h, native 64-bit x86_64/aarch64 layouts. Never invoke
    iptables-save here. A race, unsupported ABI or denied read is an alarm.
    """
    need(os.uname().machine in ('x86_64', 'aarch64'), 'unsupported legacy table ABI')
    values = []
    total_count = total_size = 0
    for family, level, names, next_at, counters_at, header in (
            (socket.AF_INET, socket.IPPROTO_IP, files[2], 90, 96, 112),
            (socket.AF_INET6, socket.IPPROTO_IPV6, files[3], 142, 152, 168)):
        tables = names.splitlines() if names is not None else []
        need(len(tables) <= 64 and len(set(tables)) == len(tables), 'legacy table inventory bound')
        if not tables:
            continue
        with socket.socket(family, socket.SOCK_RAW, socket.IPPROTO_RAW) as sock:
            for name in tables:
                need(re.fullmatch(rb'[A-Za-z0-9_]{1,31}', name), 'legacy table name invalid')
                info = _legacy_getsockopt(sock, level, 64, name.ljust(84, b'\0'))
                count, size = struct.unpack_from('=II', info, 76)
                need(count <= 65536 and size <= 4 << 20, 'legacy entries bound')
                total_count += count
                total_size += size
                # Shared across all tables/families, checked before allocation,
                # parsing or hashing. Unavailable tripwire => full checks at 1 Hz.
                need(total_count <= 8192 and total_size <= 1 << 20, 'legacy hash budget')
                raw = _legacy_getsockopt(sock, level, 65,
                    name.ljust(32, b'\0') + struct.pack('=I', size) + b'\0' * (4 + size))
                entries = bytearray(raw[40:])
                offset = 0
                for _ in range(count):
                    need(len(entries) - offset >= header, 'legacy entry truncated')
                    step = struct.unpack_from('=H', entries, offset + next_at)[0]
                    need(header <= step <= len(entries) - offset and step % 8 == 0,
                         'legacy entry offset invalid')
                    entries[offset + counters_at:offset + counters_at + 16] = b'\0' * 16
                    offset += step
                need(offset == size, 'legacy entry count differs')
                values.append((family, name, info, hashlib.sha256(entries).digest()))
    return tuple(values)


def _quiet_snapshot(baseline):
    """No forks, no admissions: compare only with a successful proof's inputs."""
    cgroup = baseline.get('cgroup')
    if cgroup is not None:
        path, _members = cgroup
        members = frozenset((pid, identity[1]) for pid, identity in _cgroup_processes(path).items())
        cgroup = path, members
    values = []
    for index, path in enumerate(QUIET_FILES):
        try:
            values.append(path.read_bytes())
        except FileNotFoundError:
            # xtables proc entries legitimately do not exist before module load.
            if index < 2:
                raise
            values.append(None)
    return {'cgroup': cgroup, 'files': tuple(values), 'bpf': _bpf_link_inventory(),
            'attachments': _bpf_interface_inventory(), 'legacy': _legacy_inventory(values)}


def _open_policy_inotify():
    try:
        init = _LIBC.inotify_init1
        add = _LIBC.inotify_add_watch
    except AttributeError as error:
        raise OSError(errno.ENOSYS, 'inotify unavailable') from error
    init.argtypes = (ctypes.c_int,)
    init.restype = ctypes.c_int
    add.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
    add.restype = ctypes.c_int
    fd = init(os.O_NONBLOCK | os.O_CLOEXEC)
    if fd < 0:
        raise OSError(ctypes.get_errno(), 'inotify init unavailable')
    try:
        # MODIFY, ATTRIB, CLOSE_WRITE, MOVED_{FROM,TO}, CREATE, DELETE,
        # DELETE_SELF, MOVE_SELF; ONLYDIR | DONT_FOLLOW. Never watch reads.
        mask = 0x00000fce | 0x01000000 | 0x02000000
        for path in POLICY_WATCH_DIRS:
            if add(fd, os.fsencode(path), mask) < 0:
                raise OSError(ctypes.get_errno(), 'inotify watch unavailable')
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read_policy_inotify(fd):
    data = os.read(fd, 65536)
    need(bool(data), 'inotify closed')
    offset = 0
    masks = 0
    while offset < len(data):
        need(len(data) - offset >= 16, 'inotify truncated header')
        _wd, mask, _cookie, size = struct.unpack_from('=iIII', data, offset)
        need(size <= len(data) - offset - 16, 'inotify truncated name')
        masks |= mask
        offset += 16 + size
    return masks


def _ack_mount_watch(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    # mounts_poll acknowledges the event in select itself (Linux
    # fs/proc_namespace.c). Reading verifies the input; consume a bounded table.
    total = 0
    while True:
        raw = os.read(fd, 65536)
        if not raw:
            break
        total += len(raw)
        need(total <= 4 << 20, 'mount inventory bound')
    need(total > 0, 'mount inventory empty')


def _open_mount_watch():
    fd = os.open(PROC / 'self/mountinfo', os.O_RDONLY | os.O_CLOEXEC)
    try:
        _ack_mount_watch(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def monitor():
    need(os.geteuid() == 0, 'root required')
    nft = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, 12)
    rtn = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, 0)
    gen = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, 12)
    # NFNLGRP_NFTABLES=7; RTMGRP_LINK=1, RTMGRP_TC=8. Subscription is live
    # before the first snapshot, including events queued during that snapshot.
    nft.bind((0, 1 << 6))
    rtn.bind((0, 1 | 8))
    gen.bind((0, 0))
    # Subscribe to filesystem changes too, before the first snapshot. Missing
    # paths/API/permissions are not silence: retain the old 1 Hz full backstop.
    try:
        notify = _open_policy_inotify()
    except OSError:
        notify = None
    try:
        mount = _open_mount_watch()
    except (OSError, ValueError):
        mount = None
    try:
        return _monitor_loop(nft, rtn, gen, notify, mount)
    finally:
        if mount is not None:
            os.close(mount)


def _monitor_loop(nft, rtn, gen, notify, mount=None):
    watches = [notify]
    try:
        return _monitor_events(nft, rtn, gen, watches, mount)
    finally:
        if watches[0] is not None:
            os.close(watches[0])


def _projection_view(proof):
    """Identity of an admitted proof. ufw_enabled is not a projection change.

    Enabling or disabling UFW does not alter the reviewed administrative bytes.
    A successful assessment is already filter-only; only that admission may
    replace the previous proof. An unacceptable policy never returns a proof.
    """
    if type(proof) is not dict or 'ufw_enabled' not in proof:
        return proof
    return tuple(sorted((key, proof[key]) for key in proof if key != 'ufw_enabled'))


def _monitor_events(nft, rtn, gen, watches, mount):
    previous = None
    baseline = {'raw': None, 'guard': None, 'reroute': None, 'links': None, 'cgroup': None}
    next_poll = time.monotonic()
    next_quiet = next_poll
    quiet_baseline = None
    notify = watches[0]
    watch_ok = notify is not None
    # Lost watches never regain the slow interval in this monitor invocation,
    # even after re-subscription. Recovery restores events, not missed history.
    watch_reliable = watch_ok and mount is not None
    rewatch = not watch_ok
    event_deadline = None
    while True:
        now = time.monotonic()
        due = min(next_poll, next_quiet,
                  event_deadline if event_deadline is not None else next_poll)
        readers = [nft, rtn] + ([notify] if watch_ok else [])
        # mountinfo always reports readable. Mount mutations signal POLLPRI /
        # POLLERR, i.e. select's exceptional set; never put it in readers.
        ready, _, mounts = select.select(readers, [], [mount] if mount is not None else [],
                                         max(0, due - now))
        if mounts:
            if event_deadline is None:
                event_deadline = time.monotonic() + MAX_DEBOUNCE
            rewatch = True
            try:
                _ack_mount_watch(mount)
            except (OSError, ValueError):
                mount = None
                watch_reliable = False
                next_poll = 0
        for sock in ready:
            try:
                if sock == notify:
                    masks = _read_policy_inotify(notify)
                    # Q_OVERFLOW is an immediate proof, not a debounce. A lost
                    # directory watch also disables the slow backstop forever.
                    if masks & (IN_Q_OVERFLOW | IN_WATCH_LOST):
                        next_poll = 0
                    if masks & IN_WATCH_LOST:
                        watch_ok = False
                        watch_reliable = False
                        rewatch = True
                else:
                    data, _, flags, _ = sock.recvmsg(MAX_INPUT)
                    if not data or flags & socket.MSG_TRUNC:
                        next_poll = 0
            except (OSError, ValueError):
                # ENOBUFS and all other socket errors force an immediate full
                # assessment; none can be treated as 'no events'.
                next_poll = 0
                if sock == notify:
                    watch_ok = False
                    watch_reliable = False
                    rewatch = True
            if event_deadline is None:
                event_deadline = time.monotonic() + MAX_DEBOUNCE
        now = time.monotonic()
        if rewatch and (now >= next_quiet or now >= next_poll or
                        event_deadline is not None and now >= event_deadline):
            if notify is not None:
                os.close(notify)
                notify = watches[0] = None
            try:
                notify = watches[0] = _open_policy_inotify()
                watch_ok = True
                rewatch = False
            except OSError:
                watch_ok = False
                watch_reliable = False
        if now >= next_quiet:
            try:
                observed = _quiet_snapshot(baseline)
                if quiet_baseline is not None and observed != quiet_baseline and event_deadline is None:
                    event_deadline = now + MAX_DEBOUNCE
            except (OSError, ValueError):
                # Even a newly unavailable input must not wait for the 30s poll.
                next_poll = 0
            next_quiet = now + QUIET_POLL_SECONDS
        if now < next_poll and (event_deadline is None or now < event_deadline):
            continue
        check_started=time.monotonic()
        try:
            # Capture BEFORE the proof. Reading afterwards could silently admit
            # a BPF link/sysctl mutation in the proof-to-tripwire gap.
            candidate = _quiet_snapshot(baseline)
        except (OSError, ValueError):
            candidate = None
        try:
            proof = stable_assessment(gen, baseline)
            if proof is None:
                return
            if proof is DEFERRED:
                # Bounded device-role stop window: poll again shortly.
                next_poll = check_started + 0.25
                event_deadline = None
                continue
            if previous is not None and _projection_view(proof) != _projection_view(previous):
                # The new proof was admitted. Record it and keep guarding.
                # Revoke only when assessment itself refuses the policy.
                print(json.dumps({'event': 'safe_foreign_policy_drift',
                    'foreign_projection_sha256': proof.get('foreign_projection_sha256')
                    if type(proof) is dict else None}), flush=True)
            previous = proof
            _trace('assessment_ok')
        except Exception as error:
            if isinstance(error,TransitionRevoked):
                # The exact borrowed original OFD already performed the
                # durable restrictive block and product stop. Re-entering
                # guard_lock here could wait on that actor a second time.
                print(json.dumps(refusal_coordinates(error)),flush=True)
                return
            # Every exception class is a refusal. B+: classify it against PID1
            # before any durable or kernel action; only a confirmed terminal
            # shutdown without a live grant suppresses the record, and that
            # never returns while it holds. Every other outcome revokes.
            _trace('refusal', error=error)
            try:
                # Membership is a live-loop alarm, not part of B+'s closed
                # shutdown proof. Preserve that classifier's baseline shape.
                reason, frozen = shutdown_freeze({key: baseline[key] for key in
                                                  ('raw', 'guard', 'reroute', 'links')})
            except Exception:
                reason, frozen = 'classification_failed', False
            _trace('revoke', reason=reason, frozen=frozen)
            if frozen:
                # A window that did not end in systemd-shutdown, or a loosened
                # deny: the record must not depend on the guard lock that
                # revoke() takes next (an unknown holder would block it).
                try:
                    if state()[1]['armed'] == '1':
                        publish_drift(True)
                except Exception:
                    pass
            # The coordinates name the refusing check. Print them before the
            # stop as well: revoke() stops our client, and a journal that
            # only has the lines from inside revoke() does not name the check.
            try:print(json.dumps(refusal_coordinates(error)),flush=True)
            except (OSError,ValueError):pass
            try:
                revoke(leak_possible=True)
            finally:
                # Diagnostics follow the restrictive action and cannot mask
                # its result. The output contains no arbitrary error strings.
                try:print(json.dumps(refusal_coordinates(error)),flush=True)
                except (OSError,ValueError):pass
            # Sticky refusal: only explicit administrative recovery clears it.
            # With its durable record present PID1 must not respin this unit
            # (RestartPreventExitStatus=3); otherwise the restart re-assesses.
            try:
                if DRIFT.exists() and not DRIFT.is_symlink():
                    return 'sticky'
            except OSError:
                pass
            return
        if candidate is not None:
            candidate['cgroup'] = baseline.get('cgroup')
        quiet_baseline = candidate
        next_poll = check_started + (IDLE_POLL_SECONDS if candidate is not None and watch_reliable
                                    else QUIET_POLL_SECONDS)
        event_deadline = None


def consume_monitor_restart_nonce():
    """Spend the guard's one-shot restart nonce; True only for a live one.

    The rename is the single use: of two stops only one can claim the file,
    and the claimed copy is removed whatever it holds. Valid means this boot,
    inside its short monotonic window, with the fixed schema and a token.
    """
    parent = os.open(MONITOR_RESTART_NONCE.parent,
                     os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        claimed = '.foreign-monitor-restart-nonce-claimed-' + os.urandom(8).hex()
        try:
            os.rename(MONITOR_RESTART_NONCE.name, claimed, src_dir_fd=parent, dst_dir_fd=parent)
        except FileNotFoundError:
            return False
        try:
            raw = trusted_read(MONITOR_RESTART_NONCE.parent / claimed, 4096)
        finally:
            try:
                os.unlink(claimed, dir_fd=parent)
            except FileNotFoundError:
                pass
    finally:
        os.close(parent)
    try:
        row = json.loads(raw.decode('ascii'))
    except (UnicodeError, ValueError):
        return False
    boot = BOOT_ID_PATH.read_text(encoding='ascii').strip()
    now = time.monotonic_ns()
    return bool(
        type(row) is dict and set(row) == MONITOR_RESTART_NONCE_KEYS and
        row['schema'] == 'aegis_foreign_monitor_restart_nonce_v1' and
        row['unit'] == 'aegis-foreign-policy-monitor.service' and
        type(row['boot_id']) is str and row['boot_id'] == boot and
        type(row['token']) is str and MONITOR_RESTART_TOKEN.fullmatch(row['token']) is not None and
        type(row['created_monotonic_ns']) is int and
        type(row['deadline_monotonic_ns']) is int and
        0 < row['deadline_monotonic_ns'] - row['created_monotonic_ns'] <= MONITOR_RESTART_NONCE_WINDOW_NS and
        row['created_monotonic_ns'] <= now <= row['deadline_monotonic_ns'])


def monitor_stop():
    # A stop PID1 runs this for is never a clean shutdown: the monitor has no
    # stop job in a reboot/poweroff/halt/kexec transaction. Only the typed
    # rotation quiescence is exempt, and any exception class revokes.
    try:
        # Typed rotation exists only with an AUTO guardian; the device role must
        # not spend its stop budget waiting on the guard lock twice.
        authorized = (not _ordinary_without_auto_lease() and
                      rotation_stop_authorized() is True)
    except BaseException:
        authorized = False
    if authorized:
        return
    # Reloading this unit during a package restart of the client must not
    # record a foreign change. The handoff window alone is not that restart:
    # the guard arms a one-shot nonce just before `systemctl restart`, and
    # only the stop that claims it (spent first, whatever the handoff says)
    # skips revoke. Any other stop in the window revokes; a monitor that does
    # not come back is blocked by the guard. Not a ruleset exemption: the
    # process that starts next assesses as usual.
    try:
        claimed = consume_monitor_restart_nonce()
        if claimed is True and _foreign_policy._restart_handoff_row() is not None:
            return
    except Exception:
        pass
    revoke(leak_possible=True)


MAX_INPUT = 4 << 20
if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    commands=p.add_mutually_exclusive_group()
    commands.add_argument('--stopped', action='store_true')
    # Retired r19 handoff: the installed aegis-auto-clean-shutdown.service
    # still names this flag in ExecStop. It is accepted and inert (no lock,
    # read, write or PID1 call); the guard keeps its deny through shutdown.
    commands.add_argument('--shutdown-handoff', action='store_true')
    args = p.parse_args()
    try:
        if args.stopped:
            monitor_stop()
        elif not args.shutdown_handoff:
            if monitor() == 'sticky':
                raise SystemExit(3)
    except Exception:
        # A failing monitor is an alarm, never an implicit grant. systemd runs
        # the same bounded revoke path after abnormal exit and restarts it.
        raise SystemExit('foreign_policy_drift: monitor unavailable; leak_possible')
