#!/usr/bin/env python3
"""Read-only admission of foreign filtering policy; caller holds guard flock.

This module grants no packet permission. Unknown syntax and unavailable inputs
refuse admission. The four-chain guard remains independently installed on refusal.
"""
from __future__ import annotations

import collections
import contextlib
import copy
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import socket
import stat
import struct
import select
import subprocess
import sys
import threading
import time

MAX_INPUT = 4 << 20
IFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}\Z")
# Stock UFW's IPv6 hl/rt matches read headers (Linux xt_hl.c/ip6t_rt.c).
# Upper-case HL/ROUTE mutation targets remain outside XT_TARGET.
XT_MATCH = frozenset(('conntrack', 'state', 'limit', 'recent', 'hashlimit',
                      'addrtype', 'multiport', 'comment', 'pkttype', 'iprange',
                      'mac', 'tcp', 'udp', 'icmp', 'icmp6', 'icmpv6', 'hl', 'rt'))
XT_TARGET = frozenset(('REJECT', 'LOG'))
VERDICTS = frozenset(('accept', 'drop', 'return', 'continue'))
BUILTINS = frozenset(('INPUT', 'OUTPUT', 'FORWARD', 'PREROUTING', 'POSTROUTING'))
OWNED = frozenset(('aegis_device_guard', 'aegis_auto_redirect',
                   'aegis_auto_local_redirect', 'aegis_auto_witness',
                   'aegis_b14_gateway', 'aegis_b14_ports'))
STATE = Path('/var/lib/aegis-install/client/device-guard.conf')


class ForeignPolicyRefused(ValueError):
    """Input cannot prove a non-mutating, filter-only foreign policy."""


class PolicySnapshotChanged(ForeignPolicyRefused):
    """A failed proof with bounded fingerprints, never retained rule contents."""
    def __init__(self, first, second):
        super().__init__('ruleset changed during assessment')
        self.first_sha256 = digest(first)
        self.second_sha256 = digest(second)
        left = first.get('nftables') if type(first) is dict else None
        right = second.get('nftables') if type(second) is dict else None
        left = left if type(left) is list else [{'unknown': None}]
        right = right if type(right) is list else [{'unknown': None}]
        index = next((i for i, (a, b) in enumerate(zip(left, right)) if a != b),
                     min(len(left), len(right)))
        self.changed_index = index
        kinds = {'metainfo', 'table', 'chain', 'rule', 'set', 'element', 'map'}
        self.first_kind = self._kind(left, index, kinds)
        self.second_kind = self._kind(right, index, kinds)
        def partition(rows):
            owned = {(family, name): [] for family, name in
                     (('inet', 'aegis_device_guard'), ('inet', 'aegis_auto_witness'),
                      ('inet', 'aegis_b14_gateway'),
                      ('bridge', 'aegis_b14_ports'),
                      ('ip', 'aegis_auto_redirect'), ('ip', 'aegis_auto_local_redirect'))}
            foreign = []
            for item in rows:
                kind, body = next(iter(item.items())) if type(item) is dict and len(item) == 1 else ('', None)
                key = (body.get('family'), body.get('name') if kind == 'table' else body.get('table')) if type(body) is dict else None
                if key is not None and not all(type(part) is str for part in key):key = None
                if key in owned:owned[key].append(item)
                else:foreign.append(item)
            return owned, foreign
        owned_first, foreign_first = partition(left)
        owned_second, foreign_second = partition(right)
        self.foreign_changed = foreign_first != foreign_second
        self.owned_changes = [
            {'family': family, 'table': name,
             'first_sha256': digest(owned_first[(family, name)]),
             'second_sha256': digest(owned_second[(family, name)]),
             'first_rows': len(owned_first[(family, name)]),
             'second_rows': len(owned_second[(family, name)])}
            for family, name in owned_first
            if owned_first[(family, name)] != owned_second[(family, name)]]

    @staticmethod
    def _kind(rows, index, kinds):
        if index >= len(rows):return 'absent'
        row = rows[index]
        if type(row) is not dict or len(row) != 1:return 'unknown'
        kind = next(iter(row))
        return kind if kind in kinds else 'unknown'


POLICY_INPUT_TAGS = frozenset(('nft_ruleset', 'nft_guard_json', 'nft_guard_text',
    'nft_gateway_set_text', 'nft_gateway_table_text',
    'ip_links', 'tc_qdisc', 'tc_ingress', 'tc_egress', 'ufw_unit',
    'iptables_version', 'iptables_save', 'ip6tables_save',
    'iptables_legacy_save', 'ip6tables_legacy_save', 'unknown'))
POLICY_INPUT_FAILURES = frozenset(('missing_device', 'missing_file', 'dump_interrupted',
    'no_buffer', 'busy', 'permission', 'temporary', 'other'))


class PolicyInputUnavailable(ForeignPolicyRefused):
    def __init__(self, argv, status, errors):
        tag = {
            ('nft','--json','list','ruleset'):'nft_ruleset',
            ('nft','--json','list','table','inet','aegis_device_guard'):'nft_guard_json',
            ('nft','-a','list','table','inet','aegis_device_guard'):'nft_guard_text',
            ('nft','-a','list','set','inet','aegis_b14_gateway','live_ifindex'):'nft_gateway_set_text',
            ('nft','-a','list','table','inet','aegis_b14_gateway'):'nft_gateway_table_text',
            ('ip','-j','-d','link','show'):'ip_links',
            ('iptables','-V'):'iptables_version',
            ('iptables-save',):'iptables_save', ('ip6tables-save',):'ip6tables_save',
            ('iptables-legacy-save',):'iptables_legacy_save',
            ('ip6tables-legacy-save',):'ip6tables_legacy_save',
        }.get(tuple(argv), 'unknown')
        if argv[:4] == ('tc','-j','qdisc','show'):tag='tc_qdisc'
        if argv[:4] == ('tc','-j','filter','show') and argv[-1] in ('ingress','egress'):
            tag='tc_'+argv[-1]
        if argv[:3] == ('systemctl','show','ufw.service'):tag='ufw_unit'
        failure='other'
        for literal,kind in ((b'No such device','missing_device'),(b'Cannot find device','missing_device'),
            (b'No such file or directory','missing_file'),(b'Dump was interrupted','dump_interrupted'),
            (b'No buffer space available','no_buffer'),(b'Device or resource busy','busy'),
            (b'Permission denied','permission'),(b'Operation not permitted','permission'),
            (b'Resource temporarily unavailable','temporary')):
            if literal in errors:failure=kind;break
        self.command_tag=tag;self.failure_tag=failure
        self.exit_status=status if type(status)is int and -255<=status<=255 else 0
        super().__init__('policy_input_unavailable')


class CaptureInterfaceVanished(ForeignPolicyRefused):
    """The capture receipt names an aegis-tun0 that the kernel no longer lists.

    Still a refusal. Only the monitor's bounded device-role stop window may
    defer it, and it recognises it by this type, never by text or by the shape
    of an OSError (CHG-2026-11-14-21).
    """


def need(ok, reason):
    if not ok:
        raise ForeignPolicyRefused(reason)


# if_nametoindex() errors that can mean "no interface with this name": 3.14
# raises OSError(ENODEV) (ENXIO on some paths); CPython up to 3.13 raises a bare
# OSError('no interface with this name') whose errno is None, and only for a
# kernel index of 0. Neither is proof on its own.
_ABSENT_ERRNOS = (None, errno.ENODEV, errno.ENXIO)


def interface_index(name):
    """Kernel ifindex of `name`, or None when no interface has that name.

    Absence needs both signals (CHG-2026-11-14-21, reviewer_a review 14 Nov): an
    if_nametoindex() error whose errno says "no such device" (or the errno-less
    form of CPython <= 3.13) AND a kernel interface list (if_nameindex) that
    does not name the interface. A listed name, any other errno and a failed
    enumeration propagate as OSError: a refusal, never "vanished". Message
    text and exception shape are not used.
    """
    try:
        return socket.if_nametoindex(name)
    except OSError as error:
        if error.errno not in _ABSENT_ERRNOS:
            raise
        listed = socket.if_nameindex()  # an OSError here refuses (fail closed)
        if any(entry == name for _, entry in listed):
            raise
        return None


def restore_route_expiry(before, after, old_start, old_end, new_start, new_end):
    """Restore only lifetime presentation of unchanged kernel route identities.

    IPv6 RA may renew an existing route. RFC4861 sections4.2/6.2.1 limit
    advertised default-router lifetime to9000s; a previously observed larger
    baseline is its own ceiling. Prefix Valid Lifetime is a separate uint32
    field (RFC4861 sections4.6.2/6.3.4): a baseline's remaining seconds are not
    its advertised ceiling. Every other route attribute and row remains exact.
    https://www.rfc-editor.org/rfc/rfc4861.html#section-6.2.1
    """
    need(all(type(v) is int and v > 0 for v in
             (old_start, old_end, new_start, new_end)) and
         old_start <= old_end <= new_start <= new_end and
         new_end-old_start <= 900*10**9, 'route_snapshot_clock_invalid')
    need(type(before) is list and type(after) is list and
         len(before) == len(after) <= 4096, 'route_snapshot_shape_changed')
    low = max(0, (new_start-old_end)//10**9-1)
    high = (new_end-old_start+10**9-1)//10**9+1
    restored = []
    for old, current in zip(before, after):
        need(type(old) is dict and type(current) is dict and set(old) == set(current),
             'route_snapshot_fields_changed')
        row = dict(current)
        if 'expires' in old:
            initial, remaining = old['expires'], current['expires']
            need(type(initial) is int and type(remaining) is int and
                 0 < initial <= 2**32-1 and 0 < remaining <= 2**32-1,
                 'route_snapshot_expiry_changed')
            countdown = remaining <= initial and low <= initial-remaining <= high
            renewed = False
            if old.get('protocol') == 'ra':
                import ipaddress
                try:
                    ipv6 = (ipaddress.ip_address(old['gateway']).version == 6
                            if old.get('dst') == 'default' else
                            ipaddress.ip_network(old['dst']).version == 6)
                except (KeyError, TypeError, ValueError):
                    ipv6 = False
                ceiling = max(initial, 9000) if old.get('dst') == 'default' else 2**32-1
                renewed = ipv6 and remaining <= ceiling
            need(countdown or renewed, 'route_snapshot_expiry_changed')
            row['expires'] = initial
        need(row == old, 'route_snapshot_changed')
        restored.append(row)
    return restored


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def decode(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_INPUT, 'JSON size bound')
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda _: need(False, 'nonfinite JSON'))


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True,
                                    separators=(',', ':')).encode()).hexdigest()


def _pid1_query_kind(raw):
    value=raw.lower()
    for kind,terms in (
        ('unit_missing',(b'could not be found',b'not loaded',b'no such unit',b'not found')),
        ('permission',(b'permission denied',b'access denied')),
        ('resource',(b'too many',b'no buffer space',b'cannot allocate memory',b'resource temporarily')),
        ('bus',(b'connection reset',b'connection refused',b'failed to connect',b'broken pipe',b'transport endpoint'))):
        if any(term in value for term in terms):return kind
    return 'other'


# Fixed policy-reader argv shared by the prefetching caller and the run() call
# that evaluates each result at its original position.
IPTABLES_VERSION = ('iptables', '-V')
LINK_INVENTORY = ('ip', '-j', '-d', 'link', 'show')
UFW_UNIT = ('systemctl', 'show', 'ufw.service', '-p', 'FragmentPath', '-p',
            'DropInPaths', '-p', 'NeedDaemonReload')
GUARD_JSON = ('nft', '--json', 'list', 'table', 'inet', 'aegis_device_guard')
GUARD_TEXT = ('nft', '-a', 'list', 'table', 'inet', 'aegis_device_guard')
RULESET = ('nft', '--json', 'list', 'ruleset')
GATEWAY_SET_TEXT = ('nft', '-a', 'list', 'set', 'inet', 'aegis_b14_gateway', 'live_ifindex')
GATEWAY_TABLE_TEXT = ('nft', '-a', 'list', 'table', 'inet', 'aegis_b14_gateway')
READ_SECONDS = 3.0


class _Child:
    """One bounded policy reader: file-backed output, fixed absolute deadline."""
    __slots__ = ('argv', 'deadline', 'output', 'errors', 'proc', 'pidfd', 'error')

    def __init__(self, argv, deadline):
        self.argv, self.deadline = argv, deadline
        self.output = self.errors = self.proc = self.pidfd = self.error = None


def _spawn(argv, output, errors):
    """Seam: start one reader; return (Popen, pidfd or None).

    The pidfd is opened by the parent immediately after fork/exec. The child
    cannot be reaped by anyone else, so the descriptor names exactly it.
    """
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output,
                            stderr=errors, close_fds=True,
                            env={**os.environ, 'LC_ALL': 'C'})
    opener = getattr(os, 'pidfd_open', None)
    if opener is None:
        return proc, None
    try:
        return proc, opener(proc.pid)
    except OSError:
        # Kernels without pidfd keep the bounded Popen.wait fallback.
        return proc, None


def _start(argv, deadline):
    import tempfile
    child = _Child(argv, deadline)
    # A temporary file avoids an unbounded PIPE allocation before size checking.
    child.output = tempfile.TemporaryFile()
    child.errors = tempfile.TemporaryFile()
    try:
        child.proc, child.pidfd = _spawn(argv, child.output, child.errors)
    except (OSError, subprocess.SubprocessError) as error:
        # Raised by the consuming run() at the read's original position, so
        # refusal order and labels do not depend on prefetching.
        child.error = error
    return child


def _close(child):
    """Idempotent: kill and reap a live reader, then release its descriptors."""
    proc, child.proc = child.proc, None
    if proc is not None:
        try:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=2)
        except (OSError, subprocess.SubprocessError):
            pass
    pidfd, child.pidfd = child.pidfd, None
    if pidfd is not None:
        os.close(pidfd)
    for name in ('output', 'errors'):
        stream = getattr(child, name)
        setattr(child, name, None)
        if stream is not None:
            stream.close()


def _wait(child):
    """Event-driven exit wait under the reader's own deadline (no sleep poll)."""
    if child.error is not None:
        raise child.error
    while True:
        remaining = child.deadline - time.monotonic()
        if remaining <= 0:
            # Prefetch or a descheduled parent may consume an already finished
            # reader after its deadline. Exit status, not elapsed time alone,
            # distinguishes a complete result from an unfinished output file.
            code = child.proc.poll()
            if code is not None:
                return code
            _close(child)
            raise subprocess.TimeoutExpired(child.argv, READ_SECONDS)
        if child.pidfd is None:
            try:
                return child.proc.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                continue
        poller = select.poll()
        poller.register(child.pidfd, select.POLLIN)
        if poller.poll(max(1, int(remaining * 1000) + 1)):
            # The pidfd is readable only after exit; this waitpid reaps it.
            return child.proc.wait()


_PREFETCH = threading.local()


@contextlib.contextmanager
def read_budget(seconds, deadline):
    """Thread-local retry limits; never extend a reader past the shared budget."""
    previous = getattr(_PREFETCH, 'budget', None)
    _PREFETCH.budget = (seconds, deadline)
    try:
        yield
    finally:
        _PREFETCH.budget = previous


def _read_deadline():
    budget = getattr(_PREFETCH, 'budget', None)
    if budget is None:
        return time.monotonic() + READ_SECONDS
    seconds, deadline = budget
    need(time.monotonic() < deadline, 'policy read retry budget exhausted')
    return min(time.monotonic() + seconds, deadline)


def _registry():
    registry = getattr(_PREFETCH, 'children', None)
    if registry is None:
        registry = _PREFETCH.children = {}
    return registry


@contextlib.contextmanager
def prefetch(*argvs):
    """Start independent bounded reads now, in the calling thread only.

    Every result is still consumed and evaluated by the unchanged run() call
    at its original position, so the checks, their order and their refusal
    labels stay the same. Leaving the block, normally or by a refusal, kills
    and reaps every reader that was not consumed; none outlives the block.
    """
    registry = _registry()
    started = []
    try:
        for argv in argvs:
            argv = tuple(argv)
            need(argv not in registry, 'duplicate prefetched policy read')
            child = _start(argv, _read_deadline())
            started.append(child)
            registry[argv] = child
        yield
    finally:
        for child in started:
            if registry.get(child.argv) is child:
                del registry[child.argv]
            _close(child)


def run(*argv):
    pid1_read = len(argv) >= 3 and argv[0] in ('systemctl','/usr/bin/systemctl') and argv[1] == 'show'
    child = _registry().pop(tuple(argv), None)
    deadline = child.deadline if child is not None else _read_deadline()
    for attempt in range(3 if pid1_read else 1):
        try:
            if child is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:raise subprocess.TimeoutExpired(argv,READ_SECONDS)
                child = _start(tuple(argv), deadline)
            code = _wait(child)
            output, errors = child.output, child.errors
            need(output.tell() <= MAX_INPUT and errors.tell() <= MAX_INPUT,
                 'policy command output exceeds bound')
            if code:
                errors.seek(0);error=errors.read(MAX_INPUT+1)
                if pid1_read:
                    kind = _pid1_query_kind(error)
                    print(json.dumps({'event':'pid1_query_unavailable','source':'foreign_policy',
                        'attempt':attempt+1,'exit':code,'stdout_bytes':output.tell(),
                        'stderr_bytes':len(error),'kind':kind,
                        'monotonic_ns':time.monotonic_ns()},sort_keys=True),file=sys.stderr,flush=True)
                    # Retry only a transient PID1 bus/resource failure and
                    # spend the pause from this call's original 3 s budget.
                    if kind in ('bus','resource') and attempt < 2:
                        remaining = deadline-time.monotonic()
                        if remaining > 0:
                            time.sleep(min(0.025,remaining))
                            continue
                raise PolicyInputUnavailable(argv,code,error)
            output.seek(0)
            return output.read(MAX_INPUT + 1)
        finally:
            if child is not None:
                _close(child)
                child = None


def _dpkg_backup(path, metadata):
    """The second link is dpkg's root-owned backup of this inode: no write, ctime alone."""
    try:
        backup = path.with_name(path.name + '.dpkg-tmp').lstat()
    except FileNotFoundError:
        return False
    return metadata.st_nlink == 2 and backup.st_uid == 0 and os.path.samestat(metadata, backup)


def trusted_read(path, limit=MAX_INPUT, *, sync=False, package=False):
    path = Path(path)
    # Resolve distro /lib and /sbin aliases, then authenticate the resolved ancestry.
    resolved = path.resolve(strict=True)
    for item in (resolved, *resolved.parents):
        st = item.lstat()
        need(st.st_uid == 0 and not st.st_mode & 0o022 and not stat.S_ISLNK(st.st_mode), 'untrusted policy ancestry')
    fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_size <= limit and (before.st_nlink == 1 or
             package and _dpkg_backup(resolved, before)), 'untrusted policy file')
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        need(len(raw) <= limit and (before.st_dev, before.st_ino, before.st_size,
             before.st_mtime_ns, package or before.st_ctime_ns) == (after.st_dev, after.st_ino,
              after.st_size, after.st_mtime_ns, package or after.st_ctime_ns), 'policy file raced')
        if sync:
            os.fsync(stream.fileno())
            directory = os.open(resolved.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        return raw


def keys(value, required, optional=()):
    need(type(value) is dict and set(required) <= value.keys() and
         value.keys() <= set(required) | set(optional), 'unknown expression fields')


def readonly(value):
    """Expressions usable only as match operands, never statements."""
    if type(value) in (str, int, bool) or value is None:
        need(not isinstance(value, str) or len(value) <= 4096, 'operand bound')
        return
    if type(value) is list:
        need(len(value) <= 4096, 'operand list bound')
        for child in value:
            readonly(child)
        return
    need(type(value) is dict and len(value) == 1, 'unknown match operand')
    name, v = next(iter(value.items()))
    if name == 'meta':
        keys(v, ('key',))
        need(v['key'] in ('iifname', 'oifname', 'l4proto', 'nfproto', 'pkttype'),
             'mutable or unsupported metadata')
    elif name == 'payload':
        keys(v, ('protocol', 'field'))
        fields = {'ip': ('saddr', 'daddr', 'protocol', 'ttl', 'length', 'frag-off'),
                  'ip6': ('saddr', 'daddr', 'nexthdr', 'hoplimit'),
                  'tcp': ('sport', 'dport', 'flags'), 'udp': ('sport', 'dport'),
                  'icmp': ('type', 'code'), 'icmpv6': ('type', 'code'),
                  'ether': ('saddr', 'daddr', 'type')}
        need(v['protocol'] in fields and v['field'] in fields[v['protocol']],
             'unsupported payload read')
    elif name == 'ct':
        keys(v, ('key',), ('dir',))
        need(v['key'] in ('state', 'status') and
             v.get('dir') in (None, 'original', 'reply'), 'unsupported conntrack read')
    elif name == 'fib':
        keys(v, ('result', 'flags'))
        need(v['result'] in ('type', 'oif', 'oifname') and type(v['flags']) is list and
             set(v['flags']) <= {'saddr', 'daddr', 'mark', 'iif', 'oif'}, 'unsupported fib')
    elif name in ('set', 'concat'):
        need(type(v) is list and len(v) <= 4096, 'invalid set operand')
        for child in v:
            readonly(child)
    elif name in ('prefix', 'range', '&', '|', '^', '<<', '>>'):
        if name == 'prefix':
            keys(v, ('addr', 'len'))
            need(type(v['len']) is int and 0 <= v['len'] <= 128, 'invalid prefix')
            readonly(v['addr'])
        else:
            need(type(v) is list and len(v) == 2, 'invalid binary operand')
            for child in v:
                readonly(child)
    else:
        need(False, 'unknown read-only expression: ' + str(name))


def statement(expr, chains):
    need(type(expr) is dict and len(expr) == 1, 'invalid statement')
    name, v = next(iter(expr.items()))
    if name in VERDICTS:
        need(v is None, 'invalid verdict')
    elif name in ('jump', 'goto'):
        keys(v, ('target',))
        need(v['target'] in chains, 'cross-table or missing jump')
    elif name == 'match':
        keys(v, ('op', 'left', 'right'))
        need(v['op'] in ('==', '!=', '<', '>', '<=', '>=', 'in'), 'unknown comparator')
        readonly(v['left'])
        readonly(v['right'])
    elif name == 'counter':
        keys(v, ('packets', 'bytes'))
        need(all(type(n) is int and n >= 0 for n in v.values()), 'invalid counter')
    elif name == 'limit':
        keys(v, ('rate', 'per'), ('burst', 'unit', 'inv'))
        need(type(v['rate']) is int and v['rate'] > 0 and
             v['per'] in ('second', 'minute', 'hour', 'day', 'week') and
             v.get('unit') in (None, 'packets', 'bytes', 'kbytes', 'mbytes') and
             type(v.get('inv', False)) is bool and
             type(v.get('burst', 0)) is int and v.get('burst', 0) >= 0, 'invalid limit')
    elif name == 'log':
        keys(v, (), ('prefix', 'level', 'flags'))
        need(type(v.get('prefix', '')) is str and len(v.get('prefix', '')) <= 256 and
             v.get('level', 'warn') in ('emerg', 'alert', 'crit', 'err', 'warn',
                                       'notice', 'info', 'debug') and
             (type(v.get('flags', [])) is list and set(v.get('flags', [])) <=
              {'tcp sequence', 'tcp options', 'ip options', 'skuid', 'ether', 'all'}),
             'unsupported log statement')
    elif name == 'reject':
        if v is not None:
            keys(v, ('type',), ('expr',))
            need(v['type'] in ('tcp reset', 'icmp', 'icmpv6', 'icmpx'), 'invalid reject')
            if 'expr' in v:
                readonly(v['expr'])
    elif name == 'xt':
        keys(v, ('type', 'name'))
        need((v['type'] == 'match' and v['name'] in XT_MATCH) or
             (v['type'] == 'target' and v['name'] in XT_TARGET), 'unsafe xt extension')
    else:
        need(False, 'unsafe or unknown statement: ' + str(name))


def normalize(value):
    if type(value) is list:
        return [normalize(v) for v in value]
    if type(value) is dict:
        return {k: (None if k == 'counter' else normalize(v))
                for k, v in value.items() if k not in ('handle', 'index')}
    return value


def parse_save(raw, *, legacy=False):
    need(type(raw) is bytes and len(raw) <= MAX_INPUT, 'xtables size bound')
    text = raw.decode('ascii')
    table = None
    chains = set()
    extensions = collections.Counter()
    rules = 0
    targets = []
    for line in text.splitlines():
        if not line or line.startswith('#'):
            continue
        if line.startswith('*'):
            need(table is None, 'nested xtables table')
            table = line[1:]
            need(table in (('filter', 'nat', 'mangle', 'raw', 'security') if legacy else
                           ('filter',)), 'non-filter xtables table')
        elif line == 'COMMIT':
            need(table is not None, 'unpaired xtables commit')
            table = None
        elif line.startswith(':'):
            parts = line[1:].split()
            need(table is not None and len(parts) == 3 and
                 re.fullmatch(r'\[\d+:\d+\]', parts[2]) and
                 parts[1] in ('-', 'ACCEPT', 'DROP'), 'invalid xtables chain')
            if legacy:
                need(parts[0] in BUILTINS and parts[1] != '-', 'legacy custom chain')
            need((table, parts[0]) not in chains, 'duplicate xtables chain')
            chains.add((table, parts[0]))
        else:
            need(not legacy, 'legacy rules are unsupported')
            parts = shlex.split(line)
            need(table == 'filter' and len(parts) >= 2 and parts[0] == '-A' and
                 (table, parts[1]) in chains, 'invalid xtables rule')
            rules += 1
            for i, token in enumerate(parts[2:], 2):
                if token in ('-m', '--match'):
                    need(i + 1 < len(parts) and parts[i + 1] in XT_MATCH,
                         'unsafe xtables match')
                    extensions[('match', parts[i + 1])] += 1
                if token in ('-j', '--jump', '-g', '--goto'):
                    need(i + 1 < len(parts), 'missing xtables target')
                    target = parts[i + 1]
                    targets.append((table, target))
                    if target in XT_TARGET:
                        extensions[('target', target)] += 1
    need(table is None, 'incomplete xtables save')
    for table, target in targets:
        need(target in ('ACCEPT', 'DROP', 'RETURN') or target in XT_TARGET or
             (table, target) in chains, 'unsafe xtables target')
    return chains, extensions, rules


def assess_rules(nft, saves, legacy_saves, *, verified_owned=()):
    """Pure policy parser. verified_owned is supplied only by live strict verifiers."""
    keys(nft, ('nftables',))
    need(type(nft['nftables']) is list and len(nft['nftables']) <= 32768,
         'nft inventory bound')
    tables, chains, foreign = set(), {}, []
    xt = {'ip': collections.Counter(), 'ip6': collections.Counter()}
    xtchains = {'ip': set(), 'ip6': set()}
    # Table and chain discovery precedes validating jump targets.
    for item in nft['nftables']:
        need(type(item) is dict and len(item) == 1, 'unknown nft inventory item')
        kind, obj = next(iter(item.items()))
        if kind == 'metainfo':
            keys(obj, ('version', 'release_name', 'json_schema_version'))
            need(obj['json_schema_version'] == 1, 'unsupported nft JSON schema')
            continue
        need(type(obj) is dict, 'invalid nft object')
        family = obj.get('family')
        name = obj.get('name') if kind == 'table' else obj.get('table')
        key = (family, name)
        if name in OWNED:
            need(key in verified_owned, 'unverified AEGIS table')
            continue
        need(type(name) is str and not name.startswith('aegis'), 'foreign AEGIS name')
        need(family in ('ip', 'ip6', 'inet'), 'unsupported foreign family')
        if kind == 'table':
            # firewalld on nft 1.0.9 marks its table owner,persist. Any other flag stays refused.
            keys(obj, ('family', 'name'), ('handle', 'flags'))
            if 'flags' in obj:
                need(name == 'firewalld' and obj['flags'] == ['owner', 'persist'],
                     'unreviewed nft table flags')
            need(key not in tables, 'duplicate nft table')
            tables.add(key)
        elif kind == 'chain':
            keys(obj, ('family', 'table', 'name'),
                 ('handle', 'type', 'hook', 'prio', 'policy'))
            ck = (*key, obj['name'])
            need(ck not in chains and type(obj['name']) is str, 'duplicate chain')
            if 'hook' in obj:
                # Only firewalld's own table may keep empty nat hooks at policy
                # accept. A rewrite statement is still refused below as unknown.
                nat = (name == 'firewalld' and obj['type'] == 'nat' and
                       obj['policy'] == 'accept' and
                       obj['hook'] in ('prerouting', 'postrouting', 'output'))
                need(set(obj) >= {'type', 'prio', 'policy'} and
                     (obj['type'] == 'filter' or nat) and obj['hook'] in
                     ('input', 'output', 'forward', 'prerouting', 'postrouting') and
                     type(obj['prio']) is int and obj['policy'] in ('accept', 'drop'),
                     'non-filter foreign chain')
                need(obj['hook'] != 'output' or obj['prio'] < 2147483647,
                     'foreign output overlaps final guard priority')
            else:
                need(not set(obj) & {'type', 'prio', 'policy'}, 'partial base chain')
            chains[ck] = obj
            if family in xtchains and name == 'filter':
                xtchains[family].add((name, obj['name']))
        elif kind not in ('rule', 'set', 'element'):
            need(False, 'stateful or unknown foreign object')
        foreign.append(item)
    for item in foreign:
        kind, obj = next(iter(item.items()))
        key = (obj['family'], obj.get('table', obj.get('name')))
        need(key in tables, 'object in missing table')
        names = {c[2] for c in chains if c[:2] == key}
        if kind == 'rule':
            keys(obj, ('family', 'table', 'chain', 'expr'), ('handle', 'comment', 'index'))
            need(obj['chain'] in names and type(obj['expr']) is list and
                 len(obj['expr']) <= 128, 'rule chain or expression bound')
            for expr in obj['expr']:
                statement(expr, names)
                if 'xt' in expr:
                    need(key[0] in xt and key[1] == 'filter', 'opaque xt outside cross-checked filter table')
                if 'xt' in expr and key[0] in xt and key[1] == 'filter':
                    e = expr['xt']
                    xt[key[0]][(e['type'], e['name'])] += 1
        elif kind == 'set':
            keys(obj, ('family', 'table', 'name', 'type'), ('handle', 'flags', 'elem', 'size'))
            need(type(obj.get('flags', [])) is list and set(obj.get('flags', [])) <=
                 {'constant', 'interval'} and type(obj['type']) in (str, list),
                 'mutable, timed or verdict set')
            readonly(obj.get('elem', []))
        elif kind == 'element':
            keys(obj, ('family', 'table', 'name', 'elem'))
            readonly(obj['elem'])
    # xt opaque JSON semantics are independently constrained by extension names
    # in -save. Native payload translations need not preserve a match module name.
    for family, raw in saves.items():
        need(family in xtchains, 'unexpected save family')
        actual, extensions, _ = parse_save(raw)
        need(actual == xtchains[family], 'nft/save chain inventory differs')
        need(xt[family] == collections.Counter({k: n for k, n in extensions.items()
             if k in xt[family]}) and set(xt[family]) <= set(extensions),
             'nft/save opaque extension inventory differs')
    need(set(saves) == {'ip', 'ip6'}, 'both xtables families required')
    for raw in legacy_saves:
        parse_save(raw, legacy=True)
    need(len(legacy_saves) == 2, 'both legacy families required')
    projection = [normalize(i) for i in foreign]
    return projection


def _local_bpf_bindings(interfaces):
    """Enumerate pinned link types and query attachment points without bpftool."""
    syscall = {'x86_64': 321, 'aarch64': 280}.get(platform.machine())
    need(syscall is not None, 'unsupported bpf syscall architecture')
    libc = ctypes.CDLL(None, use_errno=True)
    def call(command, raw):
        # BPF_PROG_QUERY writes modern revision/link fields beyond the legacy
        # 32-byte prefix. Always provide a full, zero-extended union allocation;
        # a small ctypes object must never be used as an output union buffer.
        attribute=raw.ljust(256,b"\0")
        need(len(attribute)==256,'BPF attribute bound')
        buf = ctypes.create_string_buffer(attribute)
        result = libc.syscall(ctypes.c_long(syscall), ctypes.c_int(command),
                              ctypes.byref(buf), ctypes.c_uint(256))
        if result < 0:
            raise OSError(ctypes.get_errno(), 'bpf input unavailable')
        return result, buf.raw[:len(raw)]
    next_id = 0
    for _ in range(16384):
        try:
            _, raw = call(31, struct.pack('III', next_id, 0, 0))
        except OSError as error:
            if error.errno == errno.ENOENT:
                break
            raise
        next_id = struct.unpack('III', raw)[1]
        fd, _ = call(30, struct.pack('III', next_id, 0, 0))
        try:
            info = ctypes.create_string_buffer(256)
            _, raw = call(15, struct.pack('IIQ', fd, 256, ctypes.addressof(info)))
            link_type = struct.unpack_from('I', info.raw)[0]
            need(link_type not in (6, 10, 11, 13), 'XDP/netfilter/TCX/netkit BPF link')
        finally:
            os.close(fd)
    else:
        need(False, 'BPF link inventory bound')
    for interface in interfaces:
        index = interface_index(interface)
        if index is None:
            # Same signal on every CPython (CHG-2026-11-14-21): a TUN that
            # vanished after the link inventory is the stop-window case; any
            # other protected interface disappearing is a plain refusal.
            if interface == 'aegis-tun0':
                raise CaptureInterfaceVanished('capture interface vanished during BPF query')
            need(False, 'protected interface missing')
        # Query the attachment points supported by reviewed Linux 7.0. EINVAL
        # reports unsupported attachment types. Linux netkit_dev_fetch returns
        # ENXIO specifically for a present interface with non-netkit operations;
        # ENODEV (interface race), EACCES and EPERM always remain refusals.
        for attach in (37, 46, 47, 54, 55):
            try:
                _, raw = call(16, struct.pack('IIIIQII', index, attach, 0, 0, 0, 0, 0))
                need(struct.unpack_from('I', raw, 24)[0] == 0,
                     'BPF program attached to protected interface')
            except OSError as error:
                need(error.errno in (errno.EINVAL, errno.EOPNOTSUPP) or
                     attach in (54,55) and error.errno==errno.ENXIO,
                     'BPF attachment query unavailable')



# Set only by the installed guardian's source-pinned module loader. A private
# worker importing this module cannot mint or inherit this root actor client.
_privileged_bpf_query = None


def bpf_bindings(interfaces):
    need(type(interfaces) is list and 1<=len(interfaces)<=3 and
         all(type(x) is str and IFACE.fullmatch(x) for x in interfaces) and
         len(set(interfaces))==len(interfaces), 'BPF interface query bound')
    try:
        return _local_bpf_bindings(interfaces)
    except OSError as error:
        # Linux LINK_GET_NEXT_ID requires SYS_ADMIN, not merely CAP_BPF.
        # Keep the guardian's existing capability set: delegate this fixed
        # read-only operation to its already privileged, authenticated actor.
        if error.errno!=errno.EPERM or not callable(_privileged_bpf_query):raise
        need(_privileged_bpf_query(interfaces) is None,'invalid root BPF query result')


def _client_links(metadata):
    """One link, or dpkg's own unpack backup of the inode a live window names."""
    return metadata.st_nlink == 1 or _dpkg_backup(Path('/usr/local/bin/aegis-client'), metadata) and any(
        row and (row['previous_dev'], row['previous_ino']) == (metadata.st_dev, metadata.st_ino)
        for row in (_upgrade_handoff_row(), _restart_handoff_row()))


def _capture_executable_sha(path, metadata):
    # Filesystems can expose the same timestamp tuple for two quick writes.
    # Rehash the held executable; metadata equality alone is not its digest.
    key = (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns,
           metadata.st_ctime_ns, metadata.st_mode, metadata.st_uid, metadata.st_nlink)
    need(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0 and
         not metadata.st_mode & 0o022 and _client_links(metadata) and
         0 < metadata.st_size <= 512 << 20, 'capture owner executable untrusted')
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        actual = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                  before.st_ctime_ns, before.st_mode, before.st_uid, before.st_nlink)
        need(actual == key, 'capture owner executable changed')
        digest_value = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            need(total <= metadata.st_size, 'capture owner executable grew')
            digest_value.update(chunk)
        after = os.fstat(fd)
        need(total == metadata.st_size and
             (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
              after.st_ctime_ns, after.st_mode, after.st_uid, after.st_nlink) == key,
             'capture owner executable changed')
        result = digest_value.hexdigest()
    finally:
        os.close(fd)
    return result


RESTART_HANDOFF = Path('/var/lib/aegis-install/client/client-restart-handoff.json')
# The postinst restart budget. A longer file is not a window we armed.
RESTART_HANDOFF_WINDOW_NS = 90 * 10**9
RESTART_HANDOFF_KEYS = frozenset((
    'schema', 'boot_id', 'unit', 'previous_pid', 'previous_starttime',
    'previous_dev', 'previous_ino', 'created_monotonic_ns', 'deadline_monotonic_ns'))
# The package preinst's window for one package run (apt, or dpkg alone). It
# lives only while the frontend that ran that preinst still holds the dpkg
# frontend lock, on this boot, and never past the cap: apt unpacks everything,
# runs triggers and configures minutes later (10 Nov review of 1172->1178).
UPGRADE_HANDOFF = Path('/var/lib/aegis-install/client/client-upgrade-handoff.json')
UPGRADE_HANDOFF_CAP_NS = 30 * 60 * 10**9
UPGRADE_HANDOFF_KEYS = RESTART_HANDOFF_KEYS | frozenset((
    'previous_cgroup', 'frontend_pid', 'frontend_starttime', 'frontend_lock_ino'))
FRONTEND_LOCK = '/var/lib/dpkg/lock-frontend'
CLIENT_UNIT_CGROUP = re.compile(
    r'0::/system\.slice/(?:[A-Za-z0-9_.@:-]+/)*aegis-client\.service\n')
# PID1's ControlGroup for the unit, as the preinst read it (system.slice or
# the B-14 aegisgateway.slice).
CLIENT_CONTROL_GROUP = re.compile(r'/(?:[A-Za-z0-9_.@:-]+/)*aegis-client\.service')


def _proc_starttime(text):
    parts = text.rsplit(')', 1)
    if len(parts) != 2:
        return None
    fields = parts[1].split()
    if len(fields) < 20:
        return None
    try:
        value = int(fields[19])
    except ValueError:
        return None
    return value if value > 0 else None


def _restart_handoff_row():
    """The armed upgrade restart, or None when there is no live window.

    The file is written by the drop-in refresh immediately before it restarts
    aegis-client.service and removed when that restart returns. The package
    preinst writes the same record before dpkg replaces the binary; postinst
    removes it on exit and postrm abort-upgrade on a failed unpack. It names
    the previous main process, not a permission to skip the ruleset.
    """
    return _handoff_record(RESTART_HANDOFF, RESTART_HANDOFF_KEYS,
                           'aegis_client_restart_handoff_v1', RESTART_HANDOFF_WINDOW_NS)


def _handoff_record(path, keys, schema, window_ns):
    """A same-boot, in-deadline record naming the previous client, else None."""
    try:
        raw = trusted_read(path, 4096)
    except FileNotFoundError:
        return None
    try:
        row = json.loads(raw.decode('ascii'))
    except (UnicodeError, ValueError):
        return None
    try:
        boot = Path('/proc/sys/kernel/random/boot_id').read_text(encoding='ascii').strip()
    except OSError:
        return None
    now = time.monotonic_ns()
    if (type(row) is not dict or set(row) != keys or row['schema'] != schema or
            row['unit'] != 'aegis-client.service' or row['boot_id'] != boot or
            type(row['previous_pid']) is not int or not 1 < row['previous_pid'] <= 2**22 or
            type(row['previous_starttime']) is not int or row['previous_starttime'] <= 0 or
            type(row['previous_dev']) is not int or row['previous_dev'] <= 0 or
            type(row['previous_ino']) is not int or row['previous_ino'] <= 0 or
            type(row['created_monotonic_ns']) is not int or
            type(row['deadline_monotonic_ns']) is not int or
            not 0 < row['deadline_monotonic_ns'] - row['created_monotonic_ns'] <= window_ns or
            not row['created_monotonic_ns'] <= now <= row['deadline_monotonic_ns']):
        return None
    return row


def _frontend_holds_lock(row):
    """The frontend the preinst recorded still holds the dpkg frontend lock.

    A POSIX write lock in /proc/locks owned by that pid at its recorded
    starttime, on the recorded lock inode (inode only: btrfs reports another
    device there). A finished, killed or reused frontend ends the window.
    """
    pid = row['frontend_pid']
    try:
        lock = Path(FRONTEND_LOCK).lstat()
        before = Path('/proc/%d/stat' % pid).read_text(encoding='ascii')
        locks = Path('/proc/locks').read_text(encoding='ascii')
        after = Path('/proc/%d/stat' % pid).read_text(encoding='ascii')
    except OSError:
        return False
    if (not stat.S_ISREG(lock.st_mode) or lock.st_uid != 0 or
            lock.st_ino != row['frontend_lock_ino'] or len(locks) > 1 << 20 or
            _proc_starttime(before) != row['frontend_starttime'] or
            _proc_starttime(after) != row['frontend_starttime']):
        return False
    held = ['POSIX', 'ADVISORY', 'WRITE', str(pid)]
    return any(len(fields) == 8 and fields[1:5] == held and
               fields[5].rsplit(':', 1)[-1] == str(lock.st_ino)
               for fields in (line.split() for line in locks.splitlines()))


def _upgrade_handoff_row():
    """The package preinst's window for the running package run, or None."""
    row = _handoff_record(UPGRADE_HANDOFF, UPGRADE_HANDOFF_KEYS,
                          'aegis_client_upgrade_handoff_v1', UPGRADE_HANDOFF_CAP_NS)
    if (row is None or type(row['previous_cgroup']) is not str or
            len(row['previous_cgroup']) > 512 or
            CLIENT_CONTROL_GROUP.fullmatch(row['previous_cgroup']) is None or
            any(type(row[key]) is not int for key in
                ('frontend_pid', 'frontend_starttime', 'frontend_lock_ino')) or
            not 1 < row['frontend_pid'] <= 2**22 or row['frontend_starttime'] <= 0 or
            row['frontend_lock_ino'] <= 0 or not _frontend_holds_lock(row)):
        return None
    return row


def _row_cgroup(holder, row):
    """The holder runs in the unit cgroup the record names."""
    if 'previous_cgroup' in row:
        return holder['cgroup'] == '0::' + row['previous_cgroup'] + '\n'
    return CLIENT_UNIT_CGROUP.fullmatch(holder['cgroup']) is not None


def _capture_tun_holders():
    """Every process that currently holds the aegis-tun0 fd."""
    processes = list(Path('/proc').iterdir())
    need(len(processes) <= 65536, 'capture owner process inventory bound')
    holders = []
    for process in processes:
        if not process.name.isascii() or not process.name.isdecimal():
            continue
        try:
            cgroup = (process / 'cgroup').read_text(encoding='ascii')
            stat_text = (process / 'stat').read_text(encoding='ascii')
            executable = (process / 'exe').stat()
            starttime = _proc_starttime(stat_text)
            if (starttime is None or len(cgroup) > 4096 or len(stat_text) > 8192 or
                    not process.name.isdecimal()):
                continue
            owned = False
            descriptors = list((process / 'fd').iterdir())
            need(len(descriptors) <= 4096, 'capture owner fd inventory bound')
            for descriptor in descriptors:
                if not descriptor.name.isdecimal():
                    continue
                try:
                    if os.readlink(descriptor) != '/dev/net/tun':
                        continue
                    info = (process / 'fdinfo' / descriptor.name).read_text(encoding='ascii')
                except FileNotFoundError:
                    continue
                need(len(info) <= 4096, 'capture owner fdinfo bound')
                names = [line.partition(':')[2].strip() for line in info.splitlines()
                         if line.partition(':')[0] == 'iff']
                if names == ['aegis-tun0']:
                    owned = True
                    break
            if not owned:
                continue
            holders.append({
                'pid': int(process.name), 'starttime': starttime,
                'dev': executable.st_dev, 'ino': executable.st_ino,
                'cgroup': cgroup, 'exe': process / 'exe', 'meta': executable})
        except (FileNotFoundError, ProcessLookupError, ValueError):
            continue
    return holders


def _holder_is_installed_client(holder, rows=()):
    """True when this holder would pass the ordinary installed-binary check.

    Inside a window the unit cgroup a record names counts as well.
    """
    if (CLIENT_UNIT_CGROUP.fullmatch(holder['cgroup']) is None and
            not any(_row_cgroup(holder, row) for row in rows)):
        return False
    try:
        binary = Path('/usr/local/bin/aegis-client').lstat()
    except FileNotFoundError:
        return False
    if not (stat.S_ISREG(binary.st_mode) and binary.st_uid == 0 and
            not binary.st_mode & 0o022 and binary.st_nlink == 1):
        return False
    return (holder['dev'], holder['ino']) == (binary.st_dev, binary.st_ino)


def _restart_handoff_owner(link):
    """Admit only the recorded previous client, its installed successor, or neither.

    An empty holder list is the restart gap: persist is false, so the device
    cannot stay up without a fd. Any other holder is a foreign capture and
    stays a refusal. This function does not read or admit nft or iptables.
    """
    rows = [row for row in (_restart_handoff_row(), _upgrade_handoff_row()) if row is not None]
    if not rows:
        return False
    holders = _capture_tun_holders()
    for holder in holders:
        previous = any(holder['pid'] == row['previous_pid'] and
                       holder['starttime'] == row['previous_starttime'] and
                       holder['dev'] == row['previous_dev'] and
                       holder['ino'] == row['previous_ino'] and
                       _row_cgroup(holder, row) for row in rows)
        if previous or _holder_is_installed_client(holder, rows):
            continue
        return False
    try:
        return socket.if_nametoindex('aegis-tun0') == link['ifindex']
    except OSError:
        return False


def capture_tun_owner(link):
    """Repeat the whole proof when dpkg moved a client link in a live window."""
    for last in (False, False, True):
        try:
            return _capture_tun_owner(link)
        except ForeignPolicyRefused:
            if last or not (_upgrade_handoff_row() or _restart_handoff_row()):
                raise


def _capture_tun_owner(link):
    """Prove a nonpersistent TUN fd belongs to the installed service worker.
    A TUN UID or a link name cannot identify its process. Match the executable
    inode, protected system-unit cgroup, network namespace and actual TUN fd;
    recheck process/link identities after reading them. An ordinary foreign
    process holding a TUN fd never qualifies.
    """
    client = Path('/usr/local/bin/aegis-client')
    install = Path('/var/lib/aegis-install/client/auto-guardian-install.json')
    main_path = Path('/var/lib/aegis-install/client/device-guard.conf.main-binding')
    try:
        main = decode(trusted_read(main_path, 4096))
    except FileNotFoundError:
        main = None
    if main is not None:
        need(type(main) is dict and set(main) == {
             'schema', 'boot_id', 'netns_ino', 'private_unit',
             'worker_sha256', 'stage_dev', 'stage_ino'} and
             main['schema'] == 'aegis_device_guard_main_binding_v1' and
             re.fullmatch(r'aegis-auto@[0-9a-f]{64}\.service', main['private_unit']) and
             re.fullmatch('[0-9a-f]{64}', main['worker_sha256']) and
             type(main['netns_ino']) is int and main['netns_ino'] > 0 and
             type(main['stage_dev']) is int and main['stage_dev'] > 0 and
             type(main['stage_ino']) is int and main['stage_ino'] > 0 and
             main['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
             'capture main binding invalid')
    expected_sha = None
    try:
        record = decode(trusted_read(install, 1 << 20))
    except FileNotFoundError:
        record = None
    if record is not None:
        need(type(record) is dict and record.get('schema') == 'aegis_auto_guardian_install_v1' and
             type(record.get('worker_sha256')) is str and
             re.fullmatch('[0-9a-f]{64}', record['worker_sha256']),
             'capture owner installation invalid')
        expected_sha = record['worker_sha256']
        identity = None
    else:
        try:
            binary = client.lstat()
        except FileNotFoundError:
            return False
        need(stat.S_ISREG(binary.st_mode) and binary.st_uid == 0 and
             not binary.st_mode & 0o022 and _client_links(binary),
             'capture owner executable untrusted')
        identity = (binary.st_dev, binary.st_ino)
    netns = Path('/proc/self/ns/net').stat().st_ino
    need(main is None or main['netns_ino'] == netns, 'capture main network namespace changed')
    processes = list(Path('/proc').iterdir())
    need(len(processes) <= 65536, 'capture owner process inventory bound')
    for process in processes:
        if not process.name.isascii() or not process.name.isdecimal():
            continue
        try:
            cgroup = (process / 'cgroup').read_text(encoding='ascii')
            if len(cgroup) > 4096 or not re.fullmatch(
                    r'0::/system\.slice/(?:[A-Za-z0-9_.@:-]+/)*'
                    r'(?:aegis-client\.service|aegis-auto@[0-9a-f]{64}\.service)\n', cgroup):
                continue
            unit = cgroup.rstrip('\n').rsplit('/', 1)[-1]
            private = unit.startswith('aegis-auto@')
            if private:
                if main is None or unit != main['private_unit']:
                    continue
                shown = subprocess.run(
                    ['/usr/bin/systemctl', 'show', unit, '-p', 'MainPID',
                     '--no-pager'], capture_output=True, timeout=2, check=False,
                    env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C', 'LC_ALL': 'C'})
                need(shown.returncode == 0 and
                     shown.stdout == f'MainPID={process.name}\n'.encode() and
                     len(shown.stderr) <= 4096,
                     'capture private MainPID changed')
            executable = (process / 'exe').stat()
            target_sha = main['worker_sha256'] if private else expected_sha
            if not private and executable.st_nlink == 0:
                # dpkg replaced the binary this client still executes. It is
                # not the installed worker by any digest; only the recorded
                # handoff below may name it (10 Nov upgrade 1172->1178).
                continue
            if target_sha is not None:
                if _capture_executable_sha(process / 'exe', executable) != target_sha:
                    continue
            elif (executable.st_dev, executable.st_ino) != identity:
                continue
            before = (process / 'stat').read_text(encoding='ascii')
            need(len(before) <= 8192, 'capture owner stat bound')
            if (process / 'ns/net').stat().st_ino != netns:
                continue
            descriptors = list((process / 'fd').iterdir())
            need(len(descriptors) <= 4096, 'capture owner fd inventory bound')
            owned = False
            # Numeric fd order: the same scan on every filesystem.
            for descriptor in sorted(descriptors, key=lambda d: (
                    not d.name.isdecimal(), int(d.name) if d.name.isdecimal() else 0)):
                if not descriptor.name.isdecimal():
                    continue
                # A worker fd may close between the listing and these reads
                # (9 Nov B-11 r2: a healthy client was stopped). A vanished fd
                # is not the TUN fd: skip only that fd, never the whole worker.
                # Ownership still needs a readable /dev/net/tun fd on aegis-tun0.
                try:
                    if os.readlink(descriptor) != '/dev/net/tun':
                        continue
                    info = (process / 'fdinfo' / descriptor.name).read_text(encoding='ascii')
                except FileNotFoundError:
                    continue
                need(len(info) <= 4096, 'capture owner fdinfo bound')
                names = [line.partition(':')[2].strip() for line in info.splitlines()
                         if line.partition(':')[0] == 'iff']
                if names == ['aegis-tun0']:
                    owned = True
                    break
            if not owned:
                continue
            after = (process / 'stat').read_text(encoding='ascii')
            # starttime remains stable even if the PID is rapidly reused.
            first = before.rsplit(')', 1)[1].split()
            last = after.rsplit(')', 1)[1].split()
            need(len(first) >= 20 and len(last) >= 20, 'capture owner stat invalid')
            if first[19] != last[19]:
                continue
            named = (process / 'exe').stat()
            live = interface_index('aegis-tun0')
            if live is None:
                raise CaptureInterfaceVanished('capture owner interface vanished')
            need((named.st_dev, named.st_ino, named.st_size, named.st_mtime_ns,
                  named.st_ctime_ns) ==
                 (executable.st_dev, executable.st_ino, executable.st_size,
                  executable.st_mtime_ns, executable.st_ctime_ns) and
                 live == link['ifindex'] and _client_links(named),
                 'capture owner identity changed')
            return True
        except (FileNotFoundError, ProcessLookupError):
            continue
    # The package replace leaves the previous binary deleted while its fd
    # still holds the capture device. That one recorded process is not a
    # foreign owner. The ruleset is read only after this function returns.
    return _restart_handoff_owner(link)


def check_links(uplink):
    need(IFACE.fullmatch(uplink) and uplink not in ('lo', 'aegis-tun0'), 'bad uplink')
    links = decode(run(*LINK_INVENTORY))
    need(type(links) is list and len(links) <= 4096, 'link inventory bound')
    # Every tc read of a protected link starts together; each result is still
    # evaluated below in the original link and command order.
    names = dict.fromkeys(link.get('ifname') for link in links if type(link) is dict and
                          link.get('ifname') in ('lo', uplink, 'aegis-tun0'))
    reads = [argv for name in names for argv in
             (('tc', '-j', 'qdisc', 'show', 'dev', name),
              ('tc', '-j', 'filter', 'show', 'dev', name, 'ingress'),
              ('tc', '-j', 'filter', 'show', 'dev', name, 'egress'))]
    interfaces = []
    with prefetch(*reads):
        for link in links:
            need(link.get('linkinfo', {}).get('info_kind') != 'netkit', 'netkit device')
            if link.get('ifname') not in ('lo', uplink, 'aegis-tun0'):
                continue
            if link['ifname'] == 'aegis-tun0':
                info = link.get('linkinfo', {})
                data = info.get('info_data', {})
                need(info.get('info_kind') == 'tun' and data.get('type') == 'tun' and
                     data.get('persist') is False and type(link.get('ifindex')) is int and
                     link['ifindex'] > 0, 'capture interface type')
                need(capture_tun_owner(link), 'capture interface owner')
            interfaces.append(link['ifname'])
            xdp = link.get('xdp')
            need(not xdp or xdp == {'attached': 'off'}, 'XDP attachment')
            qdisc = decode(run('tc', '-j', 'qdisc', 'show', 'dev', link['ifname']))
            need(type(qdisc) is list and all(q.get('kind') not in ('clsact', 'ingress')
                                           for q in qdisc), 'tc ingress/clsact qdisc')
            for direction in ('ingress', 'egress'):
                need(decode(run('tc', '-j', 'filter', 'show', 'dev', link['ifname'],
                                direction)) == [], 'tc filter')
    need({'lo', uplink} <= set(interfaces), 'protected interface missing')
    bpf_bindings(interfaces)
    for path in ('/proc/sys/net/ipv4/ip_forward', '/proc/sys/net/ipv6/conf/all/forwarding'):
        need(Path(path).read_text().strip() == '0', 'forwarding host')
    return interfaces


# Per-process memo of pure code signatures. A key covers every input of the
# signature (content digest, filename, optimization, interpreter cache tag and
# bytecode magic), so a hit equals recomputation. Never persisted; the caller
# still reads and checks every file on every assessment.
_SIGNATURES = collections.OrderedDict()
_SIGNATURES_LOCK = threading.Lock()
SIGNATURE_MEMO_ENTRIES = 16


def _memo_signature(key, compute):
    with _SIGNATURES_LOCK:
        if key in _SIGNATURES:
            _SIGNATURES.move_to_end(key)
            return _SIGNATURES[key]
    value = compute()
    with _SIGNATURES_LOCK:
        _SIGNATURES[key] = value
        _SIGNATURES.move_to_end(key)
        while len(_SIGNATURES) > SIGNATURE_MEMO_ENTRIES:
            _SIGNATURES.popitem(last=False)
    return value


def code_compare_fields():
    canonical=('co_argcount','co_posonlyargcount','co_kwonlyargcount','co_nlocals',
        'co_stacksize','co_flags','co_code','co_consts','co_names','co_varnames',
        'co_filename','co_name','co_qualname','co_firstlineno','co_linetable',
        'co_exceptiontable','co_freevars','co_cellvars')
    import types
    fields=tuple(name for name in canonical if hasattr(types.CodeType, name))
    if not {'co_code','co_consts','co_names'} <= set(fields):
        raise ValueError('UFW code fields unavailable')
    return fields


def verify_bytecode(raw, source, filename, optimization=0):
    # Marshal reference/interning encodings need not be byte-identical for the
    # same code object. Compare every executable/code metadata field instead,
    # including nested constants and filenames, without executing cached code.
    import importlib.util
    import io
    import marshal
    import types
    need(type(raw) is bytes and type(source) is bytes and type(filename) is str and
         optimization in (0, 1, 2), 'invalid UFW bytecode input')
    need(16<=len(raw)<=MAX_INPUT and raw[:4]==importlib.util.MAGIC_NUMBER and
         int.from_bytes(raw[4:8],'little') in (0,1,3),'unreviewed UFW cache header')
    # Python 3.10 code objects have no co_qualname or co_exceptiontable.
    # Compare every field this interpreter actually stores, always including
    # the bytecode. 3.11 and newer still compare the qualified name and the
    # exception table; those names are absent here only when the running
    # code object cannot carry them.
    fields=code_compare_fields()
    def signature(value,depth=0):
        need(depth<=64,'UFW code constant depth')
        if type(value) is types.CodeType:
            return tuple((k,signature(getattr(value,k),depth+1)) for k in fields)
        if type(value) is tuple:
            return tuple(signature(v,depth+1) for v in value)
        if type(value) is slice:
            return ('slice',signature(value.start,depth+1),signature(value.stop,depth+1),signature(value.step,depth+1))
        need(type(value) in (str,bytes,int,float,complex,bool,frozenset,type(None),type(Ellipsis)),
             'unknown UFW code constant type')
        return value
    def cached_signature():
        stream=io.BytesIO(raw[16:])
        cached=marshal.load(stream)
        need(stream.tell()==len(raw)-16 and type(cached) is types.CodeType,
             'invalid UFW cached code or suffix')
        return signature(cached)
    def expected_signature():
        return signature(compile(source,filename,'exec',dont_inherit=True,optimize=optimization))
    tag=(sys.implementation.cache_tag,bytes(importlib.util.MAGIC_NUMBER))
    observed=_memo_signature(('pyc',hashlib.sha256(raw).hexdigest(),*tag),cached_signature)
    expected=_memo_signature(('source',hashlib.sha256(source).hexdigest(),filename,
                              optimization,*tag),expected_signature)
    need(observed==expected,'UFW bytecode differs from source')


UFW_PIN_FILE = 'aegis_auto_ufw_pins.json'
UFW_UNIT_FRAGMENTS = (
    '/usr/lib/systemd/system/ufw.service',
    '/lib/systemd/system/ufw.service',
)


def ufw_packaged_digest(packaged, path):
    """Jammy's md5sums name the unit and init under /lib. Usrmerge is the same inode."""
    if path in packaged:
        return packaged[path]
    if path.startswith('/usr/lib/') and not path.startswith('/usr/lib/python3/'):
        return packaged.get('/lib/' + path[len('/usr/lib/'):])
    return None


def ufw_unit_exec_start(raw):
    """The one ExecStart program of a reviewed ufw unit."""
    need(type(raw) is bytes, 'unreviewed UFW unit exec')
    starts = []
    for line in raw.splitlines():
        if not line.startswith(b'ExecStart='):
            continue
        value = line.split(b'=', 1)[1].strip()
        need(value and not value.startswith(b'-'), 'unreviewed UFW unit exec')
        token = value.split()[0]
        try:
            path = token.decode('ascii')
        except UnicodeDecodeError as error:
            raise ForeignPolicyRefused('unreviewed UFW unit exec') from error
        need(path == token.decode('ascii'), 'unreviewed UFW unit exec')
        starts.append(path)
    need(len(starts) == 1, 'unreviewed UFW unit exec')
    return starts[0]


def require_ufw_init_samefile(exec_path):
    """Jammy runs /lib/ufw/ufw-init. The pin is the /usr/lib file.

    Those two paths are admitted only when they are the same inode. The noble
    unit names /usr/lib/ufw/ufw-init, which is the file the pin already hashed.
    """
    need(exec_path in ('/lib/ufw/ufw-init', '/usr/lib/ufw/ufw-init'),
         'unreviewed UFW init path')
    if exec_path != '/lib/ufw/ufw-init':
        return
    try:
        same = os.path.samefile('/lib/ufw/ufw-init', '/usr/lib/ufw/ufw-init')
    except OSError as error:
        raise ForeignPolicyRefused('UFW init path is not the reviewed file') from error
    need(same, 'UFW init path is not the reviewed file')


def ufw_edition_seen(pins):
    """Return the reviewed file hashes, or None when this edition is not installed.

    The client never inserts a ufw rule by position. 0.36.1 raises UFWError when
    an insert position is past the end of the rule list; 0.36.2 does not. Both
    editions share the default before/after/user rules and ufw-init. The jammy
    unit only changes ExecStart to /lib/ufw/ufw-init, which usrmerge aliases to
    /usr/lib/ufw/ufw-init. ufw-init-functions differs by comments only.
    """
    seen = {}
    exec_path = None
    for path, sha in pins.items():
        if path in ('/etc/default/ufw', '/etc/ufw/sysctl.conf'):
            continue
        if path in ('/etc/ufw/before.init', '/etc/ufw/after.init') and not Path(path).exists():
            continue
        try:
            raw = trusted_read(path)
        except FileNotFoundError:
            return None
        if path.endswith(('/before.init', '/after.init')) and not os.stat(path).st_mode & 0o111:
            seen[path] = hashlib.sha256(raw).hexdigest()
            continue
        if hashlib.sha256(raw).hexdigest() != sha:
            return None
        seen[path] = sha
        if path == '/usr/lib/systemd/system/ufw.service':
            exec_path = ufw_unit_exec_start(raw)
    if exec_path is None:
        return None
    return seen, exec_path


def ufw_unit_properties():
    """PID1 can answer mid-reload; only a difference that outlasts the pauses counts."""
    for pause in (0.2, 0.4, 0):
        props = dict(line.split('=', 1) for line in run(*UFW_UNIT).decode().splitlines())
        if not pause or (props.get('DropInPaths') == '' and
                props.get('NeedDaemonReload') == 'no' and
                props.get('FragmentPath') in UFW_UNIT_FRAGMENTS):
            return props
        time.sleep(pause)


def ufw_integrity(mode):
    """Stock Ubuntu ufw 0.36.2-9build1 or Ubuntu 22.04 ufw 0.36.1-4ubuntu0.1.

    Each edition is its own pin set. A file set that matches neither is refused.
    """
    if not Path('/etc/ufw/ufw.conf').exists():
        need(not shutil.which('ufw'), 'UFW configuration missing')
        return {'enabled': False, 'class': 'absent', 'sha256': digest({})}
    document = json.loads(trusted_read(Path(__file__).with_name(UFW_PIN_FILE), package=True), object_pairs_hook=unique)
    need(document.get('schema') == 'aegis_ufw_editions_v1' and type(document.get('editions')) is list and
         len(document['editions']) == 2, 'unreviewed UFW pin document')
    pins = seen = exec_path = None
    for edition in document['editions']:
        need(type(edition) is dict and type(edition.get('files')) is dict, 'unreviewed UFW pin edition')
        matched = ufw_edition_seen(edition['files'])
        if matched is None:
            continue
        seen, exec_path = matched
        pins = edition['files']
        break
    need(pins is not None,
         'unreviewed UFW code; reviewed sets are Ubuntu ufw 0.36.2-9build1 and '
         'Ubuntu 22.04 ufw 0.36.1-4ubuntu0.1')
    require_ufw_init_samefile(exec_path)
    package = Path('/usr/lib/python3/dist-packages/ufw')
    need({str(p) for p in package.rglob('*.py')} ==
         {p for p in pins if p.startswith(str(package) + '/')}, 'unknown UFW Python module')
    # Source-loader precedence must not be replaced by an extension module or
    # a new package directory next to the eight pinned source leaves.
    need(all(p.name=='__pycache__' and p.is_dir() or str(p) in pins
             for p in package.iterdir()),'unknown UFW package leaf')
    import sys
    for p in package.rglob('*.pyc'):
        tag=sys.implementation.cache_tag
        match=re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]*)\.'+re.escape(tag)+r'(?:\.opt-([12]))?\.pyc',p.name)
        if match is None:
            # Older interpreter tags are not import candidates for this boot.
            need(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*\.cpython-[0-9]+(?:\.opt-[12])?\.pyc',p.name),
                 'unknown UFW bytecode name')
            continue
        source=package/(match[1]+'.py')
        need(str(source) in pins,'unknown UFW bytecode source')
        verify_bytecode(trusted_read(p),trusted_read(source),str(source),int(match[2] or 0))
    md5 = trusted_read('/var/lib/dpkg/info/ufw.md5sums').decode('ascii')
    packaged = {}
    for line in md5.splitlines():
        h, path = line.split(None, 1)
        packaged['/' + path] = h
    for path in seen:
        digest_md5 = ufw_packaged_digest(packaged, path)
        if digest_md5 is not None:
            need(hashlib.md5(trusted_read(path)).hexdigest() == digest_md5,
                 'UFW dpkg secondary digest mismatch')
    raw = trusted_read('/etc/default/ufw', 65536)
    values = literals(raw, {'IPV6', 'DEFAULT_INPUT_POLICY', 'DEFAULT_OUTPUT_POLICY',
        'DEFAULT_FORWARD_POLICY', 'DEFAULT_APPLICATION_POLICY', 'MANAGE_BUILTINS',
        'IPT_SYSCTL', 'IPT_MODULES'})
    need(set(values) == {'IPV6', 'DEFAULT_INPUT_POLICY', 'DEFAULT_OUTPUT_POLICY',
        'DEFAULT_FORWARD_POLICY', 'DEFAULT_APPLICATION_POLICY', 'MANAGE_BUILTINS',
        'IPT_SYSCTL', 'IPT_MODULES'} and values['IPV6'] in ('yes', 'no') and
        values['MANAGE_BUILTINS'] == 'no' and values['IPT_MODULES'] == '' and
        values['IPT_SYSCTL'] == '/etc/ufw/sysctl.conf' and all(values[k] in
        ('ACCEPT', 'DROP', 'REJECT') for k in ('DEFAULT_INPUT_POLICY',
        'DEFAULT_OUTPUT_POLICY', 'DEFAULT_FORWARD_POLICY')) and
        values['DEFAULT_APPLICATION_POLICY'] in ('ACCEPT', 'DROP', 'REJECT', 'SKIP'),
        'unsupported literal UFW defaults')
    seen['/etc/default/ufw'] = hashlib.sha256(raw).hexdigest()
    raw = trusted_read('/etc/ufw/sysctl.conf', 65536)
    need(hashlib.sha256(raw).hexdigest() == pins['/etc/ufw/sysctl.conf'],
         'unreviewed UFW sysctl policy')
    seen['/etc/ufw/sysctl.conf'] = hashlib.sha256(raw).hexdigest()
    conf = trusted_read('/etc/ufw/ufw.conf', 65536)
    values = literals(conf, {'ENABLED', 'LOGLEVEL'})
    need(values.get('ENABLED') in ('yes', 'no') and values.get('LOGLEVEL', 'off') in
         ('off', 'low', 'medium', 'high', 'full'), 'unsupported UFW configuration')
    enabled = values['ENABLED'] == 'yes'
    need(not enabled or mode != 'prerouting_scoped', 'active UFW with LAN Redirect')
    props = ufw_unit_properties()
    need(set(props) == {'FragmentPath', 'DropInPaths', 'NeedDaemonReload'} and
         props['DropInPaths'] == '' and props['NeedDaemonReload'] == 'no' and
         props['FragmentPath'] in UFW_UNIT_FRAGMENTS, 'custom or stale UFW unit')
    # systemd records the path the package installed. On jammy that is /lib,
    # and usrmerge makes it the same file as /usr/lib.
    if props['FragmentPath'] != '/usr/lib/systemd/system/ufw.service':
        need(os.path.samefile(props['FragmentPath'], '/usr/lib/systemd/system/ufw.service'),
             'custom or stale UFW unit')
    # Stable code/default hashes only; ENABLED and runtime filter rules can change
    # safely without changing the boot assessment's administrative policy bytes.
    return {'enabled': enabled, 'class': 'reviewed_nf_tables', 'sha256': digest(seen)}


def literals(raw, allowed):
    need(all(c in (9, 10) or 32 <= c <= 126 for c in raw), 'nonliteral configuration')
    result = {}
    for rawline in raw.decode('ascii').splitlines():
        line = rawline.strip()
        if not line or line.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        need(sep and key in allowed and key not in result, 'unknown literal key')
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        need(re.fullmatch(r'[A-Za-z0-9_./ -]*', value) is not None, 'shell syntax refused')
        result[key] = value
    return result


TRACE_BATCH_SCHEMA = 'aegis_auto_witness_trace_batch_v1'


def _active_trace_rule(obj):
    """One read-only trace rule as (family, oifname, daddr, sport, dport, prefix)."""
    keys(obj,('family','table','chain','expr'),('handle',))
    expr=obj['expr'];need(obj['chain']=='trace_out' and type(expr) is list and
                        len(expr)==6,'unsafe active trace rule')
    matches=[]
    for expression in expr[:5]:
        keys(expression,('match',));m=expression['match'];keys(m,('op','left','right'))
        need(m['op']=='==','unsafe active trace comparison');matches.append(m)
    lefts=[m['left'] for m in matches]
    family=lefts[1].get('payload',{}).get('protocol') if type(lefts[1]) is dict else None
    need(family in ('ip','ip6') and lefts==[
        {'meta':{'key':'oifname'}},{'payload':{'protocol':family,'field':'daddr'}},
        {'payload':{'protocol':'udp','field':'sport'}},
        {'payload':{'protocol':'udp','field':'dport'}},
        {'payload':{'base':'th','offset':64,'len':96}}],
        'unsafe active trace operands')
    interface,address,sport,dport,nonce=[m['right'] for m in matches]
    import ipaddress
    need(type(interface) is str and IFACE.fullmatch(interface) and
         type(address) is str and ipaddress.ip_address(address) in
         ipaddress.ip_network('198.18.0.0/15' if family=='ip' else '2001:db8::/32') and
         all(type(x) is int and 1024<=x<=65535 for x in (sport,dport)) and sport!=dport,
         'unsafe active trace tuple')
    # nft JSON represents raw 96-bit payload values as an integer or 0x string.
    if type(nonce) is str:
        need(re.fullmatch(r'0x[0-9a-f]{1,24}',nonce),'invalid trace payload prefix')
        nonce=int(nonce,16)
    need(type(nonce) is int and 0<=nonce<1<<96,'duplicate or invalid trace payload prefix')
    need(expr[5]=={'mangle':{'key':{'meta':{'key':'nftrace'}},'value':1}},
         'active trace mutates packet authority')
    return family,interface,address,sport,dport,nonce


def verify_active_trace_table(nft, expected=None):
    """Allow only the source witness's benign tracing projections.

    Exactly one of two shapes is admitted. The single-family witness has 8
    rows: one table, one chain and six rules of one tuple. The merged
    dual-family witness has 14 rows: one table, one chain and twelve rules,
    exactly two tuples on one oifname (one ip in 198.18.0.0/15, one ip6 in
    2001:db8::/32) with distinct source ports and six rules each. Every
    payload prefix is distinct across the whole table. Every rule is
    match-only plus `meta nftrace set 1`.

    The independent monitor uses this while borrowing the authenticated
    active actor's original OFD. With `expected` (the exact batch the
    guardian installed), every rule must also equal it field for field and
    in order. It never admits packet verdicts, mark writes, queues or an
    arbitrary AEGIS-named object.
    """
    rows=[(kind,obj) for row in nft['nftables'] for kind,obj in row.items()
          if obj.get('family')=='inet' and
             obj.get('table',obj.get('name'))=='aegis_auto_witness']
    need(len(rows) in (8,14),'active trace inventory differs')
    tables=chains=0;parsed=[]
    for kind,obj in rows:
        if kind=='table':
            keys(obj,('family','name'),('handle',));tables+=1;continue
        if kind=='chain':
            keys(obj,('family','table','name','type','hook','prio','policy'),('handle',))
            need(obj['name']=='trace_out' and obj['type']=='filter' and obj['hook']=='output'
                 and obj['prio']==-200 and obj['policy']=='accept','unsafe active trace chain')
            chains+=1;continue
        need(kind=='rule','unknown active trace object')
        parsed.append(_active_trace_rule(obj))
    need(tables==chains==1 and len(parsed)==len(rows)-2,'active trace shape differs')
    prefixes=[rule[5] for rule in parsed]
    need(len(set(prefixes))==len(prefixes),'duplicate or invalid trace payload prefix')
    tuples=list(dict.fromkeys(rule[:5] for rule in parsed))
    if len(parsed)==6:
        need(len(tuples)==1,'mixed active trace tuples')
    else:
        need(len(tuples)==2 and sorted(item[0] for item in tuples)==['ip','ip6'] and
             tuples[0][1]==tuples[1][1] and tuples[0][3]!=tuples[1][3] and
             all(sum(1 for rule in parsed if rule[:5]==item)==6 for item in tuples),
             'mixed active trace tuples')
    if expected is None:
        return
    import ipaddress
    need(type(expected) is dict and set(expected)=={'schema','rules'} and
         expected['schema']==TRACE_BATCH_SCHEMA and type(expected['rules']) is list and
         len(expected['rules'])==len(parsed),'active trace differs from installed batch')
    for observed,wanted in zip(parsed,expected['rules']):
        need(type(wanted) is dict and
             set(wanted)=={'family','oifname','daddr','sport','dport','prefix'} and
             type(wanted['daddr']) is str and
             (observed[0],observed[1],ipaddress.ip_address(observed[2]),
              observed[3],observed[4],observed[5])==
             (wanted['family'],wanted['oifname'],ipaddress.ip_address(wanted['daddr']),
              wanted['sport'],wanted['dport'],wanted['prefix']),
             'active trace differs from installed batch')


def scoped_prepared_phase(policy):
    """Admit only the exact deny-only scoped INPUT gate before BIND.

    The guardian installs it during capture registration (scoped_prepare);
    the ExecStartPre BIND writes BOUND later. The gate drops direct listener
    access and accepts only DNAT'd owner-marked flows, so it grants no egress.
    The host identity, the receipt chain and the live projection are checked;
    every other receipt combination or kernel shape refuses.
    """
    need(not policy.SCOPED_ACTIVE.exists() and not policy.SCOPED_ACTIVE.is_symlink(),
         'scoped active receipt without bound owner')
    intent = policy._scoped_read(policy.SCOPED_INTENT)
    need(type(intent) is dict and type(intent.get('binding')) is dict,
         'scoped prepared intent invalid')
    binding = policy._scoped_binding(intent['binding'], check_host=True)
    need(intent == policy._scoped_intent(binding), 'scoped prepared intent changed')
    prepared = policy._scoped_prepared(binding, live=True)
    retire = policy.SCOPED_RETIRE_INTENT
    if retire.exists() or retire.is_symlink():
        # A prepared-only retire publishes its exact intent before deleting
        # this same table; any bound/active or changed record still refuses.
        need(policy._scoped_read(retire) == {
            'schema': 'aegis_auto_scoped_redirect_retire_intent_v1',
            'intent_sha256': policy._scoped_hash(intent),
            'prepared_sha256': policy._scoped_hash(prepared),
            'bound_sha256': None, 'active_sha256': None,
            'prior_policy': prepared['policy'], 'reboot': False},
            'scoped prepared retire intent changed')
    need(not policy.SCOPED_ACTIVE.exists() and not policy.SCOPED_ACTIVE.is_symlink(),
         'scoped prepared phase changed')
    return binding


def verified_owned_tables(nft, state_path, binding_overrides=None, *, binding_candidates=None,
                          binding_candidate_provider=None, binding_observer=None, allow_active_trace=False,
                          expected_active_trace=None, expected_state_sha256=None,
                          stale_capture_ok=False, pending_capture=False):
    import aegis_auto_guard_policy as policy
    present = {(o.get('family'), o.get('name')) for x in nft['nftables']
               for kind, o in x.items() if kind == 'table' and o.get('name') in OWNED}
    verified = set()
    if ('inet', 'aegis_device_guard') in present:
        raw = trusted_read(state_path, 16384)
        if expected_state_sha256 is not None:
            need(type(expected_state_sha256) is str and
                 re.fullmatch(r'[0-9a-f]{64}', expected_state_sha256) is not None and
                 hashlib.sha256(raw.rstrip(b'\n')).hexdigest() == expected_state_sha256,
                 'preapply guard state changed')
        def binding(role):
            if binding_overrides is not None:return binding_overrides.get(role)
            try:return trusted_read(str(state_path) + '.' + role + '-binding', 4096)
            except FileNotFoundError:return None
        # A start hook killed after publishing the capture receipt has not
        # installed that accept. Ignore the receipt and require the closed table.
        try:
            capture_binding = None if pending_capture else trusted_read(str(state_path) + '.capture-binding', 4096)
        except FileNotFoundError:
            capture_binding = None
        if capture_binding is not None:
            bound_capture = decode(capture_binding)
            need(type(bound_capture) is dict and
                 type(bound_capture.get('ifindex')) is int and
                 bound_capture['ifindex'] > 0, 'capture numeric binding lost its live interface')
            live = interface_index('aegis-tun0')
            if live is None and not stale_capture_ok:
                # Only the explicit device stop-window proof may exclude a
                # vanished TUN; every other check below still runs in full.
                raise CaptureInterfaceVanished('capture numeric binding lost its live interface')
            need(live is None or live == bound_capture['ifindex'],
                 'capture numeric binding lost its live interface')
        with prefetch(GUARD_JSON,GUARD_TEXT):
            json_raw=run(*GUARD_JSON)
            text_raw=run(*GUARD_TEXT)
        pairs=[{'client':binding('client'),'manager':binding('manager')}]
        # Resolve the original typed Stop candidate after receipt reads. A
        # revocation can precede nft replacement; every candidate must still
        # verify the exact complete JSON/text snapshot below, including all
        # chains/rules/handles. No failed snapshot becomes a permission.
        need(binding_candidate_provider is None or callable(binding_candidate_provider),
             'invalid monitor binding provider')
        need(binding_observer is None or callable(binding_observer),'invalid monitor binding observer')
        if binding_candidates is not None:
            need(type(binding_candidates) is list and len(binding_candidates)<=4,
                 'monitor binding candidate bound')
            need(all(type(pair)is dict and set(pair)=={'client','manager'}for pair in binding_candidates),
                 'bad monitor binding pair')
            pairs+=binding_candidates
        def candidates():
            yield from pairs
            if binding_candidate_provider is not None:
                fresh=binding_candidate_provider()
                need(type(fresh)is list and len(fresh)<=4,'monitor binding candidate bound')
                yield from fresh
        schema=[line.partition(b'=')[2] for line in raw.splitlines()
                if line.partition(b'=')[0]==b'schema']
        need(len(schema)==1,'guard schema missing or duplicate')
        if schema[0]==b'aegis_device_guard_v1':
            try:
                policy.verify_expected_legacy_policy(raw,json_raw,text_raw,
                    boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                    capture_binding=capture_binding)
            except policy.PolicyRefused as error:
                raise ForeignPolicyRefused('persistent v1 guard differs from authenticated policy') from error
        else:
            last_refused = None
            for pair in candidates():
                need(type(pair) is dict and set(pair)=={'client','manager'},'bad monitor binding pair')
                try:
                    policy.verify_expected_policy(raw,json_raw,text_raw,pair['client'],pair['manager'],
                        boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                        capture_binding=capture_binding,
                        **({'stale_capture_ok': True} if stale_capture_ok else {}))
                except policy.PolicyRefused as refused:
                    last_refused = refused
                    continue
                if binding_observer is not None:binding_observer(pair)
                break
            else:
                try:
                    need(False,'persistent guard differs from every authenticated binding')
                except ForeignPolicyRefused as refused:
                    if (last_refused is not None and last_refused.args and
                            type(last_refused.args[0]) is str):
                        refused.inner = last_refused.args[0]
                    raise
        verified.add(('inet', 'aegis_device_guard'))
    for table, path, verifier in (
        ('aegis_auto_redirect', policy.SCOPED_ACTIVE, policy.scoped_verify),
        ('aegis_auto_local_redirect', policy.LOCAL_ACTIVE, policy.local_verify)):
        if ('ip', table) not in present:
            continue
        if (table == 'aegis_auto_redirect' and not policy.SCOPED_BOUND.exists() and
                not policy.SCOPED_BOUND.is_symlink()):
            # Prepared before BIND (r9/r14 #36): exact gate only, never BOUND-less
            # PREROUTING. A symlinked BOUND takes the strict O_NOFOLLOW read below.
            scoped_prepared_phase(policy)
            verified.add(('ip', table))
            continue
        bound_path = policy.SCOPED_BOUND if table == 'aegis_auto_redirect' else policy.LOCAL_BOUND
        bound = policy._scoped_read(bound_path)
        intent_path = policy.SCOPED_INTENT if table == 'aegis_auto_redirect' else policy.LOCAL_INTENT
        binding = policy._scoped_read(intent_path)['binding']
        try:
            verifier(binding, bound['invocation_id'],
                     config_semantic_sha256=binding['config_semantic_sha256'],
                     **({'active': path.exists()} if table == 'aegis_auto_redirect' else {}))
        except (OSError, policy.PolicyRefused) as original_error:
            if table != 'aegis_auto_local_redirect':
                raise
            # Stop may retire Main's cgroup before its exact local NAT table.
            # Independent complete deny, revoked client binding and the exact
            # durable Stop owner are mandatory; runtime verification stays live.
            try:
                policy.local_verify_stopping(binding, bound['invocation_id'],
                    config_semantic_sha256=binding['config_semantic_sha256'])
            except (OSError, policy.PolicyRefused):
                raise original_error
        verified.add(('ip', table))
    # Witness calls assessment immediately before creation and after removal.
    # A trace table outside that serialized operation is never name-admitted.
    # The merged witness's own mid-window sample names the exact batch.
    need(expected_active_trace is None or
         (allow_active_trace and ('inet','aegis_auto_witness') in present),
         'installed trace batch missing')
    if ('inet','aegis_auto_witness') in present:
        need(allow_active_trace,'witness table outside held lease')
        verify_active_trace_table(nft,expected_active_trace)
        verified.add(('inet','aegis_auto_witness'))
    need((('inet', 'aegis_b14_gateway') in present) ==
         (('bridge', 'aegis_b14_ports') in present),
         'gateway bridge guard/table pairing changed')
    if ('inet', 'aegis_b14_gateway') in present:
        import aegis_gateway_policy_verify as gateway_verify
        try:
            gateway_verify.verify_snapshot(nft, run(*GATEWAY_SET_TEXT),
                                           run(*GATEWAY_TABLE_TEXT))
        except (OSError, gateway_verify.GatewayPolicyRefused) as error:
            raise ForeignPolicyRefused('gateway differs from authenticated source policy') from error
        verified.add(('inet', 'aegis_b14_gateway'))
        verified.add(('bridge', 'aegis_b14_ports'))
    return verified


def exact_stopped_local_cgroup_spelling(first, second, verified):
    """Accept one source-bound nft display change after an exact owned Stop.

    The caller must restrict this to the monitor's held GuardLock and
    AssessmentLock path. This function grants no packet permission.
    """
    if ('ip', 'aegis_auto_local_redirect') not in verified:
        return False
    left = first.get('nftables') if type(first) is dict else None
    right = second.get('nftables') if type(second) is dict else None
    if type(left) is not list or type(right) is not list or len(left) != len(right):
        return False
    differences = [i for i, (a, b) in enumerate(zip(left, right)) if a != b]
    if len(differences) != 1:
        return False
    index = differences[0]
    before, after = left[index], right[index]
    if (type(before) is not dict or type(after) is not dict or
            set(before) != {'rule'} or set(after) != {'rule'} or
            type(before['rule']) is not dict or type(after['rule']) is not dict):
        return False
    b, a = before['rule'], after['rule']
    if not (b.get('family') == a.get('family') == 'ip' and
            b.get('table') == a.get('table') == 'aegis_auto_local_redirect' and
            b.get('chain') == a.get('chain') == 'output'):
        return False
    be, ae = b.get('expr'), a.get('expr')
    if type(be) is not list or type(ae) is not list or len(be) != 3 or len(ae) != 3:
        return False
    left_match, right_match = be[0], ae[0]
    if (type(left_match) is not dict or type(right_match) is not dict or
            type(left_match.get('match')) is not dict or
            type(right_match.get('match')) is not dict):
        return False
    expected = {'op': '==', 'left': {'socket': {'key': 'cgroupv2'}}}
    if not (all(left_match['match'].get(k) == v for k, v in expected.items()) and
            all(right_match['match'].get(k) == v for k, v in expected.items())):
        return False
    import aegis_auto_guard_policy as policy
    intent = policy._scoped_read(policy.LOCAL_INTENT)
    if type(intent) is not dict or type(intent.get('binding')) is not dict:
        return False
    binding = policy._local_binding(intent['binding'], check_host=False)
    bound = policy._local_bound(binding,
                                policy._scoped_read(policy.LOCAL_BOUND)['invocation_id'],
                                check_host=False)
    path, inode = bound['cgroup_path'], str(bound['cgroup_inode'])
    if not (left_match['match'].get('right') == path and
            right_match['match'].get('right') == inode and
            b.get('comment') == a.get('comment') ==
            policy._local_intent(binding)['owner_marker']):
        return False
    # Compare every complete normalized atom. Only the original owner rule's
    # displayed cgroup operand may differ; a changed foreign or other owned
    # row remains a PolicySnapshotChanged refusal.
    canonical = copy.deepcopy(second)
    canonical['nftables'][index]['rule']['expr'][0]['match']['right'] = path
    if canonical != first:
        return False
    # A named first snapshot was already admitted by verified_owned_tables.
    # The stopped verifier now proves the protected bound inode, exact local
    # JSON/text policy, durable deny and Stop owner again against the kernel.
    policy.local_verify_stopping(binding, bound['invocation_id'],
                                 config_semantic_sha256=binding['config_semantic_sha256'])
    confirmed = normalize(decode(run('nft', '--json', 'list', 'ruleset')))
    return confirmed == second


# Explicit device role (install.sh client ... --device-id ... --profile
# full-wide-tun): its IPv4 capture is setup-wide-linux-redirect.sh in strict
# cgroup mode with fixed ports. AUTO never installs these chains. They are
# admitted only as exactly one of two complete renderings of the same
# iptables-save text, bound to the device client's unit cgroup. nft 1.0.9
# stores `-p tcp`/`-p udp` in the ip family as an ip protocol payload match.
# Debian 12 iptables 1.8.9 with nft 1.0.6 stores every one of those matches
# as meta l4proto and leaves the save text unchanged. A mixture of the two
# forms, a numeric protocol, or any other expression matches neither
# rendering. The xt matches and REDIRECT/REJECT targets are opaque in nft
# JSON, so their parameters are proven by the exact -save text and the JSON
# shape by the exact expressions.
_IP_PROTOCOL = {'payload': {'protocol': 'ip', 'field': 'protocol'}}
_L4PROTO = {'meta': {'key': 'l4proto'}}
DEVICE_CAPTURE_CGROUP = 'system.slice/aegis-client.service'
DEVICE_CAPTURE_TUN = 'aegis-tun0'
DEVICE_CAPTURE_TCP = 15080
DEVICE_CAPTURE_UDP = 15081
DEVICE_CAPTURE_AUTO_RECORDS = ('auto-guardian-install.json', 'auto-guardian-policy.json',
                               'device-guard.conf.auto-lease-split', 'auto-stop-intent.json',
                               'auto-stage-owner.json', 'auto-guard-rotation-intent.json')
_NAT_BASE = {'PREROUTING': ('prerouting', -100), 'INPUT': ('input', 100),
             'OUTPUT': ('output', -100), 'POSTROUTING': ('postrouting', 100)}
_SAVE_COUNTER = re.compile(r'\[\d+:\d+\]$')


def _device_capture_expected():
    tcp, udp, cg = DEVICE_CAPTURE_TCP, DEVICE_CAPTURE_UDP, DEVICE_CAPTURE_CGROUP
    def match(left, right):
        return {'match': {'op': '==', 'left': left, 'right': right}}
    proto = {'payload': {'protocol': 'ip', 'field': 'protocol'}}
    l4 = {'meta': {'key': 'l4proto'}}
    oif = {'meta': {'key': 'oifname'}}
    def dport(kind, port):
        return match({'payload': {'protocol': kind, 'field': 'dport'}}, port)
    def xt(kind, name):
        return {'xt': {'type': kind, 'name': name}}
    counter, ret = {'counter': None}, {'return': None}
    def jump(target):
        return [counter, {'jump': {'target': target}}]
    local = xt('match', 'addrtype')
    json_rules = {
        ('ip', 'nat', 'OUTPUT'): [[match(proto, 'tcp')] + jump('AEGIS_WIDE_OUTPUT'),
                                  [match(proto, 'udp')] + jump('AEGIS_WIDE_OUTPUT')],
        ('ip', 'nat', 'AEGIS_WIDE_OUTPUT'): [
            [match(oif, 'lo'), counter, ret], [xt('match', 'cgroup'), counter, ret],
            [match(proto, 'tcp'), local, dport('tcp', tcp), counter, ret],
            [match(proto, 'tcp'), counter, xt('target', 'REDIRECT')],
            [match(proto, 'udp'), local, dport('udp', udp), counter, ret],
            # mDNS keeps its link-local path; the device guard admits or drops it.
            [match({'payload': {'protocol': 'ip', 'field': 'daddr'}}, '203.0.113.228'),
             dport('udp', 5353), counter, ret],
            [match(proto, 'udp'), counter, xt('target', 'REDIRECT')]],
        ('ip', 'nat', 'AEGIS_WIDE_PREROUTING'): [
            [match(proto, 'tcp'), local, dport('tcp', tcp), counter, ret],
            [match(proto, 'udp'), local, dport('udp', tcp), counter, ret],
            [match(proto, 'tcp'), counter, xt('target', 'REDIRECT')],
            [dport('udp', 53), counter, xt('target', 'REDIRECT')]],
        ('ip', 'filter', 'FORWARD'): [jump('AEGIS_WIDE_FORWARD')],
        ('ip', 'filter', 'AEGIS_WIDE_FILTER'): [
            [match(oif, 'lo'), counter, ret], [xt('match', 'cgroup'), counter, ret],
            [match(proto, 'udp'), local, dport('udp', tcp), counter, ret],
            [match(proto, 'udp'), local, dport('udp', udp), counter, ret]],
        ('ip', 'filter', 'AEGIS_WIDE_FORWARD'): [[counter, {'drop': None}]],
        ('ip6', 'filter', 'FORWARD'): [jump('AEGIS_WIDE_FORWARD')],
        ('ip6', 'filter', 'OUTPUT'): [jump('AEGIS_WIDE_V6')],
        ('ip6', 'filter', 'AEGIS_WIDE_V6'): [
            [match(oif, 'lo'), counter, ret], [match(oif, DEVICE_CAPTURE_TUN), counter, ret],
            [xt('match', 'cgroup'), counter, ret],
            [match(l4, 'tcp'), local, dport('tcp', tcp), counter, ret],
            [match(l4, 'udp'), local, dport('udp', tcp), counter, ret],
            [match({'payload': {'protocol': 'ip6', 'field': 'daddr'}}, 'ff02::fb'),
             dport('udp', 5353), counter, ret],
            [counter, xt('target', 'REJECT')]],
        ('ip6', 'filter', 'AEGIS_WIDE_FORWARD'): [[counter, {'drop': None}]],
    }
    path = '-m cgroup --path "%s" -j RETURN' % cg
    save = {
        ('ip', 'nat'): [
            ':PREROUTING ACCEPT', ':INPUT ACCEPT', ':OUTPUT ACCEPT', ':POSTROUTING ACCEPT',
            ':AEGIS_WIDE_OUTPUT -', ':AEGIS_WIDE_PREROUTING -',
            '-A OUTPUT -p tcp -j AEGIS_WIDE_OUTPUT', '-A OUTPUT -p udp -j AEGIS_WIDE_OUTPUT',
            '-A AEGIS_WIDE_OUTPUT -o lo -j RETURN', '-A AEGIS_WIDE_OUTPUT ' + path,
            '-A AEGIS_WIDE_OUTPUT -p tcp -m addrtype --dst-type LOCAL -m tcp --dport %d -j RETURN' % tcp,
            '-A AEGIS_WIDE_OUTPUT -p tcp -j REDIRECT --to-ports %d' % tcp,
            '-A AEGIS_WIDE_OUTPUT -p udp -m addrtype --dst-type LOCAL -m udp --dport %d -j RETURN' % udp,
            '-A AEGIS_WIDE_OUTPUT -d 203.0.113.228/32 -p udp -m udp --dport 5353 -j RETURN',
            '-A AEGIS_WIDE_OUTPUT -p udp -j REDIRECT --to-ports %d' % udp,
            '-A AEGIS_WIDE_PREROUTING -p tcp -m addrtype --dst-type LOCAL -m tcp --dport %d -j RETURN' % tcp,
            '-A AEGIS_WIDE_PREROUTING -p udp -m addrtype --dst-type LOCAL -m udp --dport %d -j RETURN' % tcp,
            '-A AEGIS_WIDE_PREROUTING -p tcp -j REDIRECT --to-ports %d' % tcp,
            '-A AEGIS_WIDE_PREROUTING -p udp -m udp --dport 53 -j REDIRECT --to-ports %d' % tcp],
        ('ip', 'filter'): [
            ':AEGIS_WIDE_FILTER -', ':AEGIS_WIDE_FORWARD -',
            '-A FORWARD -j AEGIS_WIDE_FORWARD',
            '-A AEGIS_WIDE_FILTER -o lo -j RETURN', '-A AEGIS_WIDE_FILTER ' + path,
            '-A AEGIS_WIDE_FILTER -p udp -m addrtype --dst-type LOCAL -m udp --dport %d -j RETURN' % tcp,
            '-A AEGIS_WIDE_FILTER -p udp -m addrtype --dst-type LOCAL -m udp --dport %d -j RETURN' % udp,
            '-A AEGIS_WIDE_FORWARD -j DROP'],
        ('ip6', 'filter'): [
            ':AEGIS_WIDE_FORWARD -', ':AEGIS_WIDE_V6 -',
            '-A FORWARD -j AEGIS_WIDE_FORWARD', '-A OUTPUT -j AEGIS_WIDE_V6',
            '-A AEGIS_WIDE_FORWARD -j DROP',
            '-A AEGIS_WIDE_V6 -o lo -j RETURN', '-A AEGIS_WIDE_V6 -o %s -j RETURN' % DEVICE_CAPTURE_TUN,
            '-A AEGIS_WIDE_V6 ' + path,
            '-A AEGIS_WIDE_V6 -p tcp -m addrtype --dst-type LOCAL -m tcp --dport %d -j RETURN' % tcp,
            '-A AEGIS_WIDE_V6 -p udp -m addrtype --dst-type LOCAL -m udp --dport %d -j RETURN' % tcp,
            '-A AEGIS_WIDE_V6 -d ff02::fb/128 -p udp -m udp --dport 5353 -j RETURN',
            '-A AEGIS_WIDE_V6 -j REJECT --reject-with icmp6-port-unreachable'],
    }
    return json_rules, save


def _nft106_ip_protocol_edition(json_rules):
    """Rewrite the whole 1.0.9 edition into the Debian 12 iptables 1.8.9 form.

    Every ip protocol payload match becomes meta l4proto. ip6 rules already
    use meta l4proto in both editions and stay untouched.
    """
    def walk(node):
        if type(node) is list:
            return [walk(item) for item in node]
        if type(node) is not dict:
            return node
        match = node.get('match') if set(node) == {'match'} else None
        if (type(match) is dict and set(match) == {'op', 'left', 'right'} and
                match.get('op') == '==' and match.get('left') == _IP_PROTOCOL and
                match.get('right') in ('tcp', 'udp')):
            return {'match': {'op': '==', 'left': _L4PROTO, 'right': match['right']}}
        return {key: walk(value) for key, value in node.items()}
    return walk(json_rules)


def _device_capture_json_editions(json_rules):
    nft106 = _nft106_ip_protocol_edition(json_rules)
    need(nft106 != json_rules, 'device capture editions collapsed')
    return (json_rules, nft106)


def _device_capture_role(state_path, mode):
    """The explicit v2 device role: no AUTO lease or guardian record exists."""
    if mode != 'full-wide-tun' or not Path(state_path).exists():
        return False
    fields = {}
    for line in trusted_read(state_path, 16384).decode('ascii').splitlines():
        key, sep, value = line.partition('=')
        need(sep and key not in fields, 'invalid device capture state')
        fields[key] = value
    if (fields.get('schema') != 'aegis_device_guard_v2' or
            fields.get('capture_profile', 'full-wide-tun') != 'full-wide-tun' or
            fields.get('manager') not in ('NetworkManager.service', 'systemd-networkd.service')):
        return False
    parent = Path(state_path).parent
    if any(os.path.lexists(parent / name) for name in DEVICE_CAPTURE_AUTO_RECORDS
           if name != 'device-guard.conf.auto-lease-split'):
        return False
    split = parent / 'device-guard.conf.auto-lease-split'
    if os.path.lexists(split):
        # Only the guard's own explicit recovery marker; anything else is AUTO.
        try:
            if trusted_read(split, 64) != b'capture-recovery-in-progress-v1\n':
                return False
        except (OSError, ValueError):
            return False
    return not any(parent.glob('auto-guardian-install-passive-*.json'))


def _save_sections(raw):
    """Ordered (table, lines) of an iptables-nft -save text; comments dropped."""
    need(type(raw) is bytes and len(raw) <= MAX_INPUT, 'xtables size bound')
    sections, current = [], None
    for line in raw.decode('ascii').splitlines():
        if not line or line.startswith('#'):
            continue
        if line.startswith('*'):
            need(current is None and all(t != line[1:] for t, _ in sections),
                 'nested or duplicate xtables table')
            current = (line[1:], [])
        elif line == 'COMMIT':
            need(current is not None, 'unpaired xtables commit')
            sections.append(current)
            current = None
        else:
            need(current is not None, 'xtables line outside table')
            current[1].append(line)
    need(current is None, 'incomplete xtables save')
    return sections


def _save_line(line):
    # Chain headers carry live packet counters; the rest is exact.
    if line.startswith(':'):
        need(_SAVE_COUNTER.search(line) is not None, 'invalid xtables chain')
        return _SAVE_COUNTER.sub('', line).rstrip()
    return line


def _save_join(sections):
    return ''.join('*%s\n%sCOMMIT\n' % (table, ''.join(l + '\n' for l in lines))
                   for table, lines in sections).encode('ascii')


def _capture_item(item):
    """(kind, obj, family, table) of an nft inventory item, or None."""
    kind, obj = next(iter(item.items()))
    if kind == 'metainfo' or type(obj) is not dict:
        return None
    return kind, obj, obj.get('family'), obj.get('name') if kind == 'table' else obj.get('table')


def _is_device_capture(item):
    found = _capture_item(item)
    if found is None:
        return False
    kind, obj, family, table = found
    if (family, table) == ('ip', 'nat'):
        return True
    if (family, table) not in (('ip', 'filter'), ('ip6', 'filter')):
        return False
    owned = lambda name: type(name) is str and name.startswith('AEGIS_WIDE')
    if kind == 'chain':
        return owned(obj.get('name'))
    if kind == 'rule':
        targets = [value.get('target') for expr in obj.get('expr', []) if type(expr) is dict
                   for verdict, value in expr.items()
                   if verdict in ('jump', 'goto') and type(value) is dict]
        return owned(obj.get('chain')) or any(owned(x) for x in targets)
    return False


def _drop_absent_filter_builtins(nft, saves):
    """Drop filter builtin headers that iptables-save prints for chains nft never created.

    A header with a rule is kept, so a real chain that nft does not show
    still fails the inventory check.
    """
    items = nft.get('nftables') if type(nft) is dict else []
    remaining = set()
    for item in items:
        found = _capture_item(item)
        if found is not None and found[0] == 'chain':
            remaining.add((found[2], found[3], found[1].get('name')))
    merged = dict(saves)
    for family in ('ip', 'ip6'):
        raw = saves.get(family)
        if type(raw) is not bytes:
            continue
        rebuilt = []
        for table, lines in _save_sections(raw):
            body = lines
            if table == 'filter':
                ruled = {line.split()[1] for line in body
                         if line.startswith('-A ') and len(line.split()) > 1}
                body = [line for line in body if not (
                    line.startswith(':') and line[1:].split()[0] in BUILTINS and
                    line[1:].split()[0] not in ruled and
                    (family, 'filter', line[1:].split()[0]) not in remaining)]
            rebuilt.append((table, body))
        merged[family] = _save_join(rebuilt)
    return merged


def _strip_inert_nat_residue(nft, saves):
    """Drop iptables-nft's empty nat table left after wide teardown.

    The nat table may contain only the base chains that were actually
    created. iptables-save still prints all four ACCEPT builtins, and it
    prints filter builtins whose nft chains were never created. A rule, a
    custom chain, or a different policy stays in the inventory so
    assess_rules still refuses it.
    """
    items = nft.get('nftables') if type(nft) is dict else None
    if type(items) is not list or type(saves) is not dict or type(saves.get('ip')) is not bytes:
        return nft, saves
    nat, rest = [], []
    for item in items:
        found = _capture_item(item)
        if found is not None and found[2] == 'ip' and found[3] == 'nat':
            nat.append(found)
        else:
            rest.append(item)
    if not nat:
        try:
            return nft, _drop_absent_filter_builtins(nft, saves)
        except ForeignPolicyRefused:
            return nft, saves
    names = []
    for kind, obj, _family, _table in nat:
        if kind == 'table':
            if (set(obj) - {'family', 'name', 'handle'} or obj.get('family') != 'ip' or
                    obj.get('name') != 'nat'):
                return nft, saves
            continue
        if kind != 'chain' or obj.get('name') not in _NAT_BASE:
            return nft, saves
        if ((obj.get('type'), obj.get('hook'), obj.get('prio'), obj.get('policy')) !=
                ('nat', *_NAT_BASE[obj['name']], 'accept') or
                set(obj) - {'family', 'table', 'name', 'handle', 'type', 'hook', 'prio', 'policy'}):
            return nft, saves
        names.append(obj['name'])
    # iptables-nft creates a base chain only when that hook is used, while
    # iptables-save still prints all four builtins. Any subset is inert.
    if len(names) != len(set(names)) or not set(names) <= set(_NAT_BASE):
        return nft, saves
    try:
        sections = _save_sections(saves['ip'])
        nat_lines, kept = None, []
        for table, lines in sections:
            if table == 'nat':
                nat_lines = [_save_line(line) for line in lines]
            else:
                kept.append((table, lines))
    except ForeignPolicyRefused:
        return nft, saves
    if nat_lines != [':PREROUTING ACCEPT', ':INPUT ACCEPT', ':OUTPUT ACCEPT', ':POSTROUTING ACCEPT']:
        return nft, saves
    stripped = dict(saves)
    stripped['ip'] = _save_join(kept)
    result = {'nftables': rest}
    try:
        return result, _drop_absent_filter_builtins(result, stripped)
    except ForeignPolicyRefused:
        return nft, saves


def device_capture_admission(nft, saves, state_path=STATE, mode='full-wide-tun',
                             binding_overrides=None):
    """Remove exactly the explicit device role's capture (or its teardown residue).

    Returns (nft, saves) for assess_rules. Outside the explicit device role,
    an empty iptables-nft nat table is removed, and filter builtin headers
    that have no nft chain and no rules are removed. Inside it, a partial or
    different capture is refused here; no other object is removed or relaxed.
    """
    if not _device_capture_role(state_path, mode):
        return _strip_inert_nat_residue(nft, saves)
    json_rules, save_expected = _device_capture_expected()
    editions = _device_capture_json_editions(json_rules)
    items = nft['nftables']
    sections = {family: _save_sections(saves[family]) for family in ('ip', 'ip6')}
    capture = [item for item in items if _is_device_capture(item)]
    capture_save = {}
    for family in sections:
        for table, lines in sections[family]:
            selected = lines if (family, table) == ('ip', 'nat') else [
                l for l in lines if 'AEGIS_WIDE' in l]
            capture_save[(family, table)] = [_save_line(l) for l in selected]
    present = (any('AEGIS_WIDE' in l for lines in capture_save.values() for l in lines) or
               any(_capture_item(i)[0] != 'table' and 'AEGIS_WIDE' in json.dumps(i)
                   for i in capture))
    rules, chains, tables = {}, set(), set()
    for item in capture:
        kind, obj, family, table = _capture_item(item)
        if kind == 'table':
            keys(obj, ('family', 'name'), ('handle',))
            tables.add((family, table))
        elif kind == 'chain':
            keys(obj, ('family', 'table', 'name'), ('handle', 'type', 'hook', 'prio', 'policy'))
            name = obj['name']
            if (family, table) == ('ip', 'nat') and name in _NAT_BASE:
                need((obj.get('type'), obj.get('hook'), obj.get('prio'), obj.get('policy')) ==
                     ('nat', *_NAT_BASE[name], 'accept'), 'device capture nat base chain differs')
            else:
                need(name.startswith('AEGIS_WIDE') and
                     not set(obj) & {'type', 'hook', 'prio', 'policy'},
                     'device capture chain differs')
            need((family, table, name) not in chains, 'duplicate device capture chain')
            chains.add((family, table, name))
        elif kind == 'rule':
            keys(obj, ('family', 'table', 'chain', 'expr'), ('handle',))
            rules.setdefault((family, table, obj['chain']), []).append(normalize(obj['expr']))
        else:
            need(False, 'device capture object differs')
    outside = {k: v for k, v in capture_save.items() if k not in save_expected and v}
    need(not outside, 'device capture outside its tables')
    if present:
        need(sum(rules == edition for edition in editions) == 1,
             'device capture rules differ')
        need(('ip', 'nat') in tables, 'device capture nat table missing')
        nat = {c[2] for c in chains if c[:2] == ('ip', 'nat')}
        need({'AEGIS_WIDE_OUTPUT', 'AEGIS_WIDE_PREROUTING', 'OUTPUT'} <= nat <=
             {'AEGIS_WIDE_OUTPUT', 'AEGIS_WIDE_PREROUTING', *_NAT_BASE},
             'device capture nat chains differ')
        need({c for c in chains if c[:2] != ('ip', 'nat')} ==
             {('ip', 'filter', 'AEGIS_WIDE_FILTER'), ('ip', 'filter', 'AEGIS_WIDE_FORWARD'),
              ('ip6', 'filter', 'AEGIS_WIDE_FORWARD'), ('ip6', 'filter', 'AEGIS_WIDE_V6')},
             'device capture filter chains differ')
        for key, expected in save_expected.items():
            need(capture_save.get(key) == expected, 'device capture save differs')
        if binding_overrides is not None:
            binding = binding_overrides.get('client')
        else:
            try:
                binding = decode(trusted_read(str(state_path) + '.client-binding', 4096))
            except FileNotFoundError:
                binding = None
        need(binding is None or (type(binding) is dict and
             binding.get('path') == DEVICE_CAPTURE_CGROUP),
             'device capture not bound to the device client cgroup')
    else:
        # Teardown residue: iptables-nft keeps the lazily created nat base
        # chains. Only empty standard nat base chains are inert residue.
        need(not rules and all(c[:2] == ('ip', 'nat') and c[2] in _NAT_BASE for c in chains),
             'device capture residue differs')
        if ('ip', 'nat') in tables or ('ip', 'nat') in capture_save:
            need(capture_save.get(('ip', 'nat')) ==
                 [':PREROUTING ACCEPT', ':INPUT ACCEPT', ':OUTPUT ACCEPT', ':POSTROUTING ACCEPT'],
                 'device capture residue differs')
    kept = [item for item in items if not _is_device_capture(item)]
    remaining = set()
    for item in kept:
        found = _capture_item(item)
        if found is not None and found[0] == 'chain':
            remaining.add((found[2], found[3], found[1].get('name')))
    stripped = {}
    for family in ('ip', 'ip6'):
        out = []
        for table, lines in sections[family]:
            if (family, table) == ('ip', 'nat'):
                continue
            body = [l for l in lines if 'AEGIS_WIDE' not in l]
            if table == 'filter':
                # iptables-nft -save prints every builtin even when its nft base
                # chain was never created. Drop only such empty absent builtins.
                ruled = {l.split()[1] for l in body if l.startswith('-A ') and len(l.split()) > 1}
                body = [l for l in body if not (
                    l.startswith(':') and l[1:].split()[0] in BUILTINS and
                    l[1:].split()[0] not in ruled and
                    (family, 'filter', l[1:].split()[0]) not in remaining)]
            out.append((table, body))
        stripped[family] = _save_join(out)
    return {'nftables': kept}, stripped


def assess_foreign_policy(uplink, *, mode='full-wide-tun', state_path=STATE, binding_overrides=None, require_guard=False, binding_candidates=None, binding_candidate_provider=None, binding_observer=None, allow_active_trace=False, allow_stopped_local_display_transition=False, expected_active_trace=None, expected_state_sha256=None, stale_capture_ok=False, pending_capture=False):
    need(os.geteuid() == 0, 'root required')
    need(mode in ('full-wide-tun', 'wide-redirect-safe', 'prerouting_scoped'), 'unknown mode')
    # The pre-snapshot reads are independent; they start together and every
    # result is evaluated in the original order. All finish before snapshot 1.
    early = [IPTABLES_VERSION, LINK_INVENTORY]
    if Path('/etc/ufw/ufw.conf').exists():
        early.append(UFW_UNIT)
    with prefetch(*early):
        backend = run(*IPTABLES_VERSION).decode('ascii').strip()
        need('(nf_tables)' in backend, 'legacy xtables backend')
        ufw = ufw_integrity(mode)
        if Path(state_path).exists():
            fields={}
            for line in trusted_read(state_path,16384).decode('ascii').splitlines():
                k,sep,v=line.partition('=')
                need(sep and k not in fields,'invalid foreign policy administrative state')
                fields[k]=v
            if 'foreign_policy' in fields or 'ufw_integrity_sha256' in fields:
                need(fields.get('foreign_policy')=='filter_only' and
                     fields.get('ufw_integrity_sha256')==ufw['sha256'],
                     'UFW integrity differs from assessed administrative state')
        check_links(uplink)
    # Two complete snapshots detect policy transactions during cross-parsing.
    first = decode(run(*RULESET))
    need(not require_guard or any(x.get('table',{}).get('family')=='inet' and
        x.get('table',{}).get('name')=='aegis_device_guard' for x in first['nftables']),
        'persistent guard table missing')
    owned = verified_owned_tables(first, state_path, binding_overrides,
        binding_candidates=binding_candidates,binding_candidate_provider=binding_candidate_provider,
        binding_observer=binding_observer,allow_active_trace=allow_active_trace,
        expected_active_trace=expected_active_trace,
        expected_state_sha256=expected_state_sha256,
        **({'stale_capture_ok': True} if stale_capture_ok else {}), **({'pending_capture': True} if pending_capture else {}))
    # All four saves run together between the snapshots. Each is consumed in
    # order, and the block reaps every one before snapshot 2 can start.
    present = [c for c in ('iptables-legacy-save', 'ip6tables-legacy-save') if shutil.which(c)]
    with prefetch(('iptables-save',), ('ip6tables-save',), *((c,) for c in present)):
        saves = {f: run(c) for f, c in (('ip', 'iptables-save'), ('ip6', 'ip6tables-save'))}
        legacy = [run(c) if c in present else b'' for c in
                  ('iptables-legacy-save', 'ip6tables-legacy-save')]
    for name in ('ip', 'ip6', 'arp'):
        path = Path('/proc/net/' + name + '_tables_names')
        if path.exists():
            need(set(path.read_text().split()) <= {'filter', 'nat', 'raw', 'mangle', 'security'},
                 'unknown legacy table')
    admitted, admitted_saves = device_capture_admission(
        first, saves, state_path, mode, binding_overrides)
    projection = assess_rules(admitted, admitted_saves, legacy, verified_owned=owned)
    second = decode(run(*RULESET))
    if ('inet', 'aegis_b14_gateway') in owned:
        import aegis_gateway_policy_verify as gateway_verify
        try:
            gateway_verify.verify_snapshot(second, run(*GATEWAY_SET_TEXT),
                                           run(*GATEWAY_TABLE_TEXT))
        except (OSError, gateway_verify.GatewayPolicyRefused) as error:
            raise ForeignPolicyRefused('second gateway snapshot differs from authenticated source policy') from error
    normalized_first, normalized_second = normalize(first), normalize(second)
    if ('inet', 'aegis_b14_gateway') in owned:
        normalized_first = gateway_verify.scrub_verified_expiry(normalized_first)
        normalized_second = gateway_verify.scrub_verified_expiry(normalized_second)
    if normalized_first != normalized_second and not (
            allow_stopped_local_display_transition and require_guard and
            mode == 'wide-redirect-safe' and
            exact_stopped_local_cgroup_spelling(normalized_first, normalized_second, owned)):
        raise PolicySnapshotChanged(normalized_first, normalized_second)
    return {'schema': 'aegis_foreign_policy_v1', 'class': 'filter_only',
            'backend': 'nf_tables', 'foreign_projection_sha256': digest(projection),
            'ufw_class': ufw['class'], 'ufw_integrity_sha256': ufw['sha256'],
            'ufw_enabled': ufw['enabled']}


def ufw_snapshot():
    rules=decode(run('nft','--json','list','ruleset'))
    rows=[]
    for item in rules['nftables']:
        kind,obj=next(iter(item.items()))
        if kind=='metainfo':continue
        if obj.get('family') in ('ip','ip6') and obj.get('table',obj.get('name'))=='filter':
            rows.append(normalize(item))
    conf=Path('/etc/ufw/ufw.conf')
    return {'schema':'aegis_ufw_reverse_snapshot_v1',
        'ufw_conf_sha256':hashlib.sha256(trusted_read(conf)).hexdigest() if conf.exists() else None,
        'filter_projection_sha256':digest(rows),
        'unit_state':run('systemctl','show','ufw.service','-p','ActiveState','-p','UnitFileState').decode('ascii')}


def retain_ufw_snapshot(path):
    value=ufw_snapshot()
    if path.exists():
        decode(trusted_read(path,16384,sync=True))
        return
    raw=(json.dumps(value,sort_keys=True)+'\n').encode()
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    d=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(d)
    finally:os.close(d)


def main():
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--uplink')
    p.add_argument('--snapshot',type=Path)
    p.add_argument('--verify-snapshot',type=Path)
    p.add_argument('--mode', default='full-wide-tun')
    p.add_argument('--state', type=Path, default=STATE)
    a = p.parse_args()
    if a.snapshot is not None:
        need(os.geteuid()==0,'root required')
        retain_ufw_snapshot(a.snapshot)
        return
    if a.verify_snapshot is not None:
        need(ufw_snapshot()==decode(trusted_read(a.verify_snapshot,16384)),
             'UFW reverse check differs from pre-install snapshot')
        print(json.dumps({'ufw_unchanged':True}))
        return
    need(a.uplink is not None,'uplink required')
    print(json.dumps(assess_foreign_policy(a.uplink, mode=a.mode, state_path=a.state),
                     sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit('Foreign policy refused: ' + str(error))
