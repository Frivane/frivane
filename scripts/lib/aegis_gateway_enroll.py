#!/usr/bin/env python3
"""Explicit v5 LAN gateway enrollment; no routing or data actor activation.

The public bundle and administrator scope are copied into protected canonical
paths. A crash retains the journal and every input for an exact source-owned
abort. The only network-opening action remains the separate PID1 apply unit.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import aegis_gateway_control as gateway

ROOT = Path('/var/lib/aegis-install/client')
JOURNAL = ROOT / 'gateway-enrollment.json'
UPGRADE = ROOT / 'gateway-upgrade-ready.json'
ARCHIVES = Path('/var/lib/aegis-gateway-recovery')
BUNDLE = Path('/etc/aegis/gateway-bundle')
IDENTITY = Path('/var/lib/aegis-identity/client')
CLIENT_CONFIG = Path('/etc/aegis/client-gateway.toml')
OUTER_CA = Path('/etc/aegis/ca.pem')
INNER_CA = Path('/etc/aegis/inner-ca.pem')
LOCK_NAMES = ('gateway-b14.lock', 'device-guard.conf.assessment.lock')
# Records the controller retains beside its state after a reboot, a retired
# emergency or boot recovery, an inverted stage, a stale transaction, or a
# write_state temp interrupted by SIGTERM. Uninstall archives them unread.
RETAINED_CONTROLLER_FILES = (
    r'gateway-b14\.json\.prior-boot\.[0-9a-f]{32}',
    r'gateway-b14\.(?:client|identity)-stage\.json\.prior-boot\.[0-9a-f]{32}',
    r'gateway-b14\.(?:client|identity)-stage\.json\.failed\.[0-9a-f]{24}',
    r'gateway-b14\.boot-recovery\.json\.retired\.[0-9a-f]{32}',
    r'gateway-b14\.emergency\.json\.(?:retired|prior-boot)\.[0-9a-f]{24}',
    r'gateway-b14\.transaction\.json\.failed\.[0-9a-f]{24}',
    r'\.gateway-[a-z0-9_]{8}',
    r'\.gateway-boot-archive-[a-z0-9_]{8}',
    r'\.gateway-enrollment-[0-9a-f]{24}',
)
PRIOR_BOOT_VIEW_JOURNAL = (r'gateway-b14\.private-view\.json\.prior-boot\.'
                           r'[0-9a-f]{32}\.[0-9a-f]{24}')
RETAINED_OWNER_UID = 0
SOURCE_NAMES = ('bundle.json', 'outer-ca.pem', 'inner-ca.pem', 'device-ca.pem')
MAX_SOURCE = 65536
DEVICE = Path('/usr/local/bin/aegis-client')


class Refused(RuntimeError):
    pass


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def parent(path, mode=None):
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and
         info.st_mode & 0o022 == 0 and
         (mode is None or stat.S_IMODE(info.st_mode) == mode),
         'gateway_enrollment_parent_custody')


def clean_abs(path):
    need(path.is_absolute() and '..' not in path.parts and
         not path.is_symlink(), 'gateway_enrollment_path')
    return path


def read(path, limit):
    return gateway.read_root_file(clean_abs(path), limit)


def write(path, raw):
    need(not path.exists() and not path.is_symlink(), 'gateway_enrollment_leaf_exists')
    parent(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def journal(row):
    raw = (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode()
    need(len(raw) <= 4096, 'gateway_enrollment_journal_size')
    temp = JOURNAL.with_name('.gateway-enrollment-' + secrets.token_hex(12))
    write(temp, raw)
    os.replace(temp, JOURNAL)
    directory = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def current():
    row = json.loads(read(JOURNAL, 4096))
    need(type(row) is dict and set(row) == {
        'schema', 'status', 'device_id', 'source_sha256', 'bundle_sha256',
        'profile_sha256', 'config_sha256', 'nonce'} and
         row['schema'] == 'aegis_b14_enrollment_v1' and
         row['status'] in ('preparing', 'prepared', 'ready') and
         type(row['device_id']) is str and
         re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}', row['device_id']) and
         all(type(row[key]) is str and re.fullmatch(r'[0-9a-f]{64}', row[key])
             for key in ('source_sha256', 'profile_sha256', 'config_sha256')) and
         type(row['bundle_sha256']) is dict and
         set(row['bundle_sha256']) == set(SOURCE_NAMES) and
         all(type(value) is str and re.fullmatch(r'[0-9a-f]{64}', value)
             for value in row['bundle_sha256'].values()) and
         type(row['nonce']) is str and
         re.fullmatch(r'[0-9a-f]{24}', row['nonce']),
         'gateway_enrollment_journal_shape')
    return row


def cli(*args, seconds=15):
    result = subprocess.run((str(DEVICE), *args), capture_output=True,
                            timeout=seconds, check=False,
                            stdin=subprocess.DEVNULL)
    need(result.returncode == 0 and len(result.stdout) <= 65536 and
         len(result.stderr) <= 4096, 'gateway_enrollment_device_cli')
    return result.stdout


def inspect(bundle):
    row = json.loads(cli('device', 'bundle-inspect', '--bundle-dir',
                         str(bundle), '--json'))
    cap = row.get('gateway_capability')
    need(row.get('schema') == 'aegis_device_bundle_v5' and
         row.get('product_mode') == 'gateway-lan' and
         row.get('udp') is True and type(cap) is dict and
         cap.get('schema') == 'aegis_lan_gateway_capability_v1' and
         cap.get('ip_families') == ['ipv4'] and
         cap.get('ipv6_policy') == 'deny' and
         type(row.get('profile_sha256')) is str and
         re.fullmatch(r'[0-9a-f]{64}', row['profile_sha256']),
         'gateway_enrollment_signed_profile')
    return row


def source_bundle(path):
    clean_abs(path)
    parent(path)
    need(set(item.name for item in path.iterdir()) == set(SOURCE_NAMES),
         'gateway_enrollment_public_roster')
    raws = {name: read(path / name, MAX_SOURCE) for name in SOURCE_NAMES}
    need(all(raws.values()) and
         all(b'PRIVATE KEY' not in raw for raw in raws.values()),
         'gateway_enrollment_public_only')
    return raws


def gateway_config(path):
    raw = read(path, 65536)
    cfg = json.loads(raw)
    need(type(cfg) is dict and set(cfg) == {
        'schema', 'opt_in', 'ip_families', 'lan', 'client_config', 'listen_port'} and
         cfg['schema'] == 2 and cfg['opt_in'] is True and
         cfg['ip_families'] == ['ipv4'] and
         cfg['client_config'] == str(CLIENT_CONFIG) and
         type(cfg['lan']) is list and cfg['lan'],
         'gateway_enrollment_explicit_scope')
    return raw, cfg


def prepare(source, config_source, device_id):
    need(re.fullmatch(r'[a-zA-Z0-9_.-]{1,64}', device_id) and
         os.geteuid() == 0 and sys.platform == 'linux',
         'gateway_enrollment_platform_identity')
    need(not UPGRADE.exists() and not UPGRADE.is_symlink() and
         not JOURNAL.exists() and not JOURNAL.is_symlink() and
         not BUNDLE.exists() and not BUNDLE.is_symlink() and
         not IDENTITY.exists() and not IDENTITY.is_symlink() and
         not CLIENT_CONFIG.exists() and not CLIENT_CONFIG.is_symlink() and
         not OUTER_CA.exists() and not OUTER_CA.is_symlink() and
         not INNER_CA.exists() and not INNER_CA.is_symlink() and
         not gateway.CONFIG_PATH.exists() and not gateway.CONFIG_PATH.is_symlink() and
         not gateway.SIGNED_GATEWAY_PATH.exists() and
         not gateway.SIGNED_GATEWAY_PATH.is_symlink() and
         not gateway.STATE.exists() and not gateway.STATE.is_symlink(),
         'gateway_enrollment_requires_absent_owner')
    raw_config, cfg = gateway_config(config_source)
    raws = source_bundle(source)
    inspected = inspect(source)
    scope = {key: cfg[key] for key in ('ip_families', 'lan', 'listen_port')}
    need(inspected['gateway_capability'].get('scope_sha256') ==
         sha(json.dumps(scope, sort_keys=True, separators=(',', ':'),
                       ensure_ascii=True).encode('ascii')) and
         inspected['gateway_capability'].get('listen_port') == cfg['listen_port'],
         'gateway_enrollment_signed_scope')
    gateway.admit_dedicated_host()
    # An existing client configuration must already be a distinct inert local
    # SOCKS baseline; refuse before any enrollment effect if it is not.
    baseline = gateway.baseline_client_path(cfg)
    if baseline.exists() or baseline.is_symlink():
        gateway.safe_baseline_client(cfg)
    if ROOT.exists() or ROOT.is_symlink():
        parent(ROOT, 0o700)
        need(not any(ROOT.iterdir()),
             'gateway_enrollment_requires_empty_transaction_parent')
    for directory in (ROOT.parent, ROOT, IDENTITY.parent, BUNDLE.parent):
        if not directory.exists() and not directory.is_symlink():
            parent(directory.parent)
            directory.mkdir(mode=0o700)
        parent(directory)
    parent(ROOT, 0o700)
    row = {'schema': 'aegis_b14_enrollment_v1', 'status': 'preparing',
           'device_id': device_id, 'source_sha256': sha(raw_config),
           'bundle_sha256': {key: sha(value) for key, value in raws.items()},
           'profile_sha256': inspected['profile_sha256'],
           'config_sha256': sha(raw_config), 'nonce': secrets.token_hex(12)}
    journal(row)
    # Under the journal, so abort/uninstall removes it again while unchanged.
    gateway.ensure_baseline_client(cfg, row['nonce'])
    BUNDLE.mkdir(mode=0o700)
    for name, raw in raws.items():
        write(BUNDLE / name, raw)
    need(inspect(BUNDLE)['profile_sha256'] == row['profile_sha256'],
         'gateway_enrollment_copied_profile')
    cli('device', 'prepare', '--device-id', device_id,
        '--identity-dir', str(IDENTITY),
        '--device-ca', str(BUNDLE / 'device-ca.pem'))
    cli('device', 'bundle-inspect', '--bundle-dir', str(BUNDLE),
        '--identity-dir', str(IDENTITY), '--json')
    row['status'] = 'prepared'
    journal(row)
    return {'status': 'prepared', 'public_csr': str(IDENTITY / 'device.csr'),
            'profile_sha256': row['profile_sha256'], 'enrollment_nonce': row['nonce'],
            'routing_effect': False}


def redeem(config_source, invitation):
    row = current()
    need(not UPGRADE.exists() and not UPGRADE.is_symlink() and
         row['status'] == 'prepared' and
         not gateway.STATE.exists() and not gateway.STATE.is_symlink(),
         'gateway_enrollment_not_prepared_closed')
    raw_config, cfg = gateway_config(config_source)
    need(sha(raw_config) == row['source_sha256'] and
         all(sha(read(BUNDLE / name, MAX_SOURCE)) == row['bundle_sha256'][name]
             for name in SOURCE_NAMES) and
         inspect(BUNDLE)['profile_sha256'] == row['profile_sha256'],
         'gateway_enrollment_source_changed')
    if invitation is not None:
        # A one-use invitation remains in the root-private source file and
        # device store. Its bytes are never returned or journaled here.
        need(0 < len(read(invitation, 4096)) <= 4096,
             'gateway_enrollment_private_invitation')
    redeem_args = ('device', 'redeem', '--identity-dir', str(IDENTITY),
                   '--bundle-dir', str(BUNDLE))
    if invitation is not None:
        redeem_args += ('--invitation-file', str(invitation))
    cli(*redeem_args, seconds=90)
    need((IDENTITY / 'online-completed.json').is_file() and
         not (IDENTITY / 'online-completed.json').is_symlink() and
         not (IDENTITY / 'online-request.json').exists() and
         not (IDENTITY / 'online-response.json').exists(),
         'gateway_enrollment_online_issuance_incomplete')
    ready = json.loads(cli('device', 'bundle-ready', '--bundle-dir', str(BUNDLE),
                           '--identity-dir', str(IDENTITY),
                           '--device-id', row['device_id']))
    need(ready.get('schema') == 'aegis_device_bundle_ready_v1' and
         ready.get('device_id') == row['device_id'] and
         ready.get('profile_sha256') == row['profile_sha256'] and
         ready.get('local_only') is True,
         'gateway_enrollment_identity_not_ready')
    rendered = ROOT / ('.gateway-client-' + row['nonce'] + '.toml')
    need(not rendered.exists() and not rendered.is_symlink(),
         'gateway_enrollment_render_reuse')
    cli('device', 'bundle-render', '--bundle-dir', str(BUNDLE),
        '--identity-dir', str(IDENTITY), '--config-dir', str(CLIENT_CONFIG.parent),
        '--output', str(rendered))
    rendered_raw = read(rendered, 1 << 20)
    write(OUTER_CA, read(BUNDLE / 'outer-ca.pem', MAX_SOURCE))
    write(INNER_CA, read(BUNDLE / 'inner-ca.pem', MAX_SOURCE))
    write(CLIENT_CONFIG, rendered_raw)
    rendered.unlink()
    write(gateway.CONFIG_PATH, raw_config)
    parsed = gateway.parse_gateway_config(gateway.CONFIG_PATH)
    need(gateway.scope_sha256(parsed) ==
         inspect(BUNDLE)['gateway_capability']['scope_sha256'],
         'gateway_enrollment_static_scope')
    sidecar = {'schema': 'aegis_b14_signed_gateway_v1',
               'bundle_dir': str(BUNDLE), 'identity_dir': str(IDENTITY),
               'device_id': row['device_id'],
               'profile_sha256': row['profile_sha256']}
    write(gateway.SIGNED_GATEWAY_PATH,
          (json.dumps(sidecar, sort_keys=True, separators=(',', ':')) + '\n').encode())
    admitted = gateway.config(gateway.CONFIG_PATH)
    need(gateway.scope_sha256(admitted) ==
         inspect(BUNDLE)['gateway_capability']['scope_sha256'],
         'gateway_enrollment_final_scope')
    row['status'] = 'ready'
    journal(row)
    return {'status': 'ready', 'profile_sha256': row['profile_sha256'],
            'routing_effect': False, 'apply_required': True}


GATEWAY_UNITS = ('aegis-auto-gateway-authority.service', 'aegis-auto-gateway-apply.service',
                 'aegis-auto-gateway-optout.service', 'aegis-auto-gateway-recover.service',
                 'aegis-auto-gateway-boot-recover.service',
                 'aegis-auto-gateway-boot-fence.service',
                 'aegis-auto-gateway-sockets.service', 'aegis-auto-gateway-identity.service')
GATEWAY_SLICE = 'aegisgateway.slice'
GATEWAY_TIMERS = ('aegis-auto-gateway-identity.timer',)


def systemctl(*args):
    result = subprocess.run(('/usr/bin/systemctl', *args), capture_output=True,
                            timeout=60, check=False, stdin=subprocess.DEVNULL)
    need(result.returncode == 0 and len(result.stdout) <= 8192 and
         len(result.stderr) <= 8192, 'gateway_enrollment_systemctl_refused')
    return result.stdout.decode('ascii', 'strict')


def unit_facts(unit, *keys):
    facts = {}
    for line in systemctl('show', unit, *(part for key in keys for part in ('-p', key))
                          ).splitlines():
        key, sep, value = line.partition('=')
        need(sep and key in keys and key not in facts, 'gateway_enrollment_unit_facts')
        facts[key] = value
    need(set(facts) == set(keys), 'gateway_enrollment_unit_facts')
    return facts


GATEWAY_SLICE_MEMBERS = frozenset(GATEWAY_UNITS) | {'aegis-client.service'}
GATEWAY_SLICE_CGROUP = Path('/sys/fs/cgroup') / GATEWAY_SLICE


def gateway_slice_cgroup_empty():
    """Read the slice cgroup without following links; absent is not empty."""
    try:
        fd = os.open(GATEWAY_SLICE_CGROUP, os.O_RDONLY | os.O_DIRECTORY |
                     os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError as error:
        raise Refused('gateway_enrollment_slice_cgroup_absent') from error
    try:
        info = os.fstat(fd)
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == RETAINED_OWNER_UID and
             not info.st_mode & 0o022, 'gateway_enrollment_slice_cgroup_custody')
        fields = {}
        for name in ('cgroup.procs', 'cgroup.threads', 'cgroup.events'):
            child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            try:
                raw = os.read(child, 4097)
            finally:
                os.close(child)
            need(len(raw) <= 4096, 'gateway_enrollment_slice_cgroup_unbounded')
            fields[name] = raw.decode('ascii', 'strict')
        events = dict(line.split(' ', 1) for line in fields['cgroup.events'].splitlines()
                      if ' ' in line)
        return (not fields['cgroup.procs'].strip() and not fields['cgroup.threads'].strip()
                and events.get('populated') == '0')
    finally:
        os.close(fd)


def settle_gateway_units(*, act=True):
    """Leave PID1 as the package prerm requires after the complete inverse.

    A refused apply or recovery leaves its oneshot failed, and the gateway
    slice stays active after its last member stopped; the passive package
    removal requires every gateway unit inactive/dead and the slice empty.
    abort() runs this read-only before its first rename and acts at the end:
    only a process-less failed unit is reset and only a provably empty slice
    holding nothing but gateway units is stopped.
    """
    # Timers have no process/cgroup and must not enter GATEWAY_SLICE_MEMBERS.
    for unit in GATEWAY_TIMERS:
        facts = unit_facts(unit, 'ActiveState', 'Job')
        need(facts['Job'] in ('', '0') and facts['ActiveState'] in ('inactive', 'failed'),
             'gateway_enrollment_timer_still_active')
        if act and facts['ActiveState'] == 'failed':
            systemctl('reset-failed', unit)
    for unit in GATEWAY_UNITS:
        facts = unit_facts(unit, 'ActiveState', 'Job', 'MainPID', 'ControlPID',
                           'ControlGroup')
        need(facts['Job'] in ('', '0') and facts['MainPID'] == '0' and
             facts['ControlPID'] == '0' and facts['ControlGroup'] == '' and
             facts['ActiveState'] in ('inactive', 'failed'),
             'gateway_enrollment_unit_still_active')
        if act and facts['ActiveState'] == 'failed':
            systemctl('reset-failed', unit)
    facts = unit_facts(GATEWAY_SLICE, 'ActiveState', 'Job', 'ControlGroup', 'ConsistsOf')
    need(facts['Job'] in ('', '0'), 'gateway_enrollment_slice_job_pending')
    if facts['ActiveState'] == 'inactive':
        return
    need(facts['ControlGroup'] == '/' + GATEWAY_SLICE and
         set(facts['ConsistsOf'].split()) <= GATEWAY_SLICE_MEMBERS,
         'gateway_enrollment_slice_foreign')
    need(gateway_slice_cgroup_empty(), 'gateway_enrollment_slice_not_empty')
    if act:
        systemctl('stop', GATEWAY_SLICE)
        need(unit_facts(GATEWAY_SLICE, 'ActiveState')['ActiveState'] == 'inactive',
             'gateway_enrollment_slice_did_not_stop')


def abort(package_remove=False):
    row = current()
    need(not UPGRADE.exists() and not UPGRADE.is_symlink() and
         not gateway.STATE.exists() and not gateway.STATE.is_symlink() and
         not gateway.table_exists() and not gateway.table_exists(gateway.EMERGENCY),
         'gateway_enrollment_abort_requires_owned_optout_first')
    # PID1 must already be settled; prove it before the first rename.
    settle_gateway_units(act=False)
    gateway.dedicated_client_baseline()
    for name in SOURCE_NAMES:
        leaf = BUNDLE / name
        if leaf.exists() or leaf.is_symlink():
            need(sha(read(leaf, MAX_SOURCE)) == row['bundle_sha256'][name],
                 'gateway_enrollment_abort_public_drift')
    if gateway.CONFIG_PATH.exists() or gateway.CONFIG_PATH.is_symlink():
        need(sha(read(gateway.CONFIG_PATH, 65536)) == row['config_sha256'],
             'gateway_enrollment_abort_config_drift')
    for target, source in ((OUTER_CA, 'outer-ca.pem'),
                           (INNER_CA, 'inner-ca.pem')):
        if target.exists() or target.is_symlink():
            need(sha(read(target, MAX_SOURCE)) == row['bundle_sha256'][source],
                 'gateway_enrollment_abort_ca_drift')
    if gateway.SIGNED_GATEWAY_PATH.exists() or gateway.SIGNED_GATEWAY_PATH.is_symlink():
        sidecar = json.loads(read(gateway.SIGNED_GATEWAY_PATH, 4096))
        need(sidecar == {'schema': 'aegis_b14_signed_gateway_v1',
                         'bundle_dir': str(BUNDLE), 'identity_dir': str(IDENTITY),
                         'device_id': row['device_id'],
                         'profile_sha256': row['profile_sha256']},
             'gateway_enrollment_abort_sidecar_drift')
    if not ARCHIVES.exists() and not ARCHIVES.is_symlink():
        parent(ARCHIVES.parent)
        ARCHIVES.mkdir(mode=0o700)
    parent(ARCHIVES, 0o700)
    archive = ARCHIVES / ('gateway-enrollment.failed.' + row['nonce'])
    if not archive.exists() and not archive.is_symlink():
        archive.mkdir(mode=0o700)
    parent(archive, 0o700)
    need(all(item.name in {
        JOURNAL.name, BUNDLE.name, IDENTITY.name, CLIENT_CONFIG.name,
        gateway.CONFIG_PATH.name, gateway.SIGNED_GATEWAY_PATH.name,
        OUTER_CA.name, INNER_CA.name, 'package-remove-identity.json', *LOCK_NAMES} or
        re.fullmatch(r'gateway-b14(?:-private-view|\.private-view\.json)\.retired\.[0-9a-f]{24}',
                     item.name) or
        re.fullmatch(PRIOR_BOOT_VIEW_JOURNAL, item.name) or
        any(re.fullmatch(pattern, item.name) for pattern in RETAINED_CONTROLLER_FILES)
        for item in archive.iterdir()),
        'gateway_enrollment_archive_foreign_entry')
    # Publish before moving identity: only a completed enrollment removed by
    # the package route may be resurrected after a crash, never an aborted one.
    if package_remove and row['status'] == 'ready':
        marker = archive / 'package-remove-identity.json'
        raw = (json.dumps({'schema': 'aegis_package_remove_identity_v1',
                           'nonce': row['nonce']}, sort_keys=True) + '\n').encode()
        if marker.exists() or marker.is_symlink():
            need(read(marker, 4096) == raw, 'gateway_enrollment_remove_marker_drift')
        else:
            write(marker, raw)
    if (archive / BUNDLE.name).exists():
        need((archive / BUNDLE.name).is_dir() and
             not (archive / BUNDLE.name).is_symlink() and
             set(item.name for item in (archive / BUNDLE.name).iterdir()).issubset(
                 set(SOURCE_NAMES)) and
             all(sha(read(item, MAX_SOURCE)) ==
                 row['bundle_sha256'][item.name]
                 for item in (archive / BUNDLE.name).iterdir()),
             'gateway_enrollment_archived_bundle_drift')
    if (archive / gateway.CONFIG_PATH.name).exists():
        need(sha(read(archive / gateway.CONFIG_PATH.name, 65536)) ==
             row['config_sha256'], 'gateway_enrollment_archived_config_drift')
    if (archive / gateway.SIGNED_GATEWAY_PATH.name).exists():
        need(json.loads(read(archive / gateway.SIGNED_GATEWAY_PATH.name, 4096)) ==
             {'schema': 'aegis_b14_signed_gateway_v1',
              'bundle_dir': str(BUNDLE), 'identity_dir': str(IDENTITY),
              'device_id': row['device_id'],
              'profile_sha256': row['profile_sha256']},
             'gateway_enrollment_archived_sidecar_drift')
    for target, source in ((OUTER_CA, 'outer-ca.pem'),
                           (INNER_CA, 'inner-ca.pem')):
        if (archive / target.name).exists():
            need(sha(read(archive / target.name, MAX_SOURCE)) ==
                 row['bundle_sha256'][source],
                 'gateway_enrollment_archived_ca_drift')
    for path in (gateway.SIGNED_GATEWAY_PATH, gateway.CONFIG_PATH,
                 CLIENT_CONFIG, OUTER_CA, INNER_CA, BUNDLE, IDENTITY):
        if path.exists() or path.is_symlink():
            need(not path.is_symlink(), 'gateway_enrollment_abort_symlink')
            need(not (archive / path.name).exists() and
                 not (archive / path.name).is_symlink(),
                 'gateway_enrollment_abort_duplicate')
            os.rename(path, archive / path.name)
    tags = set()
    for directory in (ROOT, archive):
        for item in directory.iterdir():
            match = re.fullmatch(
                r'gateway-b14(?:-private-view|\.private-view\.json)\.retired\.([0-9a-f]{24})',
                item.name)
            if match:
                tags.add(match[1])
    need(len(tags) <= 16, 'gateway_enrollment_retired_view_count')
    # A reboot retires the old view and keeps its journal as
    # .prior-boot.<nonce>.<random>; its record names the view archive.
    prior_boot = {}
    for directory in (ROOT, archive):
        for item in directory.iterdir():
            if not re.fullmatch(PRIOR_BOOT_VIEW_JOURNAL, item.name):
                continue
            need(not item.is_symlink(), 'gateway_enrollment_retired_view_lineage')
            record = json.loads(read(item, 65536))
            match = re.fullmatch(
                re.escape(str(ROOT)) + r'/gateway-b14-private-view\.retired\.([0-9a-f]{24})',
                str(record.get('archive', '')) if type(record) is dict else '')
            need(match is not None and match[1] in tags and match[1] not in prior_boot,
                 'gateway_enrollment_retired_view_lineage')
            prior_boot[match[1]] = item
    retired = {}
    for tag in tags:
        journal_name = 'gateway-b14.private-view.json.retired.' + tag
        view_name = 'gateway-b14-private-view.retired.' + tag
        candidates = ((ROOT / journal_name, archive / journal_name,
                       *((prior_boot[tag],) if tag in prior_boot else ())),
                      (ROOT / view_name, archive / view_name))
        selected = []
        for pair in candidates:
            present = [path for path in pair if path.exists() or path.is_symlink()]
            need(len(present) == 1 and not present[0].is_symlink(),
                 'gateway_enrollment_retired_view_lineage')
            selected.append(present[0])
        journal_leaf, view = selected
        record = json.loads(read(journal_leaf, 65536))
        info = view.lstat()
        need(type(record) is dict and record.get('schema') ==
             'aegis_b14_private_view_v1' and record.get('status') ==
             'retired' and record.get('archive') == str(ROOT / view_name) and
             stat.S_ISDIR(info.st_mode) and info.st_uid == RETAINED_OWNER_UID and
             stat.S_IMODE(info.st_mode) == 0o700,
             'gateway_enrollment_retired_view_drift')
        retired[tag] = (journal_leaf, view)
    allowed = {JOURNAL.name, *LOCK_NAMES}
    for journal_leaf, view in retired.values():
        allowed.update((journal_leaf.name, view.name))
    # Retained controller records (prior-boot and retired journals, failed
    # transactions, a write_state temp left by a SIGTERM mid-write) move
    # into the archive unread; each must be a small root-only regular file.
    retained = []
    for item in ROOT.iterdir():
        if item.name in allowed or not any(
                re.fullmatch(pattern, item.name) for pattern in RETAINED_CONTROLLER_FILES):
            continue
        info = item.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == RETAINED_OWNER_UID and
             info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600 and
             info.st_size <= 65536, 'gateway_enrollment_retained_record_custody')
        retained.append(item)
    allowed.update(item.name for item in retained)
    need({item.name for item in ROOT.iterdir()} <= allowed,
         'gateway_enrollment_transaction_parent_foreign_entry')
    for item in retained:
        target = archive / item.name
        need(not target.exists() and not target.is_symlink(),
             'gateway_enrollment_retained_record_collision')
        os.rename(item, target)
    for journal_leaf, view in retired.values():
        for path in (journal_leaf, view):
            if path.parent == archive:
                continue
            target = archive / path.name
            need(not target.exists() and not target.is_symlink(),
                 'gateway_enrollment_retired_view_archive_collision')
            os.rename(path, target)
    for name in LOCK_NAMES:
        lock = ROOT / name
        if not lock.exists() and not lock.is_symlink():
            archived = archive / name
            if archived.exists() or archived.is_symlink():
                info = archived.lstat()
                need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
                     stat.S_IMODE(info.st_mode) == 0o600 and
                     info.st_nlink == 1 and info.st_size == 0,
                     'gateway_enrollment_archived_lock_drift')
            continue
        fd = os.open(lock, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            named = lock.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and
                 stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1 and
                 info.st_size == 0 and
                 (info.st_dev, info.st_ino) == (named.st_dev, named.st_ino),
                 'gateway_enrollment_lock_custody')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            target = archive / name
            need(not target.exists() and not target.is_symlink(),
                 'gateway_enrollment_lock_archive_collision')
            os.rename(lock, target)
        finally:
            os.close(fd)
    # The apply, recover and opt-out units create these drop-in directories
    # (ConfigurationDirectory=) and systemd never removes them; empty after the
    # inverse, they would fence the package prerm. Remove only this writer's
    # exact temps, then an empty root 0755 directory. Another owner's drop-in
    # stays, and a random ".b14-*" name is not ours to delete.
    for directory, temps in (
            (gateway.CLIENT_DROPIN.parent,
             frozenset({gateway.CLIENT_SANDBOX_TEMP, gateway.CLIENT_COMMAND_TEMP})),
            (gateway.IDENTITY_DROPIN.parent, frozenset({gateway.IDENTITY_DROPIN_TEMP}))):
        if not directory.exists() and not directory.is_symlink():
            continue
        info = directory.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == RETAINED_OWNER_UID and
             stat.S_IMODE(info.st_mode) == 0o755, 'gateway_enrollment_dropin_dir_custody')
        gateway.reclaim_exact_write_temps(
            directory, temps, owner=RETAINED_OWNER_UID,
            reason='gateway_enrollment_dropin_dir_custody', refuse_foreign=False)
        if not any(directory.iterdir()):
            directory.rmdir()
    settle_gateway_units()
    # Before the journal leaves, so an interrupted abort repeats this step.
    gateway.retire_baseline_client(row['nonce'])
    os.rename(JOURNAL, archive / JOURNAL.name)
    ROOT.rmdir()
    return {'status': 'archived_closed', 'archive': str(archive),
            'routing_effect': False}


def resume_abort(nonce):
    need(type(nonce) is str and re.fullmatch(r'[0-9a-f]{24}', nonce),
         'gateway_enrollment_abort_nonce')
    archive = ARCHIVES / ('gateway-enrollment.failed.' + nonce)
    parent(archive, 0o700)
    row = json.loads(read(archive / JOURNAL.name, 4096))
    need(type(row) is dict and row.get('schema') == 'aegis_b14_enrollment_v1' and
         row.get('nonce') == nonce and
         not gateway.STATE.exists() and not gateway.STATE.is_symlink() and
         not gateway.table_exists() and not gateway.table_exists(gateway.EMERGENCY),
         'gateway_enrollment_abort_resume_source')
    gateway.dedicated_client_baseline()
    need(not any(path.exists() or path.is_symlink() for path in
                 (JOURNAL, BUNDLE, IDENTITY, CLIENT_CONFIG, OUTER_CA, INNER_CA,
                  gateway.CONFIG_PATH, gateway.SIGNED_GATEWAY_PATH)),
         'gateway_enrollment_abort_resume_live_asset')
    if ROOT.exists() or ROOT.is_symlink():
        parent(ROOT, 0o700)
        need(not any(ROOT.iterdir()), 'gateway_enrollment_abort_resume_parent_not_empty')
        ROOT.rmdir()
    return {'status': 'archived_closed', 'archive': str(archive),
            'routing_effect': False}


def close_for_upgrade(incoming_roster_sha256, incoming_client_sha256):
    row = current()
    need(row['status'] == 'ready' and
         re.fullmatch(r'[0-9a-f]{64}', incoming_roster_sha256) and
         re.fullmatch(r'[0-9a-f]{64}', incoming_client_sha256) and
         not UPGRADE.exists() and not UPGRADE.is_symlink(),
         'gateway_enrollment_upgrade_not_ready')
    if gateway.STATE.exists() or gateway.STATE.is_symlink():
        result = subprocess.run(('/usr/bin/systemctl', 'start',
                                 'aegis-auto-gateway-optout.service'),
                                capture_output=True, timeout=180, check=False,
                                stdin=subprocess.DEVNULL)
        need(result.returncode == 0 and len(result.stdout) <= 8192 and
             len(result.stderr) <= 8192,
             'gateway_enrollment_upgrade_optout_refused')
    need(not gateway.STATE.exists() and not gateway.STATE.is_symlink() and
         not gateway.table_exists() and not gateway.table_exists(gateway.EMERGENCY),
         'gateway_enrollment_upgrade_not_closed')
    gateway.dedicated_client_baseline()
    source = Path(__file__).resolve()
    marker = {'schema': 'aegis_b14_gateway_upgrade_ready_v1',
              'nonce': row['nonce'], 'profile_sha256': row['profile_sha256'],
              'config_sha256': row['config_sha256'],
              'journal_sha256': sha(read(JOURNAL, 4096)),
              'old_helper_sha256': sha(read(source, 1 << 20)),
              'old_client_sha256': sha(read(DEVICE, 128 << 20)),
              'incoming_roster_sha256': incoming_roster_sha256,
              'incoming_client_sha256': incoming_client_sha256,
              'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
    need(not gateway.STATE.exists() and not gateway.STATE.is_symlink() and
         not gateway.table_exists() and not gateway.table_exists(gateway.EMERGENCY),
         'gateway_enrollment_upgrade_reopened')
    write(UPGRADE, (json.dumps(marker, sort_keys=True, separators=(',', ':')) + '\n').encode())
    return {'status': 'closed_for_exact_package_upgrade',
            'profile_sha256': row['profile_sha256'],
            'reuse_identity': True, 'apply_required_after_upgrade': True}


def resume_upgrade():
    row = current()
    marker = json.loads(read(UPGRADE, 4096))
    need(type(marker) is dict and set(marker) == {
        'schema', 'nonce', 'profile_sha256', 'config_sha256',
        'journal_sha256', 'old_helper_sha256', 'old_client_sha256',
        'incoming_roster_sha256',
        'incoming_client_sha256', 'boot_id'} and
         marker['schema'] == 'aegis_b14_gateway_upgrade_ready_v1' and
         marker['nonce'] == row['nonce'] and
         marker['profile_sha256'] == row['profile_sha256'] and
         marker['config_sha256'] == row['config_sha256'] and
         marker['journal_sha256'] == sha(read(JOURNAL, 4096)) and
         marker['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip() and
         sha(read(DEVICE, 128 << 20)) == marker['incoming_client_sha256'] and
         not gateway.STATE.exists() and not gateway.STATE.is_symlink() and
         not gateway.table_exists() and not gateway.table_exists(gateway.EMERGENCY),
         'gateway_enrollment_upgrade_successor_refused')
    gateway.dedicated_client_baseline()
    gateway.config(gateway.CONFIG_PATH)
    UPGRADE.unlink()
    return {'status': 'successor_ready_closed', 'profile_sha256': row['profile_sha256'],
            'apply_required': True}


def cancel_upgrade():
    row = current()
    marker = json.loads(read(UPGRADE, 4096))
    need(type(marker) is dict and
         marker.get('schema') == 'aegis_b14_gateway_upgrade_ready_v1' and
         marker.get('nonce') == row['nonce'] and
         marker.get('journal_sha256') == sha(read(JOURNAL, 4096)) and
         marker.get('old_helper_sha256') == sha(read(Path(__file__).resolve(), 1 << 20)) and
         marker.get('old_client_sha256') == sha(read(DEVICE, 128 << 20)) and
         marker.get('boot_id') == Path('/proc/sys/kernel/random/boot_id').read_text().strip() and
         not gateway.STATE.exists() and not gateway.STATE.is_symlink() and
         not gateway.table_exists() and not gateway.table_exists(gateway.EMERGENCY),
         'gateway_enrollment_upgrade_cancel_not_original_closed')
    gateway.dedicated_client_baseline()
    UPGRADE.unlink()
    return {'status': 'original_package_restored_closed',
            'profile_sha256': row['profile_sha256']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('prepare', 'redeem', 'abort',
                                           'upgrade-close', 'upgrade-resume',
                                           'upgrade-cancel', 'abort-resume',
                                           'uninstall', 'package-remove'))
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--config-source', type=Path)
    parser.add_argument('--device-id')
    parser.add_argument('--invitation-file', type=Path)
    parser.add_argument('--incoming-roster-sha256')
    parser.add_argument('--incoming-client-sha256')
    parser.add_argument('--abort-nonce')
    args = parser.parse_args()
    need(os.geteuid() == 0 and sys.platform == 'linux' and
         DEVICE.is_file() and not DEVICE.is_symlink(),
         'gateway_enrollment_host')
    if args.action == 'prepare':
        need(args.bundle is not None and args.config_source is not None and
             args.device_id and args.invitation_file is None and
             args.incoming_roster_sha256 is None and
             args.incoming_client_sha256 is None and args.abort_nonce is None,
             'gateway_enrollment_prepare_args')
        value = prepare(args.bundle, args.config_source, args.device_id)
    elif args.action == 'redeem':
        need(args.bundle is None and args.config_source is not None and
             args.device_id is None and args.incoming_roster_sha256 is None and
             args.incoming_client_sha256 is None and args.abort_nonce is None,
             'gateway_enrollment_redeem_args')
        value = redeem(args.config_source, args.invitation_file)
    elif args.action in ('abort', 'abort-resume', 'upgrade-close', 'upgrade-resume',
                         'upgrade-cancel', 'uninstall', 'package-remove'):
        need(args.bundle is None and args.config_source is None and
             args.device_id is None and args.invitation_file is None,
             'gateway_enrollment_abort_args')
        need((args.action == 'abort-resume') == (args.abort_nonce is not None),
             'gateway_enrollment_abort_resume_args')
        if args.action == 'upgrade-close':
            need(args.incoming_roster_sha256 is not None and
                 args.incoming_client_sha256 is not None,
                 'gateway_enrollment_upgrade_digest_args')
            value = close_for_upgrade(args.incoming_roster_sha256,
                                      args.incoming_client_sha256)
        elif args.action == 'upgrade-resume':
            need(args.incoming_roster_sha256 is None and
                 args.incoming_client_sha256 is None,
                 'gateway_enrollment_upgrade_resume_args')
            value = resume_upgrade()
        elif args.action == 'upgrade-cancel':
            need(args.incoming_roster_sha256 is None and
                 args.incoming_client_sha256 is None,
                 'gateway_enrollment_upgrade_cancel_args')
            value = cancel_upgrade()
        elif args.action == 'abort-resume':
            need(args.incoming_roster_sha256 is None and
                 args.incoming_client_sha256 is None,
                 'gateway_enrollment_abort_resume_digest_args')
            value = resume_abort(args.abort_nonce)
        elif args.action in ('uninstall', 'package-remove'):
            need(args.incoming_roster_sha256 is None and
                 args.incoming_client_sha256 is None,
                 'gateway_enrollment_uninstall_args')
            if gateway.STATE.exists() or gateway.STATE.is_symlink():
                result = subprocess.run(('/usr/bin/systemctl', 'start',
                                         'aegis-auto-gateway-optout.service'),
                                        capture_output=True, timeout=180, check=False,
                                        stdin=subprocess.DEVNULL)
                need(result.returncode == 0 and len(result.stdout) <= 8192 and
                     len(result.stderr) <= 8192,
                     'gateway_enrollment_uninstall_optout_refused')
            # Only the dpkg removal coordinator requests identity restoration.
            # Manual uninstall deliberately archives the operator's identity.
            value = abort(package_remove=args.action == 'package-remove')
        else:
            need(args.incoming_roster_sha256 is None and
                 args.incoming_client_sha256 is None,
                 'gateway_enrollment_abort_digest_args')
            value = abort()
    else:
        raise Refused('gateway_enrollment_unknown_action')
    print(json.dumps(value, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (Refused, gateway.Refused, OSError, ValueError, KeyError,
            subprocess.TimeoutExpired) as error:
        raise SystemExit('B14 gateway enrollment refused: ' + type(error).__name__)
