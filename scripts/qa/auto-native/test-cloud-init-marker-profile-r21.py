#!/usr/bin/env python3
"""r21 cloud-init marker guest profile: user-guide binding and negative controls.

No SSH, VM, Lima or host command runs: the guest step executes against a
synthetic root with a scripted command table, and the host operator's
decisions are checked as pure functions. Real cloud-init status samples come
from scripts/tests/fixtures/cloud-init-r21.
"""
import ast
import pwd
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

# Inert operator-site parameters for these fixtures (public export D-09).
os.environ['AEGIS_QA_GUEST_USER'] = 'qa-guest'
os.environ['AEGIS_QA_OPERATOR_HOME'] = '/home/qa-operator'
QA_GUEST_USER = 'qa-guest'
QA_GUEST_HOME = '/home/qa-guest.guest'
QA_HOME = '/home/qa-operator'

ROOT = Path(__file__).resolve().parents[3]
QA = ROOT / 'scripts/qa/auto-native'
FIXTURES = ROOT / 'scripts/tests/fixtures/cloud-init-r21'
sys.path.insert(0, str(ROOT / 'scripts/lib'))
import aegis_initrd_policy as policy  # noqa: E402


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


guest = load('cloud_init_marker_guest_r21', QA / 'cloud-init-marker-guest-r21.py')
operator = load('cloud_init_marker_profile_r21', QA / 'cloud-init-marker-profile-r21.py')
MARKER = '/etc/cloud/cloud-init.disabled'
UNIT_DIR = '/usr/lib/systemd/system/'
GENERATOR = '/usr/lib/systemd/system-generators/cloud-init-generator'
NOBLE = ('cloud-init-local.service', 'cloud-init.service', 'cloud-config.service',
         'cloud-final.service', 'cloud-init-hotplugd.service', 'cloud-init-hotplugd.socket',
         'cloud-init.target', 'cloud-config.target')
BEFORE = '11111111-2222-3333-4444-555555555555'
AFTER = '66666666-7777-8888-9999-aaaaaaaaaaaa'
KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureFixtureFixtureFixtureFixtureFix'


def lima_first_boot_detail():
    """Real `status --long --format json` of a first Lima 2.2.0 boot (exit 2)."""
    return (FIXTURES / 'noble-lima-first-boot/status-long.json').read_bytes()


def clean_done_detail():
    """The same real boot without its two deprecation notices (exit 0 shape)."""
    detail = json.loads(lima_first_boot_detail())
    detail['extended_status'] = 'done'
    detail['recoverable_errors'] = {}
    for name in guest.CLOUD_INIT_STAGES:
        detail[name]['recoverable_errors'] = {}
    return json.dumps(detail, indent=2).encode()


def user_guide_blocks():
    text = (ROOT / 'docs/users/linux/install.md').read_text()
    start = text.index('## Cloud images with cloud-init (full-wide only)\n')
    end = text.index('\n## ', start + 3)
    blocks = re.findall(r'```sh\n(.*?)```', text[start:end], re.S)
    commands = []
    for block in blocks:
        rows = []
        for line in block.splitlines():
            if line.strip():
                argv = shlex.split(line)
                # The guest step already runs as root through `sudo -n`.
                rows.append(tuple(argv[1:] if argv[0] == 'sudo' else argv))
        commands.append(tuple(rows))
    return commands


@unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid() == 0, 'trusted root APT source controls')
class NobleAptOrigin(unittest.TestCase):
    def setUp(self):
        # The ports origins below are the reviewed arm64 image; amd64 has its own test.
        patch=mock.patch.object(guest.os,'uname',return_value=SimpleNamespace(machine='aarch64'))
        patch.start();self.addCleanup(patch.stop)
        self.tmp=tempfile.TemporaryDirectory(dir='/run');self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.step=guest.Step('phase-a',root=self.root)
        for name in guest.NOBLE_APT_DIRECTORIES:
            self.step.host(name).mkdir(mode=0o755,parents=True,exist_ok=True)
        self.files={}
        for name,raw in (('/etc/apt/apt.conf.d/stock',b'// nonexecuted vendor config\n'),
                         ('/etc/dpkg/dpkg.cfg',b'# nonexecuted fixture\n'),
                         ('/usr/share/keyrings/ubuntu-archive-keyring.gpg',b'nonexecuted public-key fixture')):
            path=self.step.host(name);path.write_bytes(raw);path.chmod(0o644)
            self.files[name]=(0o644,len(raw),hashlib.sha256(raw).hexdigest())
        self.source=self.step.host('/etc/apt/sources.list.d/ubuntu.sources')
        self.raw=('\n\n'.join('\n'.join(k+': '+v for k,v in stanza.items())
                              for stanza in guest.NOBLE_APT_SOURCES)+'\n').encode()
        self.source.write_bytes(self.raw);self.source.chmod(0o644)
        patch=mock.patch.dict(guest.NOBLE_APT_FILES,self.files,clear=True)
        patch.start();self.addCleanup(patch.stop)

    def test_only_complete_pinned_roster_and_two_canonical_signed_origins_pass(self):
        result=guest.noble_apt_origin(self.step,policy)
        self.assertEqual(result['source_image_sha256'],guest.NOBLE_APT_SOURCE_IMAGE)
        self.assertEqual(result['files'],4)
        self.source.write_bytes(self.raw.replace(b'/ubuntu-ports\n',b'/ubuntu-ports/\n'))
        self.assertEqual(guest.noble_apt_origin(self.step,policy)['files'],4)

    def test_amd64_noble_uses_its_own_image_and_archive_origins_only(self):
        amd=('\n\n'.join('\n'.join(k+': '+v for k,v in stanza.items())
                         for stanza in guest.NOBLE_APT_SOURCES_AMD64)+'\n').encode()
        self.assertEqual([s['URIs'] for s in guest.NOBLE_APT_SOURCES_AMD64],
                         ['http://archive.ubuntu.com/ubuntu','http://security.ubuntu.com/ubuntu'])
        self.assertEqual(guest.NOBLE_APT_SOURCE_IMAGE_AMD64,
                         '6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2')
        with mock.patch.object(guest.os,'uname',return_value=SimpleNamespace(machine='x86_64')):
            with self.assertRaisesRegex(guest.Refused,'noble_apt_source'):guest.noble_apt_origin(self.step,policy)
            for raw in (amd,amd.replace(b'/ubuntu\n',b'/ubuntu/\n')):
                self.source.write_bytes(raw)
                result=guest.noble_apt_origin(self.step,policy)
                self.assertEqual(result['source_image_sha256'],guest.NOBLE_APT_SOURCE_IMAGE_AMD64)
            swapped=amd.replace(b'http://archive.',b'http://TMP.').replace(b'http://security.',b'http://archive.').replace(b'http://TMP.',b'http://security.')
            for raw in (swapped,amd.replace(b'/ubuntu\n',b'/ubuntu//\n'),amd.replace(b'http://archive.',b'http://ports.')):
                self.source.write_bytes(raw)
                with self.subTest(raw=raw),self.assertRaises(guest.Refused):guest.noble_apt_origin(self.step,policy)
        self.source.write_bytes(amd)
        with self.assertRaises(guest.Refused):guest.noble_apt_origin(self.step,policy)
        for machine in ('riscv64','arm64'):
            with self.subTest(machine=machine),mock.patch.object(guest.os,'uname',return_value=SimpleNamespace(machine=machine)):
                with self.assertRaisesRegex(guest.Refused,'noble_apt_architecture_unreviewed'):
                    guest.noble_apt_origin(self.step,policy)

    def test_foreign_keys_hooks_sources_and_changed_vendor_config_refuse(self):
        for name in ('/etc/apt/keyrings/foreign.gpg','/etc/apt/apt.conf.d/foreign',
                     '/etc/apt/sources.list.d/foreign.sources','/etc/dpkg/dpkg.cfg.d/foreign'):
            path=self.step.host(name);path.write_bytes(b'not read');path.chmod(0o644)
            with self.subTest(name=name),self.assertRaises(guest.Refused):guest.noble_apt_origin(self.step,policy)
            path.unlink()
        path=self.step.host('/etc/apt/apt.conf.d/stock');original=path.read_bytes()
        path.write_bytes(original+b'APT::Get::AllowUnauthenticated "true";\n')
        with self.assertRaises(guest.Refused):guest.noble_apt_origin(self.step,policy)

    def test_unsafe_source_fields_extra_slashes_and_symlinks_refuse(self):
        for raw in (self.raw.replace(b'http://ports.',b'http://foreign.'),
                    self.raw.replace(b'/ubuntu-ports\n',b'/ubuntu-ports//\n'),
                    self.raw.replace(b'Types: deb',b'Types: deb [trusted=yes]'),
                    self.raw+b'Enabled: no\n',self.raw.replace(b'Signed-By:',b'Foreign-Key:')):
            self.source.write_bytes(raw)
            with self.subTest(raw=raw),self.assertRaises(guest.Refused):guest.noble_apt_origin(self.step,policy)
        self.source.unlink();self.source.symlink_to('/etc/hosts')
        with self.assertRaises(guest.Refused):guest.noble_apt_origin(self.step,policy)

    def test_unbounded_foreign_directory_stops_at_the_inventory_limit(self):
        directory=self.step.host('/etc/apt/keyrings')
        for index in range(129):(directory/str(index)).write_bytes(b'not read')
        with self.assertRaisesRegex(guest.Refused,'noble_apt_directory_bound'):
            guest.noble_apt_origin(self.step,policy)

    def test_file_replacement_or_directory_insertion_during_read_refuses(self):
        real=policy.trusted_read
        for kind in ('file','directory'):
            def mutate(path,limit):
                raw=real(path,limit)
                if path==self.source:
                    if kind=='file':
                        new=self.source.with_name('next');new.write_bytes(raw);new.chmod(0o644);os.replace(new,self.source)
                    else:
                        added=self.step.host('/etc/apt/apt.conf.d/late');added.write_bytes(b'not executed');added.chmod(0o644)
                return raw
            with mock.patch.object(policy,'trusted_read',side_effect=mutate), \
                 self.subTest(kind=kind),self.assertRaises(guest.Refused):guest.noble_apt_origin(self.step,policy)
            added=self.step.host('/etc/apt/apt.conf.d/late')
            if added.exists():added.unlink()


class UserGuideBinding(unittest.TestCase):
    """R9: the QA guest step runs exactly the documented commands."""

    def test_d1_automatic_updates_stay_off_until_the_verified_boot(self):
        # fulltun-r2 deviation D1: apt-daily-upgrade was due with 77 upgradable
        # packages between the package step and verify --boot.
        self.assertEqual(guest.USER_GUIDE_NOBLE_PACKAGES[0],
                         ('systemctl', 'disable', '--now', 'apt-daily.timer',
                          'apt-daily-upgrade.timer'))
        self.assertEqual(user_guide_blocks()[2][0], guest.USER_GUIDE_NOBLE_PACKAGES[0])

    def test_guest_commands_are_the_install_md_blocks(self):
        blocks = user_guide_blocks()
        self.assertEqual(len(blocks), 5)
        self.assertEqual(blocks[0], guest.USER_GUIDE_BEFORE[:1])
        self.assertEqual(blocks[1], guest.USER_GUIDE_STATUS_DETAIL)
        self.assertEqual(blocks[2], guest.USER_GUIDE_NOBLE_PACKAGES)
        self.assertEqual(blocks[3], guest.USER_GUIDE_BEFORE[1:] + guest.USER_GUIDE_REBOOT)
        self.assertEqual(blocks[4], guest.USER_GUIDE_AFTER)

    def test_guide_names_both_reviewed_classic_architectures_and_profiles(self):
        text = (ROOT / 'docs/users/linux/install.md').read_text()
        start = text.index('## Cloud images with cloud-init (full-wide only)\n')
        section = text[start:text.index('\n## ', start + 3)]
        self.assertIn('**arm64** and **amd64**', section)
        self.assertIn('Both architectures use the same package versions.', section)
        self.assertIn('(`:arm64` or `:amd64`)', section)
        self.assertEqual(set(guest.NOBLE_PACKAGE_ARCHITECTURES.values()), {'arm64', 'amd64'})
        for profile in policy.CLASSIC_PROFILES:
            self.assertIn('`' + profile + '`', text)
        self.assertIn('# Reviewed Ubuntu 24.04 arm64 or amd64, initramfs-tools-core 0.142ubuntu25.8:', text)

    def test_status_detail_is_the_read_only_attest_probe(self):
        self.assertEqual(guest.USER_GUIDE_STATUS_DETAIL[0], guest.READ_ONLY_PROBES[2])
        text = (ROOT / 'docs/users/linux/install.md').read_text()
        for word in ('"status": "done"', '"stage": null', '"errors": []', 'DEPRECATED',
                     '"extended_status": "degraded done"', '"recoverable_errors": {}',
                     'WARNING', 'ERROR', 'CRITICAL'):
            self.assertIn(word, text)

    def test_only_two_entry_points_reach_subprocess_and_nothing_is_written(self):
        tree = ast.parse((QA / 'cloud-init-marker-guest-r21.py').read_text())
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        runs = [c for c in calls if isinstance(c.func, ast.Attribute) and c.func.attr in
                ('run', 'Popen', 'call', 'check_call', 'check_output', 'system', 'popen',
                 'execv', 'execve', 'spawnv')]
        self.assertEqual(len(runs), 1)
        executes = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
                    and any(isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
                            and c.func.attr == '_execute' for c in ast.walk(node))}
        self.assertEqual(executes, {'guide', 'probe'})
        forbidden = {'write_text', 'write_bytes', 'remove', 'unlink', 'rename', 'replace',
                     'mkdir', 'makedirs', 'symlink', 'link', 'chmod', 'chown', 'rmdir',
                     'truncate', 'rmtree', 'copy', 'copyfile', 'move'}
        for call in calls:
            name = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, 'id', '')
            if name == 'replace' and isinstance(call.func, ast.Attribute) and isinstance(
                    call.func.value, (ast.Call, ast.Constant, ast.Subscript, ast.Name)):
                # str.replace on text values only (no os.replace in the module).
                self.assertNotEqual(getattr(call.func.value, 'id', ''), 'os')
                continue
            self.assertNotIn(name, forbidden - {'replace'})
            if name == 'open':
                modes = [a.value for a in call.args[1:2] if isinstance(a, ast.Constant)]
                self.assertEqual(modes, ['rb'])
        self.assertNotIn('import shutil', (QA / 'cloud-init-marker-guest-r21.py').read_text())
        self.assertNotIn('os.open', (QA / 'cloud-init-marker-guest-r21.py').read_text())

    def test_probe_allowlist_is_read_only(self):
        mutating = {'start', 'stop', 'restart', 'reload', 'daemon-reload', 'mask', 'unmask',
                    'enable', 'disable', 'reboot', 'kill', 'set-property', 'edit', 'install',
                    'touch', 'rm', 'ln', 'mv', 'cp', 'tee', 'clean', 'collect-logs', 'init'}
        for argv in guest.READ_ONLY_PROBES + guest.READ_ONLY_PREFIXES:
            self.assertFalse(set(argv) & mutating, argv)
        step = guest.Step('phase-a', root='/nonexistent')
        for argv in (('systemctl', 'stop', 'cloud-init-local.service'),
                     ('systemctl', 'show', 'cloud-init.service', '--property', 'x'),
                     ('systemctl', 'is-active', 'a.service', '-p', 'X'),
                     ('systemctl', 'show', '../x.service'), ('cloud-init', 'clean'),
                     ('touch', MARKER), ('rm', '-f', MARKER)):
            with self.subTest(argv=argv), self.assertRaises(guest.Refused):
                step.probe(argv)
        for argv in (('touch', MARKER), ('systemctl', 'mask', 'cloud-init.service'),
                     ('systemctl', 'stop', 'cloud-init-local.service'),
                     ('bash', (QA_GUEST_HOME + '/aegis/install.sh'), 'initrd-policy', 'detect')):
            with self.subTest(argv=argv), self.assertRaises(guest.Refused):
                step.guide(argv)


class FakeGuest:
    """A synthetic guest root plus the commands the step may run there."""

    def __init__(self, root):
        self.root = root
        self.boot_id = BEFORE
        self.boots = [BEFORE]
        self.status_wait = (0, b'.....\nstatus: done\n')
        self.status_wait_stderr = b''
        # The phase-a detail; attest reads long_json in the boot after the marker.
        self.detail = (0, clean_done_detail())
        self.package_exit = 0
        self.package_versions = (b'coreutils:arm64=9.4-3ubuntu6.3\n'
                                 b'libssl3t64:arm64=3.0.13-0ubuntu3.16\n'
                                 b'openssl:arm64=3.0.13-0ubuntu3.16\n')
        self.package_versions_amd64 = (b'coreutils:amd64=9.4-3ubuntu6.3\n'
                                       b'libssl3t64:amd64=3.0.13-0ubuntu3.16\n'
                                       b'openssl:amd64=3.0.13-0ubuntu3.16\n')
        self.long_text = None
        self.long_json = (FIXTURES / 'noble-s1-nocloud-seeddir/status-long.json').read_bytes()
        self.units = {}
        self.detect = {'class': 'local_provable', 'config_sha256': 'f' * 64}
        self.cloud_preparation = {'phase': 'not_needed', 'changed': False}
        self.cloud_preparation_exit = 0
        self.calls = []
        self.put('/etc/machine-id', '0123456789abcdef0123456789abcdef\n')
        self.put('/etc/ssh/ssh_host_ed25519_key.pub', KEY + ' root@fixture\n')
        self.put('/proc/cmdline', 'BOOT_IMAGE=/vmlinuz root=LABEL=cloudimg-rootfs ro\n')
        self.put('/proc/locks', '')
        self.pins = {}
        for unit in NOBLE:
            raw = ('[Unit]\n' + ('' if unit == 'cloud-config.target' else
                   'ConditionPathExists=!/etc/cloud/cloud-init.disabled\n') + '# ' + unit + '\n').encode()
            self.put(UNIT_DIR + unit, raw)
            self.pins[UNIT_DIR + unit] = hashlib.sha256(raw).hexdigest()
        raw = b'#!/bin/sh\n# synthetic generator\n'
        self.put(GENERATOR, raw)
        self.pins[GENERATOR] = hashlib.sha256(raw).hexdigest()
        self.set_boot()

    def path(self, name):
        return self.root / name.lstrip('/')

    def put(self, name, data):
        target = self.path(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data if isinstance(data, bytes) else data.encode())

    def set_boot(self, boot_id=None, btime=None):
        self.boot_id = boot_id or self.boot_id
        self.put('/proc/sys/kernel/random/boot_id', self.boot_id + '\n')
        self.put('/proc/stat', 'cpu 1\nbtime %d\n' % (btime or int(time.time()) - 600))

    def reboot(self):
        if self.boots[-1] != AFTER:
            self.boots.append(AFTER)
        self.set_boot(AFTER, int(time.time()) + 60)
        self.put('/run/cloud-init/disabled', '')
        self.put('/run/cloud-init/cloud-init-generator.log',
                 (FIXTURES / 'noble-disabled-by-marker/cloud-init-generator.log').read_bytes())
        self.long_text = (b'status: disabled\nextended_status: disabled\n'
                          b'boot_status_code: disabled-by-marker-file\n'
                          b'detail: Cloud-init disabled by /etc/cloud/cloud-init.disabled\n')
        self.long_json = (FIXTURES / 'noble-disabled-by-marker/status-long.json').read_bytes()

    def run(self, argv, **kwargs):
        argv = tuple(argv)
        self.calls.append(argv)
        out, code = b'', 0
        if argv == guest.USER_GUIDE_BEFORE[0]:
            code, out = self.status_wait
        elif argv in guest.USER_GUIDE_NOBLE_PACKAGES:
            code = self.package_exit
            if argv == guest.USER_GUIDE_NOBLE_PACKAGES[-1]:
                out = (self.package_versions_amd64 if guest.os.uname().machine == 'x86_64'
                       else self.package_versions)
        elif argv[:2] == ('test', '!'):
            exists = os.path.lexists(self.path(argv[3]))
            code = 1 if exists else 0
        elif argv == guest.USER_GUIDE_BEFORE[3]:
            self.put(MARKER, b'')
            self.path(MARKER).chmod(0o644)
        elif argv == guest.USER_GUIDE_REBOOT[0]:
            self.rebooted = True
        elif argv == guest.USER_GUIDE_AFTER[0]:
            out = self.long_text or b'status: done\nboot_status_code: enabled-by-generator\n'
        elif argv[:1] == ('bash',) and argv[2:] == ('initrd-policy', 'prepare-cloud', '--opt-in'):
            code, out = self.cloud_preparation_exit, json.dumps(self.cloud_preparation).encode()
        elif argv[:1] == ('bash',) and argv[2:] == ('initrd-policy', 'detect'):
            self.detect_path = argv[1]
            out = json.dumps(self.detect).encode()
        elif argv == guest.READ_ONLY_PROBES[0]:
            out = json.dumps({'filesystems': [{'source': '/dev/vda1', 'fstype': 'ext4',
                                               'uuid': 'fixture-uuid', 'target': '/'}]}).encode()
        elif argv == guest.READ_ONLY_PROBES[1]:
            out = json.dumps([{'index': i - len(self.boots) + 1, 'boot_id': b.replace('-', '')}
                              for i, b in enumerate(self.boots)]).encode() + b'\n'
        elif argv == guest.READ_ONLY_PROBES[2] and self.boot_id == BEFORE:
            code, out = self.detail
        elif argv == guest.READ_ONLY_PROBES[2]:
            out = self.long_json
        elif argv == guest.READ_ONLY_PROBES[3]:
            out = b'26.1-0ubuntu1~24.04.1'
        elif argv == guest.READ_ONLY_PROBES[4]:
            out = b'6.8.0-134-generic\n'
        elif argv[:2] == ('systemctl', 'show'):
            unit = argv[2]
            props = {'FragmentPath': UNIT_DIR + unit, 'DropInPaths': '', 'NeedDaemonReload': 'no',
                     'ActiveState': 'inactive', 'LoadState': 'loaded', 'UnitFileState': 'static',
                     'InactiveExitTimestampMonotonic': '0', 'ExecMainStartTimestampMonotonic': '0'}
            props.update(self.units.get(unit, {}))
            out = ''.join(k + '=' + v + '\n' for k, v in props.items()).encode()
        elif argv[:2] == ('systemctl', 'is-active'):
            code, out = 3, b'inactive\ninactive\nactive\nactive\ninactive\n'
        else:
            raise AssertionError(argv)
        return SimpleNamespace(returncode=code, stdout=out, stderr=(
            self.status_wait_stderr if argv == guest.USER_GUIDE_BEFORE[0] else b''))


class GuestStep(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.vm = FakeGuest(self.root)
        self.files = {'install.sh': 'a' * 64}

        def root_owned(path):
            info = os.lstat(path)
            return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_gid=0, st_nlink=info.st_nlink,
                                   st_dev=info.st_dev, st_ino=info.st_ino, st_size=info.st_size,
                                   st_ctime_ns=info.st_ctime_ns)
        patches = [mock.patch.object(guest.subprocess, 'run', side_effect=self.vm.run),
                   mock.patch.object(guest, 'lstat', root_owned),
                   mock.patch.object(guest, 'load_policy', side_effect=self.policy),
                   mock.patch.object(guest, 'noble_apt_origin', return_value={'synthetic_phase_fixture': True}),
                   mock.patch.object(policy, 'CLOUD_DISABLED_NOBLE_PINS', self.vm.pins),
                   mock.patch.object(policy, 'verify_cloud_init_boot', side_effect=self.product)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.product_result = 'disabled_proved'

    def policy(self, step, expected):
        self.assertEqual(expected, self.files)
        return policy, dict(expected)

    def product(self, snapshots):
        if isinstance(self.product_result, Exception):
            raise self.product_result
        return self.product_result

    def run_phase(self, phase, args):
        step = guest.Step(phase, checkout=args.get('checkout'), root=self.root)
        out = io.StringIO()
        with mock.patch.object(guest.sys, 'stdout', out):
            try:
                record = guest.PHASES[phase](step, args)
                guest.emit(step, record)
            # The same exceptions guest.main() turns into a refused receipt.
            except (guest.Refused, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                guest.emit(step, {'status': 'refused', 'reason': str(error)})
        lines = [json.loads(line) for line in out.getvalue().splitlines()]
        return lines, step

    def phase_a(self):
        lines, step = self.run_phase('phase-a', {'checkout': (QA_GUEST_HOME + '/aegis'),
                                                 'expected_files': self.files})
        return lines[-1], step

    def test_phase_a_runs_the_guide_in_order_and_creates_only_the_marker(self):
        receipt, step = self.phase_a()
        self.assertEqual(receipt['status'], 'marker_created_reboot_pending', receipt)
        guide = [tuple(c['argv']) for c in step.commands if c['kind'] == 'user_guide']
        expected = guest.USER_GUIDE_BEFORE[:1] + guest.USER_GUIDE_STATUS_DETAIL
        if os.uname().machine in ('aarch64', 'x86_64'):
            expected = expected + guest.USER_GUIDE_NOBLE_PACKAGES
        self.assertEqual(tuple(guide), expected + guest.USER_GUIDE_BEFORE[1:])
        self.assertEqual(receipt['profile'], 'ubuntu-24.04-cloud-init-26.x')
        self.assertTrue(guest.marker_ok(receipt['marker']))
        self.assertEqual(receipt['identity']['host_public_keys'], {'ssh_host_ed25519_key.pub': KEY})
        self.assertNotIn(guest.USER_GUIDE_REBOOT[0], self.vm.calls)

    def test_noble_arm64_prepares_exact_packages_and_ordinary_images_before_marker(self):
        with mock.patch.object(guest.os, 'uname', return_value=SimpleNamespace(machine='aarch64')):
            receipt, step = self.phase_a()
        self.assertEqual(receipt['status'], 'marker_created_reboot_pending')
        guide = [tuple(c['argv']) for c in step.commands if c['kind'] == 'user_guide']
        self.assertEqual(tuple(guide), guest.USER_GUIDE_BEFORE[:1] + guest.USER_GUIDE_STATUS_DETAIL +
                         guest.USER_GUIDE_NOBLE_PACKAGES + guest.USER_GUIDE_BEFORE[1:])
        self.assertEqual(receipt['noble_package_prerequisites'],
                         sorted(self.vm.package_versions.decode().splitlines()))

    def test_noble_amd64_prepares_the_same_exact_versions_before_marker(self):
        self.assertEqual(guest.NOBLE_PACKAGE_ARCHITECTURES, {'aarch64': 'arm64', 'x86_64': 'amd64'})
        with mock.patch.object(guest.os, 'uname', return_value=SimpleNamespace(machine='x86_64')):
            receipt, step = self.phase_a()
        self.assertEqual(receipt['status'], 'marker_created_reboot_pending')
        guide = [tuple(c['argv']) for c in step.commands if c['kind'] == 'user_guide']
        self.assertEqual(tuple(guide), guest.USER_GUIDE_BEFORE[:1] + guest.USER_GUIDE_STATUS_DETAIL +
                         guest.USER_GUIDE_NOBLE_PACKAGES + guest.USER_GUIDE_BEFORE[1:])
        self.assertEqual(receipt['noble_package_prerequisites'],
                         ['coreutils:amd64=9.4-3ubuntu6.3', 'libssl3t64:amd64=3.0.13-0ubuntu3.16',
                          'openssl:amd64=3.0.13-0ubuntu3.16'])
        # arm64 packages, an older amd64 OpenSSL or another machine never create the marker.
        for versions in (self.vm.package_versions,
                         self.vm.package_versions_amd64.replace(b'0ubuntu3.16\nopenssl', b'0ubuntu3.15\nopenssl')):
            shutil.rmtree(self.root); self.root.mkdir(); self.vm = FakeGuest(self.root)
            self.vm.package_versions_amd64 = versions
            with self.subTest(versions=versions), \
                    mock.patch.object(guest.subprocess, 'run', side_effect=self.vm.run), \
                    mock.patch.object(policy, 'CLOUD_DISABLED_NOBLE_PINS', self.vm.pins), \
                    mock.patch.object(guest.os, 'uname', return_value=SimpleNamespace(machine='x86_64')):
                receipt, _ = self.phase_a()
                self.assertEqual(receipt['status'], 'refused')
                self.assertFalse(os.path.lexists(self.vm.path(MARKER)))

    def test_noble_package_failure_or_inexact_versions_never_creates_marker(self):
        for code, versions in ((1, self.vm.package_versions), (124, self.vm.package_versions),
                               (0, b'coreutils:arm64=old\n'), (0, self.vm.package_versions * 2)):
            self.vm.package_exit, self.vm.package_versions = code, versions
            with mock.patch.object(guest.os, 'uname', return_value=SimpleNamespace(machine='aarch64')):
                receipt, _ = self.phase_a()
            self.assertEqual(receipt['status'], 'refused')
            self.assertFalse(os.path.lexists(self.vm.path(MARKER)))

    def test_phase_a_stops_before_the_marker_unless_status_is_done(self):
        for result in ((1, b'status: error\n'), (1, b'status: done\n'), (124, b'.....'),
                       (0, b'status: running\n'), (2, b'status: running\n'),
                       (2, b'status: error\n'), (2, b'status: degraded\n'),
                       (0, b'status: done\nstatus: error\n')):
            with self.subTest(result=result):
                self.vm.status_wait = result
                receipt, _ = self.phase_a()
                self.assertEqual(receipt['status'], 'refused')
                self.assertFalse(os.path.lexists(self.vm.path(MARKER)))

    def test_phase_a_accepts_deprecation_only_done_and_retains_the_detail(self):
        self.vm.status_wait = (2, b'.....\nstatus: done\n')
        warning = b'DEPRECATED: users[0].uid should be an integer\n'
        self.vm.status_wait_stderr = warning
        self.vm.detail = (2, lima_first_boot_detail())
        receipt, step = self.phase_a()
        self.assertEqual(receipt['status'], 'marker_created_reboot_pending', receipt)
        first = next(c for c in step.commands if tuple(c['argv']) == guest.USER_GUIDE_BEFORE[0])
        self.assertEqual(first['exit'], 2)
        self.assertEqual(first['stderr'], warning.decode())
        self.assertEqual(first['stderr_sha256'], hashlib.sha256(warning).hexdigest())
        detail = next(c for c in step.commands
                      if tuple(c['argv']) == guest.USER_GUIDE_STATUS_DETAIL[0])
        self.assertEqual((detail['kind'], detail['exit']), ('user_guide', 2))
        self.assertEqual(detail['stdout_sha256'], hashlib.sha256(lima_first_boot_detail()).hexdigest())
        completion = receipt['cloud_init_completion']
        self.assertEqual((completion['wait_exit'], completion['recoverable']), (2, 'deprecated_only'))
        self.assertGreater(completion['deprecated_count'], 0)
        self.assertTrue(guest.marker_ok(receipt['marker']))

    def test_phase_a_records_a_clean_exit_zero_completion(self):
        receipt, _ = self.phase_a()
        self.assertEqual(receipt['status'], 'marker_created_reboot_pending', receipt)
        self.assertEqual(receipt['cloud_init_completion'],
                         {'wait_exit': 0, 'recoverable': 'none', 'deprecated_count': 0,
                          'deprecated_sha256': hashlib.sha256(b'[]').hexdigest()})

    def test_exit_two_with_any_non_deprecation_diagnostic_never_creates_marker(self):
        """Exit 2 + `status: done` alone is not enough (the b06b2bda rule was)."""
        base = json.loads(lima_first_boot_detail())

        def variant(change):
            detail = json.loads(json.dumps(base))
            change(detail)
            return json.dumps(detail).encode()

        def add(level, stage='init'):
            def change(detail):
                message = level.lower() + ' fixture: failed to resize /'
                detail['recoverable_errors'].setdefault(level, []).append(message)
                detail[stage]['recoverable_errors'].setdefault(level, []).append(message)
            return change

        cases = {
            'warning': variant(add('WARNING')),
            'error_log': variant(add('ERROR', 'modules-config')),
            'critical': variant(add('CRITICAL', 'modules-final')),
            'stage_error': variant(lambda d: d['init'].__setitem__('errors', ['x'])),
            'top_error': variant(lambda d: d.__setitem__('errors', ['x'])),
            'unfinished_stage': variant(lambda d: d['modules-final'].__setitem__('finished', None)),
            'missing_stage': variant(lambda d: d.pop('init-local')),
            'still_running': variant(lambda d: d.__setitem__('stage', 'modules-final')),
            'not_done': variant(lambda d: d.__setitem__('status', 'running')),
            'empty_recoverable': variant(lambda d: d.__setitem__('recoverable_errors', {})),
            'empty_deprecated': variant(lambda d: d['recoverable_errors'].__setitem__('DEPRECATED', [])),
            'extended_error': variant(lambda d: d.__setitem__('extended_status', 'error - done')),
            'missing_stage_key': variant(lambda d: d.pop('stage')),
            'nan_finished': variant(lambda d: d['init'].__setitem__('finished', float('nan'))),
            'stage_deprecated_not_list': variant(lambda d: d['init']['recoverable_errors'].__setitem__('DEPRECATED', 'x')),
            'stage_deprecated_empty': variant(lambda d: d['init']['recoverable_errors'].__setitem__('DEPRECATED', [])),
            'real_error_sample': (FIXTURES / 'noble-s2-nocloud-cidata-label/status-long.json').read_bytes(),
            'real_warning_sample': (FIXTURES / 'noble-s1-nocloud-seeddir/status-long.json').read_bytes(),
            'not_json': b'status: done\n',
        }
        for name, raw in cases.items():
            with self.subTest(case=name):
                self.vm.status_wait = (2, b'.....\nstatus: done\n')
                self.vm.detail = (2, raw)
                receipt, _ = self.phase_a()
                self.assertEqual(receipt['status'], 'refused', name)
                self.assertTrue(receipt['reason'].startswith('cloud_init_'), receipt['reason'])
                self.assertFalse(os.path.lexists(self.vm.path(MARKER)))

    def test_completion_exit_codes_must_agree_with_the_detail(self):
        for wait, detail in (((0, b'status: done\n'), (0, lima_first_boot_detail())),
                             ((2, b'status: done\n'), (2, clean_done_detail())),
                             ((2, b'status: done\n'), (0, lima_first_boot_detail())),
                             ((0, b'status: done\n'), (2, clean_done_detail())),
                             ((2, b'status: done\n'), (1, lima_first_boot_detail()))):
            with self.subTest(wait=wait[0], detail=detail[0]):
                self.vm.status_wait, self.vm.detail = wait, detail
                receipt, _ = self.phase_a()
                self.assertEqual(receipt['status'], 'refused')
                self.assertFalse(os.path.lexists(self.vm.path(MARKER)))

    def test_guide_exit_two_is_not_accepted_for_other_commands(self):
        step = guest.Step('phase-a', root=self.root)
        result = SimpleNamespace(returncode=2, stdout=b'status: done\n', stderr=b'warning')
        with mock.patch.object(guest.subprocess, 'run', return_value=result):
            for argv in guest.USER_GUIDE_BEFORE[1:] + guest.USER_GUIDE_REBOOT:
                with self.subTest(argv=argv), self.assertRaises(guest.Refused):
                    step.guide(argv)

    def test_phase_a_refuses_a_preexisting_marker_link_or_second_boot(self):
        self.vm.path(MARKER).parent.mkdir(parents=True, exist_ok=True)
        self.vm.path(MARKER).symlink_to(self.root / 'run/elsewhere')
        receipt, _ = self.phase_a()
        self.assertEqual((receipt['status'], receipt['reason']), ('refused', 'marker_already_present'))
        self.vm.path(MARKER).unlink()
        self.vm.boots = ['0' * 32, BEFORE]
        receipt, _ = self.phase_a()
        self.assertEqual(receipt['reason'], 'fresh_vm_single_boot_required')

    def test_phase_a_refuses_an_overridden_or_unreviewed_layout(self):
        self.vm.units = {'cloud-init.service': {'DropInPaths': '/etc/systemd/system/cloud-init.service.d/x.conf'}}
        receipt, _ = self.phase_a()
        self.assertEqual(receipt['reason'], 'cloud_init_unit_override_present')
        self.vm.units = {}
        self.vm.put(UNIT_DIR + 'cloud-init-main.service', '[Unit]\n')
        receipt, _ = self.phase_a()
        self.assertEqual(receipt['reason'], 'unreviewed_cloud_init_unit_layout')

    def test_phase_b_prints_the_receipt_before_the_documented_reboot(self):
        receipt, _ = self.phase_a()
        lines, step = self.run_phase('phase-b', {'before_boot_id': BEFORE,
                                                 'marker_ino': receipt['marker']['ino'],
                                                 'marker_ctime_ns': receipt['marker']['ctime_ns']})
        self.assertEqual([line['status'] for line in lines], ['reboot_requested', 'reboot_command_returned'])
        self.assertEqual([tuple(c['argv']) for c in step.commands], [guest.USER_GUIDE_REBOOT[0]])
        self.assertEqual(lines[0]['commands'], [])
        lines, _ = self.run_phase('phase-b', {'before_boot_id': AFTER, 'marker_ino': 1, 'marker_ctime_ns': 1})
        self.assertEqual(lines[-1]['reason'], 'boot_changed_before_reboot')

    def attest(self, marker):
        lines, step = self.run_phase('attest', {'checkout': (QA_GUEST_HOME + '/aegis'),
                                                'expected_files': self.files,
                                                'before_boot_id': BEFORE, 'marker_ino': marker['ino']})
        return lines[-1], step

    def test_attest_after_the_documented_reboot(self):
        marker = self.phase_a()[0]['marker']
        self.vm.reboot()
        receipt, step = self.attest(marker)
        self.assertEqual(receipt['status'], 'attested_disabled_by_marker', receipt)
        guide = [tuple(c['argv']) for c in step.commands if c['kind'] == 'user_guide']
        self.assertEqual(guide, [guest.USER_GUIDE_AFTER[0],
                                 ('bash', (QA_GUEST_HOME + '/aegis/install.sh'), 'initrd-policy', 'prepare-cloud', '--opt-in'),
                                 ('bash', (QA_GUEST_HOME + '/aegis/install.sh'), 'initrd-policy', 'detect')])
        self.assertEqual(receipt['identity']['journal_boot_ids'], [BEFORE.replace('-', ''), AFTER.replace('-', '')])
        self.assertEqual(receipt['verify_cloud_init_boot'], 'disabled_proved')
        self.assertEqual(receipt['apt_activity']['apt-daily.timer'], 'active')
        phase_a = {'before_boot_id': BEFORE, 'machine_id': receipt['identity']['machine_id'],
                   'root_filesystem': receipt['identity']['root_filesystem'],
                   'host_public_keys': {'ssh_host_ed25519_key.pub': KEY},
                   'marker': marker, 'profile': receipt['profile']}
        operator.check_attestation(phase_a, receipt)

    def test_attest_stops_before_detector_if_cloud_preparation_refuses(self):
        marker = self.phase_a()[0]['marker']; self.vm.reboot()
        self.vm.cloud_preparation_exit = 78
        receipt, step = self.attest(marker)
        self.assertEqual(receipt['status'], 'refused')
        self.assertFalse(any(tuple(c['argv'])[-2:] == ('initrd-policy', 'detect') for c in step.commands))
        self.vm.cloud_preparation_exit = 0
        for value in ({'phase': 'restored', 'changed': True}, {'phase': 'prepared', 'changed': 1}):
            self.vm.cloud_preparation = value
            receipt, _ = self.attest(marker)
            self.assertEqual(receipt['reason'], 'cloud_dependency_preparation_refused')

    def test_negative_control_cloud_init_still_active_is_refused(self):
        """A guest where cloud-init still runs must refuse at every layer."""
        marker = self.phase_a()[0]['marker']
        # Rebooted but cloud-init ran (no marker effect): real active samples.
        self.vm.boots.append(AFTER)
        self.vm.set_boot(AFTER, int(time.time()) + 60)
        receipt, _ = self.attest(marker)
        self.assertEqual((receipt['status'], receipt['reason']), ('refused', 'cloud_init_not_disabled_by_marker'))
        self.vm.reboot()
        for name, sample in (('status.json', 'noble-s1-nocloud-seeddir'),
                             ('instance-data.json', 'noble-s1-nocloud-seeddir')):
            with self.subTest(name=name):
                self.vm.put('/run/cloud-init/' + name, (FIXTURES / sample / name).read_bytes())
                receipt, _ = self.attest(marker)
                self.assertEqual(receipt['reason'], 'cloud_init_ran_this_boot')
                self.vm.path('/run/cloud-init/' + name).unlink()
        for unit, props in (('cloud-init-local.service', {'InactiveExitTimestampMonotonic': '9'}),
                            ('cloud-init.service', {'ActiveState': 'active'}),
                            ('cloud-final.service', {'ExecMainStartTimestampMonotonic': '7'})):
            with self.subTest(unit=unit):
                self.vm.units = {unit: props}
                receipt, _ = self.attest(marker)
                self.assertEqual(receipt['reason'], 'cloud_init_unit_ran_or_overridden:' + unit)
        self.vm.units = {}
        self.product_result = policy.CloudInitRefusal(policy.CLOUD_INIT_UNPROVED, 'unknown: x')
        receipt, _ = self.attest(marker)
        self.assertEqual(receipt['status'], 'refused')
        self.product_result = 'absent'
        receipt, _ = self.attest(marker)
        self.assertEqual(receipt['reason'], 'cloud_init_not_disabled_proved')
        self.product_result = 'disabled_proved'
        self.vm.detect = {'class': 'network_required'}
        receipt, _ = self.attest(marker)
        self.assertEqual(receipt['reason'], 'detector_not_local_provable')

    def test_negative_control_product_gate_refuses_an_active_guest_root(self):
        """The unchanged product gate on the same synthetic root, no stubs."""
        self.vm.put('/usr/bin/cloud-init', '#!/bin/sh\n')
        for name in ('status.json', 'instance-data.json'):
            self.vm.put('/run/cloud-init/' + name, (FIXTURES / 'noble-s1-nocloud-seeddir' / name).read_bytes())
        mock.patch.stopall()
        with self.assertRaises(policy.CloudInitRefusal) as caught:
            policy.verify_cloud_init_boot({}, root=self.root, run=lambda *a: b'',
                                          read=lambda path, limit=2 << 20: Path(path).read_bytes())
        self.assertEqual(caught.exception.code, policy.CLOUD_INIT_ACTIVE)
        # The actual graph checker now proves root-owned search ancestry
        # before examining cloud state. A non-root host fixture correctly
        # refuses there; real root Linux still reaches the datasource token.
        expected = ('network_required: cloud-init present without disable marker: datasource DataSourceNoCloud'
                    if os.geteuid() == 0 else 'unknown: cloud-init search ancestry untrusted')
        self.assertEqual(str(caught.exception), expected)

    def test_checkout_files_must_match_the_bound_source(self):
        mock.patch.stopall()
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        for name in ('install.sh', 'scripts/lib/aegis_initrd_policy.py', 'scripts/lib/aegis_auto_foreign_policy.py'):
            (tmp / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, tmp / name)
        expected = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                    for name in ('install.sh', 'scripts/lib/aegis_initrd_policy.py',
                                 'scripts/lib/aegis_auto_foreign_policy.py')}
        step = guest.Step('attest', checkout=str(tmp))
        module, observed = guest.load_policy(step, expected)
        self.assertEqual(observed, expected)
        self.assertTrue(hasattr(module, 'verify_cloud_init_boot'))
        (tmp / 'install.sh').write_text('#!/bin/sh\n# changed\n')
        with self.assertRaisesRegex(guest.Refused, 'checkout_differs_from_bound_source'):
            guest.load_policy(step, expected)


R20_START = [
    {'level': 'info', 'msg': 'Waiting for the essential requirement 1 of 2: `ssh`'},
    {'level': 'info', 'msg': 'The essential requirement 1 of 2 is satisfied'},
    {'level': 'info', 'msg': 'Waiting for the essential requirement 2 of 2: `Explicitly start ssh ControlMaster`'},
    {'level': 'info', 'msg': 'The essential requirement 2 of 2 is satisfied'},
    {'level': 'info', 'msg': 'Waiting for the final requirement 1 of 1: `boot scripts must have finished`'},
]


def ha(*messages):
    return '\n'.join(json.dumps(dict(m, time='2026-10-29T06:21:27+01:00')) for m in messages) + '\n'


class HostOperator(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'darwin', 'real macOS process identity')
    def test_continuing_watcher_uses_the_real_framework_interpreter(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); script = root/'watcher.py'; ready = root/'ready'
            script.write_text('from pathlib import Path\nimport time\nPath('+repr(str(ready))+').touch()\ntime.sleep(30)\n')
            child = subprocess.Popen([sys.executable, '-I', '-B', str(script)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True)
            try:
                until = time.monotonic()+5
                while not ready.exists() and time.monotonic()<until: time.sleep(.01)
                self.assertTrue(ready.exists())
                binding = {'run_root': folder, 'vm': 'fixture-vm', 'python': sys.executable,
                           'watcher_script': str(script), 'watcher_sha256': operator.sha(script.read_bytes())}
                operator.put_json(root/'free-space-watcher-r1.start.json', dict(
                    vm=binding['vm'], pid=child.pid, sid=os.getsid(child.pid),
                    script=str(script), script_sha256=binding['watcher_sha256']))
                operator.continuing_first_watcher(binding)
                with mock.patch.object(operator, 'mac_process_path', side_effect=['/kernel/python', '/foreign/python']):
                    with self.assertRaisesRegex(operator.Refused, 'first_watcher_kernel_executable_changed'):
                        operator.continuing_first_watcher(binding)
                runtime = operator.mac_process_path(os.getpid())
                with mock.patch.object(operator.subprocess, 'check_output', return_value=(
                        str(os.getuid())+' '+runtime+' -I -B /foreign/watcher.py\n').encode()):
                    with self.assertRaisesRegex(operator.Refused, 'first_watcher_process_changed'):
                        operator.continuing_first_watcher(binding)
                script.write_text(script.read_text()+'# changed\n')
                with self.assertRaisesRegex(operator.Refused, 'first_watcher_identity_changed'):
                    operator.continuing_first_watcher(binding)
            finally:
                child.terminate(); child.wait(timeout=5)

    def test_in_place_restart_refusal_stops_the_already_running_guest(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); (root/'marker-profile-r21.known_hosts').write_bytes(b'known')
            binding = {'run_root': folder, '_sha256': 'a'*64, 'restart_timeout_seconds': 300,
                       'min_deadline_after_restart_seconds': 4200}
            before = {'before_boot_id': BEFORE, 'known_hosts_sha256': operator.sha(b'known'),
                      'invariants_before': {'disk_ino': 9}}
            reboot = {'status': 'guest_rebooted_vm_running', 'after_boot_id': AFTER}
            with mock.patch.object(operator, 'load_record', side_effect=[before, reboot]), \
                 mock.patch.object(operator, 'locks_clear'), \
                 mock.patch.object(operator, 'free_bytes', return_value=60*1024**3), \
                 mock.patch.object(operator, 'watchdog_state'), \
                 mock.patch.object(operator, 'lima_row', return_value={'status': 'Running'}), \
                 mock.patch.object(operator, 'lima_invariants', return_value={'disk_ino': 9}), \
                 mock.patch.object(operator, 'observe_reboot_boot_id', return_value=AFTER), \
                 mock.patch.object(operator, 'continuing_first_watcher', side_effect=operator.Refused('fixture_watcher_missing')), \
                 mock.patch.object(operator, 'signed_stop', return_value={'observed_stopped': True}) as stop:
                with self.assertRaises(SystemExit): operator.run_restart(binding)
            stop.assert_called_once_with(binding)
            record = json.loads((root/'vm-restart-r21.json').read_bytes())
            self.assertEqual(record['reason'], 'fixture_watcher_missing')
            self.assertEqual(record['stop'], {'observed_stopped': True})

    def phase_b_in_place_outcome(self, boot):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root/'ha.stderr.log').write_bytes(b'')
            (root / 'marker-profile-r21.known_hosts').write_bytes(b'known')
            before = {'before_boot_id': BEFORE, 'marker': {'ino': 5, 'ctime_ns': 7},
                      'known_hosts_sha256': operator.sha(b'known'), 'invariants_before': {'disk_ino': 9}}
            binding = {'run_root': str(root)}
            receipt = {'schema': operator.GUEST_SCHEMA, 'phase': 'phase-b',
                       'step_sha256': operator.sha(b'step'), 'release_acceptance': False,
                       'status': 'reboot_requested', 'boot_id': BEFORE}
            finished = []
            def finish(binding, name, record, ok):
                finished.append((dict(record), ok))
                if not ok: raise SystemExit(1)
            with mock.patch.object(operator, 'bound_source', return_value=(b'step', {})), \
                 mock.patch.object(operator, 'load_record', return_value=before), \
                 mock.patch.object(operator, 'common_running_gates'), \
                 mock.patch.object(operator, 'lima_dir', return_value=root), \
                 mock.patch.object(operator, 'guest_session', return_value=(0, json.dumps(receipt).encode()+b'\n', b'')), \
                 mock.patch.object(operator, 'lima_row', return_value={'status': 'Running'}), \
                 mock.patch.object(operator, 'observe_reboot_boot_id', return_value=boot), \
                 mock.patch.object(operator, 'lima_invariants', return_value={'disk_ino': 9}), \
                 mock.patch.object(operator.time, 'monotonic', side_effect=[0, 1, 121]), \
                 mock.patch.object(operator.time, 'sleep'), \
                 mock.patch.object(operator, 'finish', side_effect=finish):
                try: operator.run_phase_b(binding)
                except SystemExit as error: self.assertEqual(error.code, 1)
            self.assertEqual(len(finished), 1)
            return finished[0]

    def test_guest_reboot_can_complete_inside_the_same_running_vz_instance(self):
        record, ok = self.phase_b_in_place_outcome(AFTER)
        self.assertTrue(ok, record)
        self.assertEqual(record['status'], 'guest_rebooted_vm_running')
        self.assertEqual(record['after_boot_id'], AFTER)

    def test_running_without_a_proved_new_boot_never_admits_the_profile(self):
        for boot in (None, BEFORE):
            with self.subTest(boot=boot):
                record, ok = self.phase_b_in_place_outcome(boot)
                self.assertFalse(ok, record)
                self.assertEqual(record['reason'], 'guest_reboot_not_proved_within_120s')

    def test_in_place_boot_probe_is_fresh_read_only_and_keeps_refusals(self):
        for index, (code, out, err, accepted) in enumerate((
                (0, (AFTER+'\n').encode(), b'', AFTER),
                (0, b'not-a-boot\n', b'', None),
                (255, (AFTER+'\n').encode(), b'', None),
                (0, (AFTER+'\n').encode(), b'host key changed', None))):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as folder:
                binding = {'run_root': folder}; known = Path(folder)/'known'
                with mock.patch.object(operator, 'ssh_argv', return_value=['ssh']) as ssh, \
                     mock.patch.object(operator.subprocess, 'run', return_value=SimpleNamespace(
                         returncode=code, stdout=out, stderr=err)) as run:
                    self.assertEqual(operator.observe_reboot_boot_id(binding, known, 'reboot-01'), accepted)
                ssh.assert_called_once_with(binding, known, False)
                self.assertEqual(run.call_args.args[0], ['ssh', 'cat /proc/sys/kernel/random/boot_id'])
                self.assertEqual((Path(folder)/'marker-profile-r21.reboot-01.stdout').read_bytes(), out)
                self.assertEqual((Path(folder)/'marker-profile-r21.reboot-01.stderr').read_bytes(), err)

    def test_in_place_branch_requires_the_finished_original_start_without_a_host_stop(self):
        complete = ha(*R20_START, {'msg': operator.FINAL_SATISFIED})
        self.assertTrue(operator.in_place_hostagent_quiet(complete, '', 'Running'))
        for stderr, stdout, status in (
                (ha(*R20_START), '', 'Running'),
                (complete, '', 'Stopped'),
                (complete + ha({'msg': 'Received SIGINT, ' + operator.HOST_SIGNAL}), '', 'Running'),
                (complete + ha({'msg': operator.HOST_CONTEXT}), '', 'Running'),
                (complete + ha({'msg': operator.VZ_STOPPED}), '', 'Running'),
                (complete + ha({'msg': operator.FINAL_WAITING}), '', 'Running'),
                (complete, json.dumps({'status': {'running': True, 'degraded': True}}), 'Running'),
                ('malformed\n' + complete, '', 'Running')):
            with self.subTest(stderr=stderr[-70:], stdout=stdout, status=status):
                self.assertFalse(operator.in_place_hostagent_quiet(stderr, stdout, status))

    def test_in_place_proxy_refusal_is_scoped_to_the_proved_reboot_log_window(self):
        complete = ha(*R20_START, {'msg': operator.FINAL_SATISFIED})
        proxy = ('2026/10/29 20:46:17 tcpproxy: for incoming conn 127.0.0.1:51700, '
                 'error dialing "192.168.5.15:22": connect tcp 192.168.5.15:22: '
                 'connection was refused\n')
        def window(before, after):
            return {'prefix_bytes': len(before.encode()), 'prefix_sha256': operator.sha(before.encode()),
                    'end_bytes': len(after.encode()), 'end_sha256': operator.sha(after.encode())}
        raw = complete + proxy
        self.assertTrue(operator.in_place_hostagent_quiet(
            raw, '', 'Running', reboot_window=window(complete, raw)))
        for candidate, span, stdout in (
                (raw, None, ''),
                (raw, window(raw, raw), ''),
                (raw + proxy, window(complete, raw), ''),
                (raw, dict(window(complete, raw), prefix_sha256='0'*64), ''),
                (raw, dict(window(complete, raw), end_sha256='0'*64), ''),
                (raw, dict(window(complete, raw), end_bytes=len(raw.encode())+1), ''),
                (raw, window(complete, raw), json.dumps({'status': {'running': True, 'degraded': True}})),
                (raw + ha({'msg': operator.VZ_STOPPED}), window(complete, raw), '')):
            with self.subTest(candidate=candidate[-70:], span=span):
                self.assertFalse(operator.in_place_hostagent_quiet(
                    candidate, stdout, 'Running', reboot_window=span))
        for unexpected in (proxy.replace('192.168.5.15', '192.168.5.16'),
                           proxy.replace(':22', ':443'), proxy.replace('127.0.0.1', '127.0.0.2'),
                           proxy.replace('connection was refused', 'connection reset by peer'),
                           proxy.replace(':51700,', ':65536,'), 'malformed\n', proxy*17):
            raw = complete + unexpected
            with self.subTest(unexpected=unexpected[:70]):
                self.assertFalse(operator.in_place_hostagent_quiet(
                    raw, '', 'Running', reboot_window=window(complete, raw)))

    def test_in_place_restart_never_launches_a_second_start_or_floor_watcher(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); known = root/'marker-profile-r21.known_hosts'; known.write_bytes(b'known')
            (root/'ha.stderr.log').write_text(ha(*R20_START, {'msg': operator.FINAL_SATISFIED}))
            (root/'ha.stdout.log').write_bytes(b'')
            before = {'before_boot_id': BEFORE, 'known_hosts_sha256': operator.sha(b'known'),
                      'invariants_before': {'disk_ino': 9}}
            reboot = {'status': 'guest_rebooted_vm_running', 'after_boot_id': AFTER}
            binding = {'run_root': folder, 'restart_timeout_seconds': 300,
                       'min_deadline_after_restart_seconds': 4200}
            finished = []
            with mock.patch.object(operator, 'load_record', side_effect=[before, reboot]), \
                 mock.patch.object(operator, 'locks_clear'), \
                 mock.patch.object(operator, 'free_bytes', return_value=60*1024**3), \
                 mock.patch.object(operator, 'watchdog_state'), \
                 mock.patch.object(operator, 'lima_row', return_value={'status': 'Running'}), \
                 mock.patch.object(operator, 'lima_dir', return_value=root), \
                 mock.patch.object(operator, 'lima_invariants', return_value={'disk_ino': 9}), \
                 mock.patch.object(operator, 'observe_reboot_boot_id', return_value=AFTER), \
                 mock.patch.object(operator, 'continuing_first_watcher', return_value='c'*64), \
                 mock.patch.object(operator, 'launch_second_watcher') as watcher, \
                 mock.patch.object(operator.subprocess, 'Popen') as start, \
                 mock.patch.object(operator, 'finish', side_effect=lambda b,n,r,ok: finished.append((dict(r),ok))):
                operator.run_restart(binding)
            start.assert_not_called(); watcher.assert_not_called()
            record, ok = finished[0]; self.assertTrue(ok)
            self.assertEqual(record['status'], 'admitted_in_place_reboot')
            self.assertIs(record['host_start_executed'], False)
            self.assertEqual(record['after_boot_id'], AFTER)

    def test_restart_admits_only_the_pending_boot_script_requirement(self):
        pending = ha(*R20_START)
        self.assertEqual(operator.classify_restart(1, pending, '', 'Running'),
                         'admitted_final_requirement_pending')
        degraded = json.dumps({'status': {'running': True, 'degraded': True, 'errors': [
            'failed to satisfy the final requirement 1 of 1 "boot scripts must have finished": exit status 1']}})
        self.assertEqual(operator.classify_restart(1, pending, degraded + '\n', 'Running'),
                         'admitted_final_requirement_ended')
        # Negative control: the r20 start shape, where cloud-init's boot.sh
        # satisfied the final requirement, is what an active cloud-init gives.
        finished = ha(*R20_START, {'level': 'info', 'msg': 'The final requirement 1 of 1 is satisfied'})
        ready = json.dumps({'status': {'running': True, 'sshLocalPort': 58608}})
        for case in ((0, finished, ready + '\n', 'Running'), (0, pending, '', 'Running'),
                     (1, finished, '', 'Running'), (1, pending, ready + '\n', 'Running')):
            with self.subTest(case=case):
                self.assertEqual(operator.classify_restart(*case), 'refused_boot_scripts_finished_cloud_init_ran')
        self.assertEqual(operator.classify_restart(1, ha(*R20_START[:2]), '', 'Running'),
                         'refused_essential_requirement_unsatisfied')
        self.assertEqual(operator.classify_restart(1, ha(*R20_START[:4]), '', 'Running'),
                         'refused_final_requirement_not_reached')
        self.assertEqual(operator.classify_restart(1, pending, '', 'Stopped'), 'refused_vm_not_running')
        other = json.dumps({'status': {'running': True, 'degraded': True, 'errors': ['port forwarding failed']}})
        self.assertEqual(operator.classify_restart(1, pending, other + '\n', 'Running'),
                         'refused_degraded_for_another_reason')

    def test_receipt_must_be_complete_and_from_the_piped_step(self):
        good = {'schema': operator.GUEST_SCHEMA, 'phase': 'phase-a', 'step_sha256': 'b' * 64,
                'release_acceptance': False, 'status': 'x'}
        raw = json.dumps(good).encode()
        self.assertEqual(operator.parse_receipt(raw + b'\n', 'phase-a', 'b' * 64)['status'], 'x')
        for out, step in ((raw, 'b' * 64), (raw[:-5] + b'\n', 'b' * 64), (raw + b'\n', 'c' * 64),
                          (b'', 'b' * 64)):
            with self.subTest(out=out[-8:], step=step[:4]), self.assertRaises((operator.Refused, ValueError)):
                operator.parse_receipt(out, 'phase-a', step)

    def test_boot_wrapper_pipes_exact_bytes_and_echoes_their_hash(self):
        step = b"def main(argv):\n    print(STEP_SHA256, argv)\n"
        remote = operator.remote_command('phase-a', {'checkout': (QA_GUEST_HOME + '/aegis')})
        argv = shlex.split(remote)
        self.assertEqual(argv[:9], ['sudo', '-n', '/usr/bin/env', '-i', operator.GUEST_PATH,
                                    'LC_ALL=C', '/usr/bin/python3', '-I', '-B'])
        self.assertEqual(argv[9:11], ['-c', operator.BOOT])
        result = subprocess.run([sys.executable, '-I', '-B', '-c', operator.BOOT] + argv[11:],
                                input=step, capture_output=True, timeout=20, check=True)
        self.assertEqual(result.stdout.decode().split()[0], hashlib.sha256(step).hexdigest())
        self.assertIn('phase-a', result.stdout.decode())

    def test_real_step_bytes_refuse_with_a_receipt_through_the_boot_wrapper(self):
        # A missing checkout refuses before any command: no guest effect here.
        step = (QA / 'cloud-init-marker-guest-r21.py').read_bytes()
        argv = shlex.split(operator.remote_command('attest', {
            'checkout': '/nonexistent/aegis-r21-fixture', 'expected_files': {},
            'before_boot_id': BEFORE, 'marker_ino': 1}))
        result = subprocess.run([sys.executable, '-I', '-B', '-c', operator.BOOT] + argv[11:],
                                input=step, capture_output=True, timeout=20, check=False)
        self.assertEqual(result.returncode, 1, result.stderr)
        receipt = operator.parse_receipt(result.stdout, 'attest', hashlib.sha256(step).hexdigest())
        self.assertEqual((receipt['status'], receipt['commands']), ('refused', []))

    def test_attestation_chain_and_identity(self):
        phase_a = {'before_boot_id': BEFORE, 'machine_id': 'm' * 32, 'root_filesystem': {'uuid': 'u'},
                   'host_public_keys': {'k': KEY}, 'marker': {'ino': 5}, 'profile': 'p'}
        receipt = {'identity': {'boot_id': AFTER, 'journal_boot_ids': [BEFORE.replace('-', ''), AFTER.replace('-', '')],
                                'machine_id': 'm' * 32, 'root_filesystem': {'uuid': 'u'},
                                'host_public_keys': {'k': KEY}},
                   'marker': {'ino': 5}, 'verify_cloud_init_boot': 'disabled_proved',
                   'detector': {'class': 'local_provable'}, 'profile': 'p'}
        operator.check_attestation(phase_a, receipt)
        for path, value in ((('identity', 'boot_id'), BEFORE), (('identity', 'machine_id'), 'n' * 32),
                            (('identity', 'journal_boot_ids'), ['x', BEFORE.replace('-', ''), AFTER.replace('-', '')]),
                            (('identity', 'host_public_keys'), {'k': 'ssh-ed25519 OTHER'}),
                            (('marker', 'ino'), 6), (('verify_cloud_init_boot',), 'absent'),
                            (('profile',), 'q')):
            with self.subTest(path=path):
                changed = json.loads(json.dumps(receipt))
                target = changed
                for key in path[:-1]:
                    target = target[key]
                target[path[-1]] = value
                with self.assertRaises(operator.Refused):
                    operator.check_attestation(phase_a, changed)

    def test_r43_stage_requires_its_third_boot_profile_and_propagates_refusal(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            attest={'vm':'aegis-b02-native39-20261031-r43'}
            ready={'boot_id':AFTER}
            operator.put_json(root/'marker-profile-r21.attest.json',attest)
            operator.put_json(root/'readiness.json',ready)
            profile=mock.Mock(return_value=AFTER)
            with mock.patch('runpy.run_path',return_value={'require_profile':profile}) as loader:
                self.assertEqual(operator.require_stage_profile(root),AFTER)
                loader.assert_called_once_with(str(QA/'initrd-normal-boot-profile-r43.py'))
                profile.assert_called_once_with(root,attest,ready)
            with mock.patch('runpy.run_path',return_value={'require_profile':mock.Mock(side_effect=RuntimeError('refused'))}):
                with self.assertRaisesRegex(operator.Refused,'third_boot_attestation_unavailable_or_refused'):
                    operator.require_stage_profile(root)

    def test_r43_final_loop_requires_third_boot_window_before_quiet_admission(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            (root/'ha.stderr.log').write_text('')
            (root/'ha.stdout.log').write_text('')
            binding={'vm':'aegis-b02-native39-20261031-r43','run_root':str(root)}
            third_boot='11111111-1111-1111-1111-111111111111'
            invariants={'inert':'identity'}
            second_window={'inert':'second'};third_window={'inert':'third'}
            record={'status':'admitted_in_place_reboot','after_boot_id':AFTER,
                    'ha_stderr_prefix_bytes':0,'ha_stderr_prefix_sha256':hashlib.sha256(b'').hexdigest(),
                    'hostagent_reboot_window':second_window,'invariants_after_start':invariants}
            completed=mock.Mock(return_value={'after_boot_id':third_boot,'hostagent_reboot_window':third_window})
            with mock.patch.object(operator,'load_binding',return_value=binding), \
                 mock.patch.object(operator,'private_file',return_value=json.dumps(record).encode()), \
                 mock.patch.object(operator,'lima_dir',return_value=root), \
                 mock.patch.object(operator,'lima_row',return_value={'status':'Running'}), \
                 mock.patch.object(operator,'lima_invariants',return_value=invariants), \
                 mock.patch.object(operator,'require_stage_profile',return_value=third_boot), \
                 mock.patch.object(operator,'continuing_first_watcher'), \
                 mock.patch.object(operator,'in_place_hostagent_quiet',return_value=True) as quiet, \
                 mock.patch('runpy.run_path',return_value={'load_completed':completed}) as loader:
                self.assertTrue(operator.hostagent_final_loop(root/'binding.json'))
                loader.assert_called_once_with(str(QA/'run-initrd-normal-boot-r43.py'))
                completed.assert_called_once_with(binding,record)
                self.assertEqual(quiet.call_args.kwargs['reboot_windows'],[second_window,third_window])
                completed.side_effect=RuntimeError('third_boot_receipt_missing')
                quiet.reset_mock()
                with self.assertRaisesRegex(RuntimeError,'third_boot_receipt_missing'):
                    operator.hostagent_final_loop(root/'binding.json')
                quiet.assert_not_called()

    def test_stage_requires_readiness_in_the_attested_boot(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        vm, source = 'aegis-b02-native39-20261029-r36', 'a' * 40
        attest = {'schema': operator.RECORD_SCHEMA, 'status': 'attested_disabled_by_marker',
                  'before_boot_id': BEFORE, 'after_boot_id': AFTER, 'vm': vm, 'source_sha': source}
        operator.put_json(tmp / 'marker-profile-r21.attest.json', attest)
        operator.put_json(tmp / 'readiness.json', {'boot_id': AFTER, 'vm': vm, 'source_sha': source})
        self.assertEqual(operator.require_stage_profile(tmp), AFTER)
        for ready in ({'boot_id': BEFORE, 'vm': vm, 'source_sha': source},
                      # The attested profile must belong to this attempt's VM and source.
                      {'boot_id': AFTER, 'vm': 'aegis-b02-native39-20261029-r20', 'source_sha': source},
                      {'boot_id': AFTER, 'vm': vm, 'source_sha': 'b' * 40}):
            with self.subTest(ready=ready):
                (tmp / 'readiness.json').unlink()
                operator.put_json(tmp / 'readiness.json', ready)
                with self.assertRaises(operator.Refused):
                    operator.require_stage_profile(tmp)
        # A matching readiness record cannot admit an unreviewed VM generation.
        for suffix in ('r20', 'r37', 'r38', 'r39', 'r40', 'r41', 'r42', 'r43', 'r036', 'r36-extra'):
            vm_other = 'aegis-b02-native39-20261029-' + suffix
            for name, value in (('marker-profile-r21.attest.json', dict(attest, vm=vm_other)),
                                ('readiness.json', {'boot_id': AFTER, 'vm': vm_other, 'source_sha': source})):
                (tmp / name).unlink()
                operator.put_json(tmp / name, value)
            with self.assertRaises(operator.Refused):
                operator.require_stage_profile(tmp)
        (tmp / 'marker-profile-r21.attest.json').unlink()
        operator.put_json(tmp / 'marker-profile-r21.attest.json', attest)
        # Negative control: an attestation refused because cloud-init still
        # ran (the receipt the operator keeps) never admits a stage.
        (tmp / 'readiness.json').unlink()
        operator.put_json(tmp / 'readiness.json', {'boot_id': AFTER, 'vm': vm, 'source_sha': source})
        (tmp / 'marker-profile-r21.attest.json').unlink()
        operator.put_json(tmp / 'marker-profile-r21.attest.json',
                          dict(attest, status='refused', reason='cloud_init_not_disabled_by_marker'))
        with self.assertRaisesRegex(operator.Refused, 'readiness_must_run_in_the_attested_marker_boot'):
            operator.require_stage_profile(tmp)

    def test_stop_must_come_from_the_guest_not_the_host(self):
        # Lima 2.2.0 hostagent strings (limactl binary af1b02df...): a guest
        # power-off or reboot ends VZ first and the driver error follows; a
        # host stop (limactl stop, a signal) is logged before the VM stops.
        started = R20_START + [{'level': 'info', 'msg': 'The final requirement 1 of 1 is satisfied'}]
        guest_stop = [{'level': 'info', 'msg': '[VZ] - vm state change: stopped'},
                      {'level': 'info', 'msg': 'Driver stopped due to error: `vz driver state stopped`'},
                      {'level': 'info', 'msg': 'Shutting down VZ'}]
        self.assertTrue(operator.stop_came_from_guest(ha(*started, *guest_stop)))
        host_stop = [{'level': 'info', 'msg': 'Received SIGINT, shutting down the host agent'},
                     {'level': 'info', 'msg': 'Shutting down VZ'},
                     {'level': 'info', 'msg': '[VZ] - vm state change: stopped'}]
        context = [{'level': 'info', 'msg': 'Context closed, stopping vm'}] + guest_stop
        for name, log in (('host_signal', ha(*started, *host_stop)),
                          ('host_signal_then_guest_shape', ha(*started, host_stop[0], *guest_stop)),
                          ('context_closed_first', ha(*started, *context)),
                          ('forced_kill_no_lines', ha(*started)),
                          ('driver_error_without_vz_stop', ha(*started, guest_stop[1])),
                          ('wrong_order', ha(*started, guest_stop[1], guest_stop[0])),
                          ('other_driver_error', ha(*started, guest_stop[0], {
                              'level': 'info', 'msg': 'Driver stopped due to error: `disk failure`'}))):
            with self.subTest(name=name):
                self.assertFalse(operator.stop_came_from_guest(log))

    def test_second_watcher_changes_only_its_output_name(self):
        raw = b"VM = 'x'\nNAME = 'free-space-watcher-r1'\nPOLL = 2\n"
        self.assertEqual(operator.derive_watcher(raw, 2), raw.replace(b'-r1', b'-r2'))
        for bad in (raw + raw, raw.replace(b'-r1', b'-r9')):
            with self.assertRaises(operator.Refused):
                operator.derive_watcher(bad, 2)

    def test_lima_log_copies_keep_shape_not_addresses(self):
        line = '{"msg":"Waiting for port to become available on 192.168.5.15:22","time":"2026-10-29T06:21:23+01:00"} fe80::1'
        clean = operator.redact(line)
        self.assertNotIn('192.168', clean)
        self.assertNotIn('fe80', clean)
        self.assertIn('06:21:23+01:00', clean)

    def test_restart_gates_refuse_stop_requests_refusals_and_locks(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        root = tmp / 'run'
        root.mkdir(mode=0o700)
        locks = tmp / 'locks'
        locks.mkdir()
        binding = {'run_root': str(root), 'vm': 'aegis-b02-native39-20261029-r21', 'locks_dir': str(locks)}
        operator.locks_clear(binding)
        for name in ('reserve-reviewer_b', 'timing-reviewer_b', 'timing-reviewer_a', 'timing-reviewer_b-linux'):
            (locks / name).write_text('x')
            with self.subTest(lock=name), self.assertRaisesRegex(operator.Refused, 'foreign_lock_present'):
                operator.locks_clear(binding)
            (locks / name).unlink()
        operator.put_json(root / 'preflight.json', {'vm': binding['vm']})
        pre = hashlib.sha256((root / 'preflight.json').read_bytes()).hexdigest()
        operator.put_json(root / 'watchdog.json', {'schema': 'aegis_auto_lima_launchd_stop_v1',
                          'vm': binding['vm'], 'preflight_sha256': pre, 'label': 'l',
                          'plist_path': str(root / 'watchdog.plist'),
                          'deadline_epoch': int(time.time()) + 4000})
        launchd = SimpleNamespace(returncode=0, stdout=b'state = running\n' + str(root / 'watchdog.plist').encode())
        with mock.patch.object(operator.subprocess, 'run', return_value=launchd):
            operator.watchdog_state(binding, 3000)
            with self.assertRaisesRegex(operator.Refused, 'watchdog_deadline_too_close'):
                operator.watchdog_state(binding, 5000)
            for name in operator.STOP_FILES + ('stage-refusal.json',):
                (root / name).write_text('{}')
                with self.subTest(name=name), self.assertRaises(operator.Refused):
                    operator.watchdog_state(binding, 3000)
                (root / name).unlink()
        stopped = SimpleNamespace(returncode=0, stdout=b'state = not running\n')
        with mock.patch.object(operator.subprocess, 'run', return_value=stopped), \
                self.assertRaisesRegex(operator.Refused, 'launchd_stop_not_running'):
            operator.watchdog_state(binding, 3000)


if __name__ == '__main__':
    unittest.main()
