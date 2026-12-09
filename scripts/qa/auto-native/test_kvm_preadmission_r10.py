"""Inert signed KVM boundary and host-gate negatives; no VM or native test starts.

Historical fixed signatures remain negative controls. Fresh synthetic records
use a throw-away key so source-only QA path changes do not make every identity
case fail early at signature verification. The run-only private key stays absent.
"""
import errno
import pwd
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

# Inert operator-site parameters for these fixtures (public export D-09).
os.environ['AEGIS_QA_GUEST_USER'] = 'qa-guest'
os.environ['AEGIS_QA_OPERATOR_HOME'] = '/home/qa-operator'
QA_GUEST_USER = 'qa-guest'
QA_GUEST_HOME = '/home/qa-guest.guest'
QA_HOME = '/home/qa-operator'

ROOT = Path(__file__).resolve().parents[3]
CONTROLLER = ROOT / 'scripts/security/run-installer-auto-native-ci-r10.py'
spec = importlib.util.spec_from_file_location('native_r10_kvm_boundary', CONTROLLER)
controller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controller)
helper_path = Path(__file__).with_name('run-kvm-preadmission-r10.py')
helper_spec = importlib.util.spec_from_file_location('kvm_preadmission_helper', helper_path)
helper = importlib.util.module_from_spec(helper_spec)
helper_spec.loader.exec_module(helper)

DIRECTORY = (QA_HOME + '/.aegis-cold-execution/'
             'linux134-r24-20261111-8cb51ad1-reviewer_a/vm-r24')
VALID = {'schema': 'aegis_auto_linux_kvm_disposable_v1', 'vm': 'aegis-b03-kvm39-20261111-r24',
         'source_sha': 'a' * 40, 'boot_id': '00000000-0000-0000-0000-000000000001',
         'nonce': 'b' * 32, 'deadline_epoch': 2000000000, 'host_readiness_sha256': 'c' * 64,
         'stop_unit': 'aegis-kvm-stop-' + 'd' * 32 + '.service',
         'qemu_unit': 'aegis-kvm-qemu-' + 'e' * 32 + '.service',
         'qemu_invocation_id': 'f' * 32, 'qemu_main_pid': 4242, 'qmp_dev': 2049,
         'qmp_ino': 77, 'host_boot_id': '00000000-0000-0000-0000-0000000000aa',
         'guest_arch': 'x86_64',
         'image_sha256': '6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2',
         'vm_directory': DIRECTORY, 'disk_path': DIRECTORY + '/disk.qcow2',
         'disk_dev': 2049, 'disk_ino': 1234, 'vm_config_sha256': '1' * 64,
         'ssh_host_key_sha256': '2' * 64}
SIGNATURE = bytes.fromhex(
    '3464f58f5ea0d36ae5f85366be834fb601f6d13c51c2f507a9639785396debc2'
    '048ecef44d7516decc95e17fa001f0edf9d9908df706465d2415515217f6c008')
# Closed r23t payload signed by its retired key, retained as an explicit
# negative control for this fresh R24 key and identity.
R23T_SIGNATURE = bytes.fromhex(
    '11d15e93cdd55ea56232e02c2f92c570e62d45dace60484ff88aacb1dd3445ae'
    'e1367eeee28f3cc50f15f3d04112a96ed0a911f2dda8a82324c366f28ef49d00')
OLD_R23T_SIGNATURE = bytes.fromhex(
    '04383c0952d25922d2348bfbf8c1c2d5fa1da249a84adfacd892670650eec655'
    '48196e627e7c674a1c5338f92104e2e3f0a6f0a510436f356578a396fa950508')
OLD_R23_BASE = (QA_HOME + '/.aegis-cold-execution/linux134-r23-20261107-kvmlane-c30088d69d3cf048')
# Same key, the closed r23s identity (fd5c5bfb; never launched: superseded by the
# stop-race fix 92c11435 before it ran).
R23S_SIGNATURE = bytes.fromhex(
    'b0ff839912b8722c0da54e103f200a9082dda40ee2bde55efe2d3d993fa8dd94'
    '492afd712f8eb10b7216c9e9ea4ab7ce371de9420412264542c63251f51e7b08')
# Same key, the closed r23r identity (4ab92f22; native 35/39 NO-GO: the intermittent
# full-wide-tun stop refusal of method 35; product code unchanged for r23s).
R23R_SIGNATURE = bytes.fromhex(
    'f233b0fdfaa458f1f10292741e4c2d1640ce3e9ff6803fb1aa85f4e8d958e4a6'
    'c3781ba74d0c8dbc25ac62b5dbf7530c31a21bf3f866602237c560b5a7fe950b')
# Same key, the closed r23q identity (177da2cc; native 39/39 ACCEPT, superseded
# by the enrollment clock-lag fix d93a0210).
R23Q_SIGNATURE = bytes.fromhex(
    'd60194e0fcf8d248472577645d6e6b482cabbbe48e218fb721e9f19b4885c37b'
    'c20578c20cb406f6ddd9e6eb7d18591fa2494167898f3f812f11c49860820208')
# Same key, the closed r23p identity (47d583aa; native 39/39 ACCEPT, superseded
# by the recovery-reinstall fix 60d4ed3b).
R23P_SIGNATURE = bytes.fromhex(
    '1beb7e05adda1aa55e4f63bc3a50f726998181935cf7addb3ae0208eea73dbed'
    '3c6fa2b64b7e6dd3f11edb021fc4e55fbe195d3efd874edb07c69c1ee082a502')
# Same key, the closed r23o identity (e57c022c; native 39/39 ACCEPT, superseded
# by the r24-lows source).
R23O_SIGNATURE = bytes.fromhex(
    'd14e33a4cca689da7ef23b185f0ca0e7972fad11dba3b83876a3a5dc6f1a35aa'
    '5c2f77792f8c687af505dfaac089c4e24a3a7e22b7a83370599cab59cb79b80e')
# Same key, the closed r23l identity (8cce178b + rebind 88d4acef; native 35/39:
# method 35 refused at the full-wide-tun begin-capture; regression in 0b4e81a4).
R23L_SIGNATURE = bytes.fromhex(
    '41dfa95e46dafd7ce3ca82132d447a9a60d4d016af4bf98c250f1f411f80f95b'
    'fdfccfbe2bf917d3e4538298e8ecf723d6681ac49a5616052d94b6c77e555409')
# Same key, the closed r23k identity (8cce178b + rebind 650e041b; native 35/39:
# method 35 refused at the full-wide-tun stop, foreign_policy_drift).
R23K_SIGNATURE = bytes.fromhex(
    '36cd0c38d837a518c1894f021c0526fb643c2a6648d07087b265b1785a4a0fd5'
    '3ac2a265bece5c9b30c554678e1721dab2bb348f6775f0164fb880b282a9e601')
# Same key, the closed r23j identity (stage A passed on 8cce178b; the lane's
# watchdog stopped the VM at the host disk floor before stage B).
R23J_SIGNATURE = bytes.fromhex(
    'e1401c25dc58f6babf62d090a4f5ab0c17a1dadda038799281f70de3d035c0bc'
    'e60850cf811c5c61aa8e954f283c8b525f8caae16e8a86a47e830a06e0010f00')
# Same key, the closed r23i identity (39/39 on ed8119b0; before the REVIEWER review
# fixes to the stop window, the apply rollback and the capture unit binding).
R23I_SIGNATURE = bytes.fromhex(
    'bb02ceafb3b789e4ac34ad91c327b213b12574516e98c5603cfceca77f450a16'
    '654de9a39bb8f1a80afd43e5cd49a8c91054ab0e009cb0abb863d348cdc21906')
# Same key, the closed r23h identity (39/39 on cc8684d3, accepted; before the
# (b) capture verifier and recovery route).
R23H_SIGNATURE = bytes.fromhex(
    '4a836c1cb5d541d321cc38ac431e91b2aaafc70021ac2de55996b107f1c3da50'
    '65517cc8851546783407a5e74710710a429ea86b69edb0c545edf37f6117dc03')
# Same key, the closed r23g identity (39/39 on 65efd92c, accepted; before the
# device-role monitor, the three-capability guard hooks and the lane hardening).
R23G_SIGNATURE = bytes.fromhex(
    'a79e11066075f480893e53111192d4bd22f73d7f6016d38b68b7a3b69e950e39'
    '4a899f914e6f1ad3327625db00fa8f5814e95e2fc6101918f6d53155e434d204')
# Same key, the closed r23f identity (39/39 on e2a95ed3, before the monitor
# lease-pin fix).
R23F_SIGNATURE = bytes.fromhex(
    '7c5c92245ceef7a25f9e5a8b16caa373647fe8bc79ece284f0b5838f2d8d46ab'
    'df4de26cf182fb5222dfcf2dce3c91e9085f72e218cc25b52f9e5d2d01b04a09')
# Same key, the closed r23e identity (35/39; method 35 stopped by the 60 s
# per-method bound while progressing).
R23E_SIGNATURE = bytes.fromhex(
    '6015009e474e11aa64e381b12a61b140d2c775cd3268db2494fc10cfae7d9b68'
    'ab5fd26fa8429c3a12ee9cc090c2bd711ec607007416f80650d7595fff0c6e00')
# Same key, the closed r23d identity (native refused at the FullTun first arm:
# fulltun_stage_monitor_pid1_absent after a transient foreign-policy drift).
R23D_SIGNATURE = bytes.fromhex(
    '6140b16375902fd6a1603efb083dade5e0b77134eef09f033d3f5f86794d0b43'
    '9fd532a08fbca5a92b7841ffa6670dd0caed5ab08dec39f650fcc2e430235401')
# Same key, the closed r23c identity (guest-source ran before the guest's SSH
# was up; stopped by signed request).
R23C_SIGNATURE = bytes.fromhex(
    'c6be169bc69545138d801774d2ab252a14f3f6a6d5f6a0b4e2bcdbf862dcffdb'
    '5a93fd4fe59176e5588559a0fd3f89f6b656512f90b800d7e785f2673b371102')
# Same key, the closed dry-run r23b identity (stage A refused at root git).
R23B_SIGNATURE = bytes.fromhex(
    '778520a29bdb3f894eef7a6fa44b3190534ef6bf42c137060597929161395d6f'
    '6b9c2658222ec1198cd8812638b81354c0c9659cddefe32611f4af9376e00401')
# Same key, the closed dry-run r23a identity (stopped after its setup refusal).
R23A_SIGNATURE = bytes.fromhex(
    'd54ac15f3cb767bb60de6f016acce7cc53d84dcaf901c0d7caf472d24f683bc4'
    '50df965bf503fa7e8bfe70f391ece086f9b4d000a113e5bb1a469a4e1fce600c')
# Same key, a different (closed) KVM VM and directory.
OTHER_VM_SIGNATURE = bytes.fromhex(
    '3695e4af2f045d3a67ebc522a58759c771e706c019940ba0e9807b68cc736545'
    '1019c0e3d6023b218770a4f55c5ba4d3234a5599a53a071d9f657f4f67b28908')
# Same key, VALID plus an unreviewed field.
EXTRA_FIELD_SIGNATURE = bytes.fromhex(
    'f53fedb056a701104edebce3913bdc72195e828b7012de740453e4ba58165a46'
    '054e8ddd2c1757374b825fd6dd6e1fb223b75ee6ac0f6d412e7c727d56377a0f')
# Same key, VALID claiming an aarch64 guest.
ARM_GUEST_SIGNATURE = bytes.fromhex(
    '4da0ddd1e427625a1636ef9b50c868654b04531c12a633e050081421ce255173'
    'df741679613da73248fa4458f9d0b8dfb9bc320f597636285fd35f99458fdc07')
# The current Lima r22d fixture (test_local_preadmission_r10.py), Mac key.
LIMA_RECORD = {'schema': 'aegis_auto_lima_disposable_v1',
               'vm': 'aegis-b03-native39-20261107-r22d', 'source_sha': 'a' * 40,
               'boot_id': '00000000-0000-0000-0000-000000000001',
               'nonce': 'b' * 32, 'host_readiness_sha256': 'c' * 64,
               'stop_job_label': 'dev.aegis.qa.r22d.' + 'd' * 32,
               'deadline_epoch': 2000000000,
               'image_digest': 'sha256:7df0201546f75b8bcc1044594c806c35749421ad3c9bc1be2a3ab806cfae39cc',
               'vm_directory': (QA_HOME + '/.lima/aegis-b03-native39-20261107-r22d'),
               'disk_path': (QA_HOME + '/.lima/aegis-b03-native39-20261107-r22d/disk'),
               'disk_dev': 1, 'disk_ino': 2,
               'vm_config_sha256': 'e' * 64, 'ssh_config_sha256': 'f' * 64}
LIMA_SIGNATURE = bytes.fromhex(
    '41aecb664bffec94abafef43afe8b4fe7b6adfb187f615c992d607975655d384'
    '063bf6feb51ece4c3059163dbb5d856737c96206bcab9b6ec97c592ea5f5f106')
STOP_UNIT = 'aegis-kvm-stop-' + '1' * 32 + '.service'
QEMU_UNIT = 'aegis-kvm-qemu-' + '2' * 32 + '.service'


def canonical(record):
    return (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def ed25519_openssl():
    for candidate in ('/opt/homebrew/bin/openssl', '/usr/local/bin/openssl', '/usr/bin/openssl'):
        if os.path.exists(candidate):
            version = subprocess.run([candidate, 'version'], capture_output=True)
            if version.returncode == 0 and version.stdout.startswith(b'OpenSSL 3'):
                return candidate
    return '/usr/bin/openssl'


OPENSSL = ed25519_openssl()


def home_scratch():
    # Never /tmp: the helper refuses a run-only key there by design.
    return tempfile.TemporaryDirectory(prefix='aegis-kvm-test-', dir=Path.home())


def test_key(directory):
    key = Path(directory) / 'attest' / 'attestation.key'
    key.parent.mkdir(mode=0o700)
    subprocess.run([OPENSSL, 'genpkey', '-algorithm', 'ED25519', '-out', str(key)],
                   check=True, capture_output=True)
    key.chmod(0o400)
    public = subprocess.run([OPENSSL, 'pkey', '-in', str(key), '-pubout'],
                            check=True, capture_output=True).stdout
    return key, public


class KvmFakePath:
    owner = 0
    file_mode = stat.S_IFREG | 0o644
    dir_mode = stat.S_IFDIR | 0o755
    boot = '00000000-0000-0000-0000-000000000001\n'

    def __init__(self, name):
        self.name = str(name)

    @property
    def parent(self):
        return KvmFakePath('aegis-auto-kvm')

    def with_suffix(self, suffix):
        return KvmFakePath('attestation' + suffix)

    overrides = {}

    def lstat(self):
        directory = self.name == 'aegis-auto-kvm'
        values = {'st_mode': self.dir_mode if directory else self.file_mode,
                  'st_uid': self.owner, 'st_nlink': 1}
        values.update(self.overrides.get(self.name, {}))
        return types.SimpleNamespace(**values)

    def read_text(self):
        return self.boot


class KvmBoundaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key_scratch = home_scratch()
        cls.key, cls.public = test_key(cls.key_scratch.name)

    @classmethod
    def tearDownClass(cls):
        cls.key_scratch.cleanup()
        del cls.key, cls.public, cls.key_scratch

    def fresh_signature(self, record):
        with mock.patch.object(helper, 'KEY', self.key), \
             mock.patch.object(helper, 'PUBLIC_KEY', self.public), \
             mock.patch.object(helper, 'OPENSSL', OPENSSL):
            return helper.sign(canonical(record))

    def setUp(self):
        self.record = dict(VALID)
        self.raw = None
        # Some cross-clause tests instantiate this case directly and supply
        # their own signature after setUp(), without unittest's setUpClass().
        self.signature = (self.fresh_signature(self.record)
                          if hasattr(self, 'key') else SIGNATURE)
        self.machine = 'x86_64'
        self.now = 1999999900
        self.env = {'AEGIS_AUTO_DISPOSABLE_CI': 'linux-local-kvm',
                    'AEGIS_AUTO_LOCAL_VM': VALID['vm'],
                    'AEGIS_EXPECTED_SOURCE_SHA': VALID['source_sha'],
                    'AEGIS_AUTO_LOCAL_NONCE': VALID['nonce']}

    def check(self, platform='linux'):
        raw = self.raw if self.raw is not None else canonical(self.record)

        def regular(path, _limit):
            return self.signature if path.name.endswith('.sig') else raw
        with mock.patch.dict(os.environ, self.env, clear=True), \
             mock.patch.object(controller, 'LINUX_KVM_ATTESTATION_PATH',
                               KvmFakePath('attestation.json')), \
             mock.patch.object(controller, 'LOCAL_BOOT_ID_PATH', KvmFakePath('boot_id')), \
             mock.patch.object(controller, 'LOCAL_OPENSSL', OPENSSL), \
             mock.patch.object(controller, 'LINUX_KVM_ATTESTATION_PUBLIC_KEY',
                               getattr(self, 'public', controller.LINUX_KVM_ATTESTATION_PUBLIC_KEY)), \
             mock.patch.object(controller, 'regular', regular), \
             mock.patch.object(controller, 'linux_kvm_machine', return_value=self.machine), \
             mock.patch.object(controller.time, 'time', return_value=self.now), \
             mock.patch.object(controller.sys, 'platform', platform):
            controller.disposable_boundary()

    def test_pinned_host_signature_and_identity_pass(self):
        self.check()

    def test_old_site_bound_signature_refused_after_home_change(self):
        self.signature = SIGNATURE
        with self.assertRaisesRegex(RuntimeError, 'kvm_disposable_signature_refused'):
            self.check()

    def test_unsigned_zero_and_flipped_signatures_refused(self):
        signed = self.signature
        for signature in (b'', b'\0' * 64, signed[:-1] + bytes([signed[-1] ^ 1])):
            self.signature = signature
            with self.subTest(signature=signature[:2]), self.assertRaisesRegex(
                    RuntimeError, 'kvm_disposable_signed_payload_refused|'
                                  'kvm_disposable_signature_refused'):
                self.check()

    def test_signed_payload_tamper_refused(self):
        for field, value in [('vm', 'other-vm'), ('source_sha', 'd' * 40),
                             ('boot_id', '00000000-0000-0000-0000-000000000002'),
                             ('nonce', 'e' * 32), ('image_sha256', '0' * 64),
                             ('vm_config_sha256', '0' * 64), ('disk_ino', 3),
                             ('qmp_ino', 78), ('qemu_invocation_id', '0' * 32),
                             ('deadline_epoch', 2000000001),
                             ('stop_unit', 'aegis-kvm-stop-' + '0' * 32 + '.service')]:
            self.record = dict(VALID, **{field: value})
            with self.subTest(field=field), self.assertRaisesRegex(
                    RuntimeError, 'kvm_disposable_signature_refused'):
                self.check()

    def test_noncanonical_payload_refused_before_signature(self):
        self.raw = json.dumps(VALID, sort_keys=True).encode() + b'\n'
        with self.assertRaisesRegex(RuntimeError, 'kvm_disposable_signed_payload_refused'):
            self.check()

    def test_closed_r23t_old_key_cannot_sign_fresh_r24_payload(self):
        self.signature = OLD_R23T_SIGNATURE
        with self.assertRaisesRegex(RuntimeError, 'kvm_disposable_signature_refused'):
            self.check()

    def test_closed_r23t_valid_signature_cannot_admit_fresh_r24(self):
        old_dir = OLD_R23_BASE + '/vm-r23t'
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23t',
                           vm_directory=old_dir, disk_path=old_dir + '/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23s_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23s',
                           vm_directory=OLD_R23_BASE + '/vm-r23s',
                           disk_path=OLD_R23_BASE + '/vm-r23s/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23r_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23r',
                           vm_directory=OLD_R23_BASE + '/vm-r23r',
                           disk_path=OLD_R23_BASE + '/vm-r23r/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23q_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23q',
                           vm_directory=OLD_R23_BASE + '/vm-r23q',
                           disk_path=OLD_R23_BASE + '/vm-r23q/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23p_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23p',
                           vm_directory=OLD_R23_BASE + '/vm-r23p',
                           disk_path=OLD_R23_BASE + '/vm-r23p/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23o_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23o',
                           vm_directory=OLD_R23_BASE + '/vm-r23o',
                           disk_path=OLD_R23_BASE + '/vm-r23o/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23l_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23l',
                           vm_directory=OLD_R23_BASE + '/vm-r23l',
                           disk_path=OLD_R23_BASE + '/vm-r23l/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23k_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23k',
                           vm_directory=OLD_R23_BASE + '/vm-r23k',
                           disk_path=OLD_R23_BASE + '/vm-r23k/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23j_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23j',
                           vm_directory=OLD_R23_BASE + '/vm-r23j',
                           disk_path=OLD_R23_BASE + '/vm-r23j/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23i_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23i',
                           vm_directory=OLD_R23_BASE + '/vm-r23i',
                           disk_path=OLD_R23_BASE + '/vm-r23i/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23h_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23h',
                           vm_directory=OLD_R23_BASE + '/vm-r23h',
                           disk_path=OLD_R23_BASE + '/vm-r23h/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23g_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23g',
                           vm_directory=OLD_R23_BASE + '/vm-r23g',
                           disk_path=OLD_R23_BASE + '/vm-r23g/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23f_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23f',
                           vm_directory=OLD_R23_BASE + '/vm-r23f',
                           disk_path=OLD_R23_BASE + '/vm-r23f/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23e_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23e',
                           vm_directory=OLD_R23_BASE + '/vm-r23e',
                           disk_path=OLD_R23_BASE + '/vm-r23e/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23d_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23d',
                           vm_directory=OLD_R23_BASE + '/vm-r23d',
                           disk_path=OLD_R23_BASE + '/vm-r23d/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23c_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23c',
                           vm_directory=OLD_R23_BASE + '/vm-r23c',
                           disk_path=OLD_R23_BASE + '/vm-r23c/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23b_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23b',
                           vm_directory=OLD_R23_BASE + '/vm-r23b',
                           disk_path=OLD_R23_BASE + '/vm-r23b/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_r23a_valid_signature_cannot_admit_fresh_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23a',
                           vm_directory=OLD_R23_BASE + '/vm-r23a',
                           disk_path=OLD_R23_BASE + '/vm-r23a/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def test_closed_other_kvm_vm_valid_signature_cannot_admit_r24(self):
        self.record = dict(VALID, vm='aegis-b03-kvm39-20261107-r23z',
                           vm_directory=OLD_R23_BASE + '/vm-r23z',
                           disk_path=OLD_R23_BASE + '/vm-r23z/disk.qcow2')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()
        self.env['AEGIS_AUTO_LOCAL_VM'] = self.record['vm']
        self.check_refused()

    def check_refused(self):
        with self.assertRaisesRegex(RuntimeError, 'kvm_disposable_attestation_refused'):
            self.check()

    def test_unreviewed_extra_field_refused_even_when_signed(self):
        self.record = dict(VALID, release_acceptance=True)
        self.signature = self.fresh_signature(self.record)
        self.check_refused()

    def test_environment_vm_source_and_nonce_must_match(self):
        for key, value in (('AEGIS_AUTO_LOCAL_VM', 'other'),
                           ('AEGIS_EXPECTED_SOURCE_SHA', 'd' * 40),
                           ('AEGIS_AUTO_LOCAL_NONCE', 'e' * 32)):
            original = self.env[key]
            self.env[key] = value
            with self.subTest(key=key):
                self.check_refused()
            del self.env[key]
            with self.subTest(key=key, missing=True):
                self.check_refused()
            self.env[key] = original

    def test_deadline_expired_or_beyond_two_hours_refused(self):
        for now in (2000000000, 2000000001, 2000000000 - 7201):
            self.now = now
            with self.subTest(now=now):
                self.check_refused()
        self.now = 2000000000 - 7200
        self.check()

    def test_other_boot_refused(self):
        with mock.patch.object(KvmFakePath, 'boot', '00000000-0000-0000-0000-000000000009\n'):
            self.check_refused()

    def test_untrusted_attestation_ownership_or_mode_refused(self):
        for attribute, value in (('owner', 1000), ('file_mode', stat.S_IFREG | 0o664),
                                 ('dir_mode', stat.S_IFDIR | 0o777),
                                 ('file_mode', stat.S_IFLNK | 0o777)):
            with self.subTest(attribute=attribute), \
                 mock.patch.object(KvmFakePath, attribute, value):
                self.check_refused()

    def test_guest_architecture_must_be_x86_64(self):
        self.machine = 'aarch64'
        self.check_refused()
        self.machine = 'x86_64'
        self.record = dict(VALID, guest_arch='aarch64')
        self.signature = self.fresh_signature(self.record)
        self.check_refused()

    def test_missing_verifier_refused(self):
        with mock.patch.object(sys.modules[__name__], 'OPENSSL', '/nonexistent/openssl'):
            with self.assertRaisesRegex(RuntimeError, 'kvm_disposable_signature_verifier_missing'):
                self.check()

    def test_missing_attestation_refused(self):
        def missing(_path, _limit):
            raise FileNotFoundError(errno.ENOENT, 'absent')
        with mock.patch.dict(os.environ, self.env, clear=True), \
             mock.patch.object(controller, 'LINUX_KVM_ATTESTATION_PATH',
                               KvmFakePath('attestation.json')), \
             mock.patch.object(controller, 'regular', missing), \
             mock.patch.object(controller.sys, 'platform', 'linux'), \
             self.assertRaisesRegex(RuntimeError, 'kvm_disposable_attestation_missing'):
            controller.disposable_boundary()

    def test_lima_signature_cannot_admit_kvm_and_kvm_cannot_admit_lima(self):
        self.raw = canonical(LIMA_RECORD)
        self.signature = LIMA_SIGNATURE
        with self.assertRaisesRegex(RuntimeError, 'kvm_disposable_signature_refused'):
            self.check()
        # The KVM-signed VALID record under the Lima marker meets the Mac key.
        lima_env = {'AEGIS_AUTO_DISPOSABLE_CI': 'lima-local-disposable',
                    'AEGIS_AUTO_LOCAL_VM': VALID['vm'],
                    'AEGIS_EXPECTED_SOURCE_SHA': VALID['source_sha'],
                    'AEGIS_AUTO_LOCAL_NONCE': VALID['nonce']}

        def regular(path, _limit):
            return SIGNATURE if path.name.endswith('.sig') else canonical(VALID)

        class LimaPath(KvmFakePath):
            @property
            def parent(self):
                return KvmFakePath('aegis-auto-kvm')
        with mock.patch.dict(os.environ, lima_env, clear=True), \
             mock.patch.object(controller, 'LOCAL_ATTESTATION_PATH', LimaPath('attestation.json')), \
             mock.patch.object(controller, 'LOCAL_BOOT_ID_PATH', KvmFakePath('boot_id')), \
             mock.patch.object(controller, 'LOCAL_OPENSSL', OPENSSL), \
             mock.patch.object(controller, 'regular', regular), \
             mock.patch.object(controller.time, 'time', return_value=self.now), \
             mock.patch.object(controller.sys, 'platform', 'linux'), \
             self.assertRaisesRegex(RuntimeError, 'local_disposable_signature_refused'):
            controller.disposable_boundary()

    def test_kvm_marker_off_linux_and_unknown_markers_refused(self):
        with self.assertRaisesRegex(RuntimeError, 'disposable_ci_boundary_missing'):
            self.check(platform='darwin')
        self.env['AEGIS_AUTO_DISPOSABLE_CI'] = 'linux-local-kvm-x'
        with self.assertRaisesRegex(RuntimeError, 'disposable_ci_boundary_missing'):
            self.check()

    def test_hosted_path_unchanged(self):
        self.env = {'AEGIS_AUTO_DISPOSABLE_CI': 'github-hosted'}
        with mock.patch.object(controller, 'linux_kvm_boundary') as kvm:
            self.check()
        kvm.assert_not_called()


class PinAgreementTests(unittest.TestCase):
    def test_helper_controller_and_hosted_pins_agree(self):
        hosted = (ROOT / 'scripts/qa/auto-native/run-hosted-guest-r10.py').read_text()
        self.assertIn('IMAGE_SHA256 = "' + helper.IMAGE_SHA256 + '"', hosted)
        self.assertEqual(helper.PUBLIC_KEY, controller.LINUX_KVM_ATTESTATION_PUBLIC_KEY)
        self.assertEqual(helper.EXACT_VM, controller.LINUX_KVM_VM)
        self.assertEqual(str(helper.EXACT_VM_DIRECTORY), controller.LINUX_KVM_VM_DIRECTORY)
        self.assertEqual(helper.IMAGE_SHA256, controller.LINUX_KVM_IMAGE_SHA256)
        self.assertEqual(helper.ATTESTATION_FIELDS, controller.LINUX_KVM_ATTESTATION_FIELDS)
        self.assertEqual(helper.ATTESTATION, controller.LINUX_KVM_ATTESTATION_PATH)
        self.assertNotEqual(helper.PUBLIC_KEY, controller.LOCAL_ATTESTATION_PUBLIC_KEY)
        self.assertNotIn(Path('/tmp'), helper.KEY.parents)
        self.assertNotIn(ROOT, helper.KEY.parents)
        self.assertEqual(helper.EXACT_VM_DIRECTORY.parent, helper.EXACT_BASE)
        self.assertLess(len(str(helper.EXACT_VM_DIRECTORY / 'qmp.sock')), 100)

    def test_helper_attestation_is_admitted_by_the_controller(self):
        with home_scratch() as scratch:
            key, public = test_key(scratch)
            identity = {'vm_directory': DIRECTORY, 'disk_path': DIRECTORY + '/disk.qcow2',
                        'disk_dev': 9, 'disk_ino': 10, 'vm_config_sha256': '3' * 64}
            armed = {'stop_unit': STOP_UNIT, 'qemu_unit': QEMU_UNIT}
            start = {'invocation_id': '4' * 32, 'main_pid': 99, 'qmp_dev': 5, 'qmp_ino': 6}
            with mock.patch.object(helper, 'host_boot_id',
                                   return_value='00000000-0000-0000-0000-0000000000bb'):
                record = helper.attestation_record(
                    source_sha='a' * 40, boot_id=VALID['boot_id'], nonce='b' * 32,
                    deadline=2000000000, readiness_sha='c' * 64, armed=armed, start=start,
                    config={'ssh_host_key_sha256': '2' * 64}, identity=identity)
            self.assertEqual(set(record), controller.LINUX_KVM_ATTESTATION_FIELDS)
            with mock.patch.object(helper, 'KEY', key), \
                 mock.patch.object(helper, 'PUBLIC_KEY', public), \
                 mock.patch.object(helper, 'OPENSSL', OPENSSL):
                signature = helper.sign(canonical(record))
            case = KvmBoundaryTests('test_pinned_host_signature_and_identity_pass')
            case.setUp()
            case.record, case.signature = record, signature
            with mock.patch.object(controller, 'LINUX_KVM_ATTESTATION_PUBLIC_KEY', public):
                case.check()
                for field, value in (('qemu_main_pid', 1), ('qmp_ino', 0),
                                     ('qemu_unit', 'aegis-kvm-qemu-x.service'),
                                     ('host_boot_id', 'other')):
                    case.record = dict(record, **{field: value})
                    with mock.patch.object(helper, 'KEY', key), \
                         mock.patch.object(helper, 'PUBLIC_KEY', public), \
                         mock.patch.object(helper, 'OPENSSL', OPENSSL):
                        case.signature = helper.sign(canonical(case.record))
                    with self.subTest(field=field), self.assertRaisesRegex(
                            RuntimeError, 'kvm_disposable_attestation_refused'):
                        case.check()


class FixtureMixin:
    def make_out(self, scratch):
        base = Path(scratch).resolve()
        out = base / 'run-r24'
        out.mkdir(mode=0o700)
        directory = base / 'vm-r24'
        directory.mkdir(mode=0o700)
        return base, out, directory

    def disk(self, directory):
        return {'vm_directory': str(directory), 'vm_config_sha256': 'c' * 64,
                'disk_path': str(directory / 'disk.qcow2'), 'disk_dev': 1, 'disk_ino': 2,
                'base_image_path': str(directory / 'base.img'), 'base_image_dev': 1,
                'base_image_ino': 3, 'base_image_ctime_ns': 4, 'base_image_size': 5,
                'image_sha256': helper.IMAGE_SHA256}


class HostIdentityTests(unittest.TestCase, FixtureMixin):
    def test_exact_vm_name_required(self):
        with self.assertRaisesRegex(RuntimeError, 'explicit_kvm_vm_name_required'):
            helper.vm_paths('aegis-b03-kvm39-20261107-r23z')

    def test_private_base_never_under_tmp(self):
        with mock.patch.object(helper, 'EXACT_BASE', Path('/tmp/aegis-kvm-base')), \
             self.assertRaisesRegex(RuntimeError, 'exact_private_base_required'):
            helper.require_base()

    def test_run_directory_is_a_private_child_of_the_base(self):
        with home_scratch() as scratch:
            base, out, _ = self.make_out(scratch)
            with mock.patch.object(helper, 'EXACT_BASE', base):
                self.assertEqual(helper.run_dir(str(out)), out)
                out.chmod(0o755)
                with self.assertRaisesRegex(RuntimeError, 'private_run_directory_required'):
                    helper.run_dir(str(out))
                with self.assertRaisesRegex(RuntimeError, 'private_run_directory_required'):
                    helper.run_dir(str(base / 'vm-r24'))

    def config(self, directory, **changes):
        value = {'schema': helper.CONFIG_SCHEMA, 'vm': helper.EXACT_VM,
                 'vm_directory': str(directory), 'image_sha256': helper.IMAGE_SHA256,
                 'guest_arch': 'x86_64', 'guest_user': QA_GUEST_USER,
                 'guest_home': QA_GUEST_HOME, 'smp': 4, 'memory_mib': 4096,
                 'disk_gib': 30, 'ssh_port': 47311, 'qemu_system': '/k/bin/qemu-system-x86_64',
                 'qemu_img': '/k/bin/qemu-img', 'firmware_dir': '/k/firmware',
                 'ovmf_code': '/k/firmware/OVMF_CODE_4M.fd', 'lib_dir': '/k/lib',
                 'module_dir': '/k/modules', 'toolkit_manifest_sha256': '7' * 64,
                 'ssh_host_key_sha256': '8' * 64, 'ssh_address': '127.0.0.2',
                 'resolv_conf_sha256': sha(helper.GUEST_RESOLV_CONF)}
        value['qemu_argv'] = helper.qemu_argv(value)
        value.update(changes)
        return value

    def test_vm_config_must_reproduce_the_exact_qemu_argv(self):
        with home_scratch() as scratch:
            _base, _out, directory = self.make_out(scratch)
            config = directory / 'vm.json'
            with mock.patch.object(helper, 'EXACT_VM_DIRECTORY', directory):
                config.write_bytes(canonical(self.config(directory)))
                self.assertEqual(helper.load_config(helper.EXACT_VM)[0]['ssh_port'], 47311)
                bridged = self.config(directory)
                bridged['qemu_argv'] = [*bridged['qemu_argv'], '-netdev', 'bridge,id=n1']
                for bad in (bridged, self.config(directory, ssh_port=22),
                            self.config(directory, memory_mib=8192),
                            self.config(directory, guest_home='/home/ubuntu'),
                            self.config(directory, ssh_address='127.0.0.1'),
                            self.config(directory, resolv_conf_sha256='0' * 64)):
                    config.unlink()
                    config.write_bytes(canonical(bad))
                    with self.assertRaisesRegex(RuntimeError, 'exact_kvm_vm_config_required'):
                        helper.load_config(helper.EXACT_VM)
                config.unlink()
                config.write_bytes(json.dumps(self.config(directory)).encode())
                with self.assertRaisesRegex(RuntimeError, 'exact_kvm_vm_config_required'):
                    helper.load_config(helper.EXACT_VM)

    def test_qemu_argv_is_user_mode_loopback_only_kvm(self):
        argv = helper.qemu_argv(self.config(Path(DIRECTORY)))
        joined = ' '.join(argv)
        # The hostfwd listens on the dedicated loopback address the QEMU unit
        # may use; 127.0.0.1 (where host loopback-only services live) is denied.
        self.assertIn('user,id=n0,hostfwd=tcp:127.0.0.2:47311-:22', argv)
        self.assertNotIn('127.0.0.1', joined)
        self.assertIn('q35,accel=kvm', argv)
        self.assertEqual((argv[argv.index('-smp') + 1], argv[argv.index('-m') + 1]),
                         ('4', '4096'))
        self.assertNotIn('bridge', joined)
        self.assertNotIn('tap', joined.replace('-nodefaults', ''))

    def test_disk_identity_requires_private_single_link_and_readonly_base(self):
        with home_scratch() as scratch:
            _base, _out, directory = self.make_out(scratch)
            (directory / 'vm.json').write_text('{}')
            disk, base = directory / 'disk.qcow2', directory / 'base.img'
            disk.write_bytes(b'q')
            disk.chmod(0o600)
            base.write_bytes(b'b')
            base.chmod(0o400)
            config = {'vm_directory': str(directory)}
            identity = helper.host_disk_identity(config)
            self.assertEqual(identity['disk_ino'], disk.stat().st_ino)
            base.chmod(0o600)
            with self.assertRaisesRegex(RuntimeError, 'kvm_disk_identity_refused'):
                helper.host_disk_identity(config)
            base.chmod(0o400)
            os.link(disk, directory / 'alias.qcow2')
            with self.assertRaisesRegex(RuntimeError, 'kvm_disk_identity_refused'):
                helper.host_disk_identity(config)
            (directory / 'alias.qcow2').unlink()
            disk.unlink()
            disk.symlink_to(base)
            with self.assertRaisesRegex(RuntimeError, 'kvm_disk_identity_refused'):
                helper.host_disk_identity(config)

    def test_stopped_requires_lock_free_image_no_holder_and_no_qmp(self):
        config = {'vm_directory': DIRECTORY}
        good = {'format': 'qcow2', 'virtual-size': 30 << 30,
                'backing-filename': DIRECTORY + '/base.img', 'backing-filename-format': 'qcow2'}
        cases = ((None, [], False), (good, [123], False), (good, [], True))
        for info, holders, alive in cases:
            with self.subTest(info=info is not None, holders=holders, alive=alive), \
                 mock.patch.object(helper, 'image_info', return_value=info), \
                 mock.patch.object(helper, 'disk_holders', return_value=holders), \
                 mock.patch.object(helper, 'qmp_alive', return_value=alive), \
                 self.assertRaisesRegex(RuntimeError, 'stopped_disposable_vm_required'):
                helper.require_stopped(config)
        with mock.patch.object(helper, 'image_info',
                               return_value=dict(good, **{'backing-filename': '/other.img'})), \
             mock.patch.object(helper, 'disk_holders', return_value=[]), \
             mock.patch.object(helper, 'qmp_alive', return_value=False), \
             self.assertRaisesRegex(RuntimeError, 'kvm_disk_backing_identity_refused'):
            helper.require_stopped(config)
        with mock.patch.object(helper, 'image_info', return_value=good), \
             mock.patch.object(helper, 'disk_holders', return_value=[]), \
             mock.patch.object(helper, 'qmp_alive', return_value=False):
            helper.require_stopped(config)

    def test_unit_observation_requires_running_own_exact_program(self):
        program = ['/usr/bin/python3', '-I', 'actor.py']
        good = {'Id': STOP_UNIT, 'ActiveState': 'active', 'SubState': 'running',
                'MainPID': '321', 'UID': str(os.getuid())}
        for show, cmdline in ((good, program), (dict(good, ActiveState='failed'), program),
                              (dict(good, UID=str(os.getuid() + 1)), program),
                              (good, program + ['x']),
                              (dict(good, MainPID='0'), program)):
            with mock.patch.object(helper, 'systemctl_show', return_value=show), \
                 mock.patch.object(helper, 'proc_cmdline', return_value=cmdline), \
                 mock.patch.object(helper.time, 'sleep'):
                if show is good and cmdline is program:
                    self.assertEqual(helper.observe_unit(STOP_UNIT, program)[1], 321)
                else:
                    with self.assertRaisesRegex(RuntimeError, 'exact_running_unit_required'):
                        helper.observe_unit(STOP_UNIT, program)

    def test_signing_key_custody(self):
        with home_scratch() as scratch:
            key, public = test_key(scratch)
            with mock.patch.object(helper, 'OPENSSL', OPENSSL):
                with mock.patch.object(helper, 'KEY', key), \
                     mock.patch.object(helper, 'PUBLIC_KEY', public):
                    signature = helper.sign(b'payload\n')
                    helper.verify_host_signature(b'payload\n', signature, 'x_refused')
                    with self.assertRaisesRegex(RuntimeError, 'x_refused'):
                        helper.verify_host_signature(b'payload!\n', signature, 'x_refused')
                with mock.patch.object(helper, 'KEY', key):
                    with self.assertRaisesRegex(RuntimeError, 'pinned_host_signing_key_required'):
                        helper.sign(b'payload\n')
                with mock.patch.object(helper, 'KEY', Path('/tmp/attest/attestation.key')), \
                     self.assertRaisesRegex(RuntimeError, 'private_host_signing_key_required'):
                    helper.sign(b'payload\n')
                with mock.patch.object(helper, 'KEY', ROOT / 'attest/attestation.key'), \
                     self.assertRaisesRegex(RuntimeError, 'private_host_signing_key_required'):
                    helper.sign(b'payload\n')
                key.chmod(0o640)
                with mock.patch.object(helper, 'KEY', key), \
                     mock.patch.object(helper, 'PUBLIC_KEY', public), \
                     self.assertRaisesRegex(RuntimeError, 'private_host_signing_key_required'):
                    helper.sign(b'payload\n')
                key.chmod(0o400)
                key.parent.chmod(0o750)
                with mock.patch.object(helper, 'KEY', key), \
                     mock.patch.object(helper, 'PUBLIC_KEY', public), \
                     self.assertRaisesRegex(RuntimeError, 'private_host_signing_key_required'):
                    helper.sign(b'payload\n')
                key.parent.chmod(0o700)
                alias = key.parent / 'alias.key'
                alias.symlink_to(key)
                with mock.patch.object(helper, 'KEY', alias), \
                     mock.patch.object(helper, 'PUBLIC_KEY', public), \
                     self.assertRaisesRegex(RuntimeError, 'private_host_signing_key_required'):
                    helper.sign(b'payload\n')


class HostGateTests(unittest.TestCase, FixtureMixin):
    def preflight(self, out, directory, **changes):
        record = {'schema': helper.PREFLIGHT_SCHEMA, 'vm': helper.EXACT_VM,
                  'source_sha': 'a' * 40, 'observed_status': 'Stopped', 'observed_epoch': 90,
                  'helper_sha256': sha(helper_path.read_bytes()), **self.disk(directory)}
        record.update(changes)
        raw = (json.dumps(record, sort_keys=True) + '\n').encode()
        (out / 'preflight.json').write_bytes(raw)
        return raw

    def test_preflight_refuses_running_vm_before_reading_source(self):
        args = types.SimpleNamespace(vm=helper.EXACT_VM, source_sha='a' * 40,
                                     source_root=str(ROOT), run_dir='/x')
        with mock.patch.object(helper.sys, 'platform', 'linux'), \
             mock.patch.object(helper.os, 'geteuid', return_value=1000), \
             mock.patch.object(helper, 'run_dir', return_value=Path('/x')), \
             mock.patch.object(helper, 'load_config', return_value=({}, 'c' * 64)), \
             mock.patch.object(helper, 'require_never_started'), \
             mock.patch.object(helper, 'require_seed_and_resolver'), \
             mock.patch.object(helper, 'stopped_state', return_value=(False, True)), \
             mock.patch.object(helper, 'source_identity') as source, \
             self.assertRaisesRegex(RuntimeError, 'stopped_disposable_vm_required'):
            helper.host_preflight(args)
        source.assert_not_called()

    def test_host_modes_refuse_root_and_non_linux(self):
        for platform, euid in (('darwin', 1000), ('linux', 0)):
            with mock.patch.object(helper.sys, 'platform', platform), \
                 mock.patch.object(helper.os, 'geteuid', return_value=euid), \
                 self.assertRaisesRegex(RuntimeError, 'unprivileged_linux_host_required'):
                helper.host_preflight(types.SimpleNamespace(source_sha='a' * 40))

    def test_preflight_refuses_low_space_changed_toolkit_and_image(self):
        config = {'toolkit_manifest_sha256': '7' * 64, 'qemu_system': '/q', 'ovmf_code': '/o',
                  'qemu_system_sha256': 'q', 'ovmf_code_sha256': 'o', 'seed_sha256': 's',
                  'vm_directory': '/d'}
        identity = self.disk(Path('/d'))
        sums = {'/q': 'q', '/o': 'o', '/d/seed.img': 's', identity['base_image_path']:
                helper.IMAGE_SHA256}
        args = types.SimpleNamespace(vm=helper.EXACT_VM, source_sha='a' * 40,
                                     source_root=str(ROOT), run_dir='/x')
        cases = (('toolkit', 'admitted_kvm_toolkit_changed'),
                 ('image', 'pinned_guest_image_required'),
                 ('space', 'host_free_space_below_preflight_floor'))
        for case, reason in cases:
            observed = dict(sums)
            manifest = '7' * 64
            if case == 'toolkit':
                manifest = '6' * 64
            if case == 'image':
                observed[identity['base_image_path']] = '0' * 64
            free = (30 << 30) - 1 if case == 'space' else (30 << 30)
            with self.subTest(case=case), \
                 mock.patch.object(helper.sys, 'platform', 'linux'), \
                 mock.patch.object(helper.os, 'geteuid', return_value=1000), \
                 mock.patch.object(helper, 'run_dir', return_value=Path('/x')), \
                 mock.patch.object(helper, 'load_config', return_value=(config, 'c' * 64)), \
                 mock.patch.object(helper, 'require_never_started'), \
                 mock.patch.object(helper, 'require_seed_and_resolver'), \
                 mock.patch.object(helper, 'require_stopped'), \
                 mock.patch.object(helper, 'source_identity'), \
                 mock.patch.object(helper, 'toolkit', return_value=({}, manifest)), \
                 mock.patch.object(helper, 'file_sha', side_effect=lambda p: observed[str(p)]), \
                 mock.patch.object(helper, 'host_disk_identity', return_value=identity), \
                 mock.patch.object(helper, 'host_free', return_value=free), \
                 mock.patch.object(helper, 'write_once') as written, \
                 self.assertRaisesRegex(RuntimeError, reason):
                helper.host_preflight(args)
            written.assert_not_called()
        # The 20 GiB Stop floor plus the 10 GiB growth budget is enough.
        with mock.patch.object(helper.sys, 'platform', 'linux'), \
             mock.patch.object(helper.os, 'geteuid', return_value=1000), \
             mock.patch.object(helper, 'run_dir', return_value=Path('/x')), \
             mock.patch.object(helper, 'load_config', return_value=(config, 'c' * 64)), \
             mock.patch.object(helper, 'require_never_started'), \
             mock.patch.object(helper, 'require_seed_and_resolver'), \
             mock.patch.object(helper, 'require_stopped'), \
             mock.patch.object(helper, 'source_identity'), \
             mock.patch.object(helper, 'toolkit', return_value=({}, '7' * 64)), \
             mock.patch.object(helper, 'file_sha', side_effect=lambda p: sums[str(p)]), \
             mock.patch.object(helper, 'host_disk_identity', return_value=identity), \
             mock.patch.object(helper, 'host_free', return_value=30 << 30), \
             mock.patch.object(helper, 'host_boot_id', return_value=VALID['host_boot_id']), \
             mock.patch.object(helper, 'write_once') as written, \
             mock.patch('builtins.print'):
            helper.host_preflight(args)
        self.assertEqual(written.call_args.args[1]['free_bytes'], 30 << 30)

    def test_watchdog_deadline_bounds_and_stopped_same_preflight(self):
        with home_scratch() as scratch:
            base, out, directory = self.make_out(scratch)
            self.preflight(out, directory)
            config = {'vm_directory': str(directory)}
            common = (mock.patch.object(helper.sys, 'platform', 'linux'),
                      mock.patch.object(helper.os, 'geteuid', return_value=1000),
                      mock.patch.object(helper, 'EXACT_BASE', base),
                      mock.patch.object(helper, 'load_config', return_value=(config, 'c' * 64)),
                      mock.patch.object(helper, 'require_never_started'),
                      mock.patch.object(helper, 'require_seed_and_resolver'),
                      mock.patch.object(helper.time, 'time', return_value=1000),
                      mock.patch.object(helper, 'transient_unit'))
            self.addCleanup(mock.patch.stopall)
            for patcher in common:
                patcher.start()
            for deadline in (1000, 999, 1000 + 7201):
                with self.subTest(deadline=deadline), \
                     mock.patch.object(helper, 'require_stopped'), \
                     self.assertRaisesRegex(RuntimeError, 'bounded_host_deadline_required'):
                    helper.arm_watchdog(types.SimpleNamespace(
                        vm=helper.EXACT_VM, run_dir=str(out), deadline=deadline))
            with mock.patch.object(helper, 'stopped_state', return_value=(False, True)), \
                 self.assertRaisesRegex(RuntimeError, 'arm_before_vm_start_required'):
                helper.arm_watchdog(types.SimpleNamespace(
                    vm=helper.EXACT_VM, run_dir=str(out), deadline=4000))
            changed = dict(self.disk(directory), disk_ino=99)
            with mock.patch.object(helper, 'require_stopped'), \
                 mock.patch.object(helper, 'host_disk_identity', return_value=changed), \
                 self.assertRaisesRegex(RuntimeError, 'same_stopped_preflight_required'):
                helper.arm_watchdog(types.SimpleNamespace(
                    vm=helper.EXACT_VM, run_dir=str(out), deadline=4000))
            (out / 'preflight.json').unlink()
            self.preflight(out, directory, helper_sha256='0' * 64)
            with mock.patch.object(helper, 'require_stopped'), \
                 mock.patch.object(helper, 'host_disk_identity', return_value=self.disk(directory)), \
                 self.assertRaisesRegex(RuntimeError, 'same_stopped_preflight_required'):
                helper.arm_watchdog(types.SimpleNamespace(
                    vm=helper.EXACT_VM, run_dir=str(out), deadline=4000))
            self.assertFalse((out / 'watchdog.json').exists())

    def armed(self, out, preflight_raw, deadline):
        program = helper.actor_program(out, sha(preflight_raw), STOP_UNIT, QEMU_UNIT, deadline)
        (out / 'watchdog.actor.py').write_bytes(helper_path.read_bytes())
        record = {'schema': helper.WATCHDOG_SCHEMA, 'vm': helper.EXACT_VM,
                  'deadline_epoch': deadline, 'stop_unit': STOP_UNIT, 'qemu_unit': QEMU_UNIT,
                  'actor_sha256': sha(helper_path.read_bytes()), 'actor_program': program,
                  'stop_unit_runtime_max_sec': deadline + 900,
                  'preflight_sha256': sha(preflight_raw)}
        raw = (json.dumps(record, sort_keys=True) + '\n').encode()
        (out / 'watchdog.json').write_bytes(raw)
        return raw, record

    def test_start_requires_running_actor_and_deadline_margin(self):
        with home_scratch() as scratch:
            base, out, directory = self.make_out(scratch)
            raw = self.preflight(out, directory)
            self.armed(out, raw, 1000 + 899)
            config = {'vm_directory': str(directory)}
            with mock.patch.object(helper.sys, 'platform', 'linux'), \
                 mock.patch.object(helper.os, 'geteuid', return_value=1000), \
                 mock.patch.object(helper, 'EXACT_BASE', base), \
                 mock.patch.object(helper, 'load_config', return_value=(config, 'c' * 64)), \
                 mock.patch.object(helper, 'require_never_started'), \
                 mock.patch.object(helper, 'require_seed_and_resolver'), \
                 mock.patch.object(helper, 'require_stopped'), \
                 mock.patch.object(helper, 'host_disk_identity', return_value=self.disk(directory)), \
                 mock.patch.object(helper.time, 'time', return_value=1000), \
                 mock.patch.object(helper, 'require_actor_properties'), \
                 mock.patch.object(helper, 'transient_unit') as unit:
                with mock.patch.object(helper, 'observe_unit',
                                       side_effect=RuntimeError('exact_running_unit_required')), \
                     self.assertRaisesRegex(RuntimeError, 'exact_running_unit_required'):
                    helper.start_vm(types.SimpleNamespace(vm=helper.EXACT_VM, run_dir=str(out)))
                with mock.patch.object(helper, 'observe_unit', return_value=({}, 5)), \
                     self.assertRaisesRegex(RuntimeError, 'deadline_margin_before_start_required'):
                    helper.start_vm(types.SimpleNamespace(vm=helper.EXACT_VM, run_dir=str(out)))
                unit.assert_not_called()

    def test_start_requires_host_memory_headroom(self):
        with home_scratch() as scratch:
            base, out, directory = self.make_out(scratch)
            raw = self.preflight(out, directory)
            (out / 'watchdog.actor.py').unlink(missing_ok=True)
            self.armed(out, raw, 1000 + 3600)
            config = {'vm_directory': str(directory), 'qemu_system': '/q', 'ovmf_code': '/o',
                      'qemu_system_sha256': 'q', 'ovmf_code_sha256': 'o'}
            with mock.patch.object(helper.sys, 'platform', 'linux'), \
                 mock.patch.object(helper.os, 'geteuid', return_value=1000), \
                 mock.patch.object(helper, 'EXACT_BASE', base), \
                 mock.patch.object(helper, 'load_config', return_value=(config, 'c' * 64)), \
                 mock.patch.object(helper, 'require_never_started'), \
                 mock.patch.object(helper, 'require_seed_and_resolver'), \
                 mock.patch.object(helper, 'require_stopped'), \
                 mock.patch.object(helper, 'host_disk_identity', return_value=self.disk(directory)), \
                 mock.patch.object(helper.time, 'time', return_value=1000), \
                 mock.patch.object(helper, 'observe_unit', return_value=({}, 5)), \
                 mock.patch.object(helper, 'require_actor_properties'), \
                 mock.patch.object(helper, 'host_memory_available',
                                   return_value=helper.MEMORY_HEADROOM - 1), \
                 mock.patch.object(helper, 'transient_unit') as unit, \
                 self.assertRaisesRegex(RuntimeError, 'host_memory_headroom_required'):
                helper.start_vm(types.SimpleNamespace(vm=helper.EXACT_VM, run_dir=str(out)))
            unit.assert_not_called()

    def running_fixture(self, out, directory, preflight_raw, watchdog_raw, armed):
        start = {'schema': helper.START_SCHEMA, 'vm': helper.EXACT_VM, 'qemu_unit': QEMU_UNIT,
                 'invocation_id': '9' * 32, 'main_pid': 4242, 'qmp_dev': 1, 'qmp_ino': 2,
                 'preflight_sha256': sha(preflight_raw), 'watchdog_sha256': sha(watchdog_raw),
                 'deadline_epoch': armed['deadline_epoch'], 'disk_identity': self.disk(directory),
                 'runtime_max_sec': 4300}
        (out / 'start.json').write_bytes((json.dumps(start, sort_keys=True) + '\n').encode())
        return start

    def test_running_guest_refuses_restart_qmp_change_and_paused_guest(self):
        with home_scratch() as scratch:
            _base, out, directory = self.make_out(scratch)
            raw = self.preflight(out, directory)
            watchdog_raw, armed = self.armed(out, raw, 5000)
            self.running_fixture(out, directory, raw, watchdog_raw, armed)
            config = {'vm_directory': str(directory), 'qemu_argv': ['qemu']}
            qmp = mock.Mock(return_value={'running': True, 'status': 'running'})
            cases = (({'InvocationID': '9' * 32}, 4242, True, None),
                     ({'InvocationID': '8' * 32}, 4242, True, 'kvm_guest_restarted_or_replaced'),
                     ({'InvocationID': '9' * 32}, 4243, True, 'kvm_guest_restarted_or_replaced'),
                     ({'InvocationID': '9' * 32}, 4242, False, 'host_qmp_identity_changed'))
            for show, pid, same_socket, reason in cases:
                with self.subTest(reason=reason), \
                     mock.patch.object(helper, 'require_qemu_properties'), \
                     mock.patch.object(helper, 'observe_unit', return_value=(show, pid)), \
                     mock.patch.object(helper, 'qmp_identity',
                                       return_value=Path('/q') if same_socket else None), \
                     mock.patch.object(helper, 'qmp', qmp), \
                     mock.patch.object(helper, 'host_disk_identity', return_value=self.disk(directory)):
                    if reason is None:
                        helper.require_running(out, config, raw, watchdog_raw, armed)
                    else:
                        with self.assertRaisesRegex(RuntimeError, reason):
                            helper.require_running(out, config, raw, watchdog_raw, armed)
            qmp.return_value = {'running': False, 'status': 'paused'}
            with mock.patch.object(helper, 'observe_unit', return_value=({'InvocationID': '9' * 32}, 4242)), \
                 mock.patch.object(helper, 'require_qemu_properties'), \
                 mock.patch.object(helper, 'qmp_identity', return_value=Path('/q')), \
                 mock.patch.object(helper, 'qmp', qmp), \
                 self.assertRaisesRegex(RuntimeError, 'kvm_guest_qmp_not_running'):
                helper.require_running(out, config, raw, watchdog_raw, armed)

    def test_qmp_identity_requires_the_started_socket(self):
        with home_scratch() as scratch:
            path = Path(scratch) / 'q.sock'
            server = socket.socket(socket.AF_UNIX)
            try:
                server.bind(str(path))
                info = path.lstat()
                config = {'vm_directory': scratch}
                self.assertEqual(helper.qmp_identity(config, {'qmp_dev': info.st_dev,
                                                              'qmp_ino': info.st_ino}), None)
                os.rename(path, Path(scratch) / 'qmp.sock')
                self.assertIsNotNone(helper.qmp_identity(config, {'qmp_dev': info.st_dev,
                                                                  'qmp_ino': info.st_ino}))
                self.assertIsNone(helper.qmp_identity(config, {'qmp_dev': info.st_dev,
                                                               'qmp_ino': info.st_ino + 1}))
            finally:
                server.close()


class FakeGuest:
    def __init__(self, lines, corrupt=False):
        self.lines, self.corrupt, self.files, self.calls = lines, corrupt, {}, []

    def __call__(self, _config, remote, *, input_bytes=None, timeout=25):
        self.calls.append(remote)
        if remote.startswith('set -eu'):
            return ('\n'.join(self.lines) + '\n').encode()
        for suffix in ('json', 'sig'):
            if 'tee /run/aegis-auto-kvm/attestation.' + suffix in remote:
                self.files[suffix] = input_bytes
                return b''
            if remote == 'cat /run/aegis-auto-kvm/attestation.' + suffix:
                return self.files[suffix] + (b' ' if self.corrupt and suffix == 'json' else b'')
        return b''


class ReadinessTests(unittest.TestCase, FixtureMixin):
    def state(self, out, directory, deadline):
        return {'out': out, 'config': {'ssh_host_key_sha256': '2' * 64},
                'armed': {'stop_unit': STOP_UNIT, 'qemu_unit': QEMU_UNIT,
                          'deadline_epoch': deadline},
                'start': {'invocation_id': '9' * 32, 'main_pid': 4242, 'qmp_dev': 1,
                          'qmp_ino': 2},
                'preflight': {'source_sha': 'a' * 40}, 'preflight_raw': b'p',
                'watchdog_raw': b'w', 'start_raw': b's'}

    STEP = 'scripts/qa/auto-native/initrd-normal-boot-guest-r44.py'

    def third(self, out, attempt='r1', prepare_status='networkless_initrd_reboot_pending',
              attest_status='networkless_boot_component_verified', boot=None, prepared=None,
              step=None, attest=True):
        preparation = {'status': prepare_status, 'phase': 'prepare', 'n': attempt}
        exit_code = 0 if prepare_status == 'networkless_initrd_reboot_pending' else 1
        (out / ('third.prepare.' + attempt + '.json')).write_text(json.dumps(
            {'exit': exit_code, 'step': step or self.STEP, 'receipt': preparation}))
        if attest:
            receipt = {'status': attest_status,
                       'identity': {'boot_id': boot or VALID['boot_id']}}
            (out / ('third.attest.' + attempt + '.json')).write_text(json.dumps(
                {'exit': 0, 'step': step or self.STEP, 'receipt': receipt,
                 'args': {'prepared': preparation if prepared is None else prepared}}))

    def run_readiness(self, guest, *, deadline=5000, guest_root=(QA_GUEST_HOME + '/aegis'),
                      source_sha='a' * 40, third=None, seed=None):
        with home_scratch() as scratch:
            _base, out, directory = self.make_out(scratch)
            (third or self.third)(out)
            args = types.SimpleNamespace(vm=helper.EXACT_VM, run_dir=str(out),
                                         source_sha=source_sha, guest_root=guest_root)
            with mock.patch.object(helper, 'host_state',
                                   return_value=self.state(out, directory, deadline)), \
                 mock.patch.object(helper, 'require_seed_and_resolver', side_effect=seed), \
                 mock.patch.object(helper.time, 'time', return_value=1000), \
                 mock.patch.object(helper, 'fresh_ssh', guest), \
                 mock.patch.object(helper, 'host_disk_identity', return_value=self.disk(directory)), \
                 mock.patch.object(helper, 'host_boot_id',
                                   return_value='00000000-0000-0000-0000-0000000000aa'), \
                 mock.patch.object(helper, 'sign', return_value=b'x' * 64):
                helper.host_readiness(args)
            self.readiness = json.loads((out / 'readiness.json').read_bytes())
            return json.loads((out / 'attestation.json').read_bytes())

    def test_readiness_requires_the_verified_third_boot_in_this_boot(self):
        lines = ['x86_64', VALID['boot_id'], 'a' * 40, 'clean']
        self.run_readiness(FakeGuest(lines))
        self.assertEqual(self.readiness['third_boot']['status'],
                         'networkless_boot_component_verified')
        self.assertEqual(self.readiness['third_boot']['boot_id'], VALID['boot_id'])

        def r9_then_refused_r10(out):
            # r10 sorts before r9 as text; the numerically latest prepare refused.
            self.third(out, 'r9')
            self.third(out, 'r10', prepare_status='refused', attest=False)
        cases = {
            'none': lambda out: None,
            'prepare_only': lambda out: self.third(out, attest=False),
            'prepare_refused': lambda out: self.third(out, prepare_status='refused'),
            'not_verified': lambda out: self.third(out, attest_status='refused'),
            'other_preparation': lambda out: self.third(out, prepared={'status': 'other'}),
            'other_boot': lambda out: self.third(
                out, boot='00000000-0000-0000-0000-000000000009'),
            'unadmitted_step': lambda out: self.third(
                out, step='scripts/qa/auto-native/initrd-normal-boot-guest-r43.py'),
            'numeric_latest': r9_then_refused_r10,
        }
        for name, third in cases.items():
            with self.subTest(case=name), \
                 self.assertRaisesRegex(RuntimeError, 'verified_third_boot_required'):
                self.run_readiness(FakeGuest(lines), third=third)

    def test_readiness_writes_exact_controller_attestation(self):
        guest = FakeGuest(['x86_64', VALID['boot_id'], 'a' * 40, 'clean'])
        attestation = self.run_readiness(guest)
        self.assertEqual(set(attestation), controller.LINUX_KVM_ATTESTATION_FIELDS)
        self.assertEqual(attestation['deadline_epoch'], 5000)
        self.assertEqual(attestation['boot_id'], VALID['boot_id'])
        self.assertEqual(guest.files['sig'], b'x' * 64)

    def test_readiness_refuses_wrong_guest_identity(self):
        for lines in (['aarch64', VALID['boot_id'], 'a' * 40, 'clean'],
                      ['x86_64', 'not-a-boot', 'a' * 40, 'clean'],
                      ['x86_64', VALID['boot_id'], 'b' * 40, 'clean'],
                      ['x86_64', VALID['boot_id'], 'a' * 40]):
            with self.subTest(lines=lines), \
                 self.assertRaisesRegex(RuntimeError, 'fresh_ssh_guest_identity_refused'):
                self.run_readiness(FakeGuest(lines))

    def test_readiness_refuses_late_deadline_other_checkout_and_readback(self):
        lines = ['x86_64', VALID['boot_id'], 'a' * 40, 'clean']
        with self.assertRaisesRegex(RuntimeError, 'independent_stop_watchdog_required'):
            self.run_readiness(FakeGuest(lines), deadline=1300)
        with self.assertRaisesRegex(RuntimeError, 'independent_stop_watchdog_required'):
            self.run_readiness(FakeGuest(lines), deadline=1000 + 7201)
        with self.assertRaisesRegex(RuntimeError, 'explicit_guest_checkout_required'):
            self.run_readiness(FakeGuest(lines), guest_root='/home/ubuntu/aegis')
        with self.assertRaisesRegex(RuntimeError, 'same_stopped_vm_preflight_required'):
            self.run_readiness(FakeGuest(lines), source_sha='b' * 40)
        with self.assertRaisesRegex(RuntimeError, 'guest_attestation_readback_refused'):
            self.run_readiness(FakeGuest(lines, corrupt=True))

    def test_final_permissions_use_one_bounded_passwordless_sudo(self):
        calls = []
        with mock.patch.object(helper, 'fresh_ssh',
                               side_effect=lambda config, remote, **kw: calls.append((remote, kw))):
            helper.finish_guest_attestation_permissions({})
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0][0].startswith("sudo -n sh -c 'chown 0:0 "))
        self.assertEqual(calls[0][1], {'timeout': 60})


class StopActorTests(unittest.TestCase, FixtureMixin):
    def setUp(self):
        self.scratch = home_scratch()
        self.base, self.out, self.directory = self.make_out(self.scratch.name)
        self.addCleanup(self.scratch.cleanup)
        record = {'schema': helper.PREFLIGHT_SCHEMA, 'vm': helper.EXACT_VM, 'observed_epoch': 90,
                  'source_sha': 'a' * 40, 'observed_status': 'Stopped',
                  'helper_sha256': sha(helper_path.read_bytes()), **self.disk(self.directory)}
        self.preflight_raw = (json.dumps(record, sort_keys=True) + '\n').encode()
        (self.out / 'preflight.json').write_bytes(self.preflight_raw)
        self.key, self.public = test_key(self.scratch.name)
        self.clock = [100.0]
        self.state = ['active']
        self.stops = []
        self.free = 100 << 30
        self.identity = self.disk(self.directory)
        self.args = types.SimpleNamespace(run_dir=str(self.out), preflight_sha=sha(self.preflight_raw),
                                          unit=STOP_UNIT, qemu_unit=QEMU_UNIT, deadline=120)

    def patches(self):
        def stop(_config, unit, start):
            self.stops.append((unit, start))
            self.state[0] = 'inactive'
            return 'acpi_powerdown'
        return (mock.patch.object(helper.sys, 'platform', 'linux'),
                mock.patch.object(helper.time, 'time', side_effect=lambda: self.clock[0]),
                mock.patch.object(helper.time, 'sleep',
                                  side_effect=lambda s: self.clock.__setitem__(0, self.clock[0] + s)),
                mock.patch.object(helper, 'load_config', return_value=(
                    {'vm_directory': str(self.directory)}, 'c' * 64)),
                mock.patch.object(helper, 'host_disk_identity', side_effect=lambda c: self.identity),
                mock.patch.object(helper, 'stop_vm', side_effect=stop),
                mock.patch.object(helper, 'stopped_state',
                                  side_effect=lambda c: (self.state[0] == 'inactive', True)),
                mock.patch.object(helper, 'systemctl_show', side_effect=lambda u: {
                    'ActiveState': self.state[0], 'Result': 'success'}),
                mock.patch.object(helper, 'host_free', side_effect=lambda c: self.free),
                mock.patch.object(helper, 'KEY', self.key),
                mock.patch.object(helper, 'PUBLIC_KEY', self.public),
                mock.patch.object(helper, 'OPENSSL', OPENSSL))

    def run_actor(self):
        patches = self.patches()
        for patcher in patches:
            patcher.start()
        try:
            helper.kvm_stop(self.args)
        finally:
            for patcher in reversed(patches):
                patcher.stop()
        return json.loads((self.out / 'stopped.json').read_bytes())

    def test_partial_request_still_stops_at_deadline_and_retains_refusal(self):
        (self.out / 'stop-request.json').write_text('{')
        receipt = self.run_actor()
        self.assertEqual((receipt['trigger'], receipt['stop_request_sha256']), ('deadline', None))
        self.assertEqual(self.state[0], 'inactive')
        self.assertEqual(json.loads((self.out / 'stop-request-refusal.json').read_text())['reason'],
                         'partial_stop_request')
        self.assertGreaterEqual(self.clock[0], 120)

    def request(self, **changes):
        value = {'schema': helper.REQUEST_SCHEMA, 'vm': helper.EXACT_VM, 'stop_unit': STOP_UNIT,
                 'qemu_unit': QEMU_UNIT, 'preflight_sha256': sha(self.preflight_raw),
                 'disk_identity': self.identity, 'deadline_epoch': 120, 'nonce': '0' * 32,
                 'requested_epoch': 100, 'release_acceptance': False}
        value.update(changes)
        with mock.patch.object(helper, 'KEY', self.key), \
             mock.patch.object(helper, 'PUBLIC_KEY', self.public), \
             mock.patch.object(helper, 'OPENSSL', OPENSSL):
            return helper.write_signed(self.out / 'stop-request.json', value)

    def test_signed_request_stops_before_deadline_and_binds_the_request(self):
        raw = self.request()
        receipt = self.run_actor()
        self.assertEqual(receipt['trigger'], 'signed_request')
        self.assertEqual(receipt['stop_request_sha256'], sha(raw))
        self.assertLess(self.clock[0], 120)
        self.assertEqual(self.stops[0][0], QEMU_UNIT)

    def test_request_for_other_preflight_or_unit_is_refused_then_deadline_stops(self):
        for changes in ({'preflight_sha256': '0' * 64}, {'stop_unit': 'aegis-kvm-stop-' + '3' * 32},
                        {'deadline_epoch': 121}, {'disk_identity': dict(self.identity, disk_ino=7)}):
            for name in ('stop-request.json', 'stop-request.sig', 'stop-request-refusal.json',
                         'stopped.json', 'stopped.sig'):
                (self.out / name).unlink(missing_ok=True)
            self.clock[0], self.state[0] = 100.0, 'active'
            self.request(**changes)
            with self.subTest(changes=list(changes)):
                receipt = self.run_actor()
                self.assertEqual(receipt['trigger'], 'deadline')
                self.assertEqual(json.loads((self.out / 'stop-request-refusal.json').read_text())
                                 ['reason'], 'invalid_signed_stop_request')

    def test_request_signed_by_another_key_is_refused(self):
        other = Path(self.scratch.name) / 'other'
        other.mkdir(mode=0o700)
        other_key, other_public = test_key(other)
        value = {'schema': helper.REQUEST_SCHEMA}
        with mock.patch.object(helper, 'KEY', other_key), \
             mock.patch.object(helper, 'PUBLIC_KEY', other_public), \
             mock.patch.object(helper, 'OPENSSL', OPENSSL):
            helper.write_signed(self.out / 'stop-request.json', value)
        receipt = self.run_actor()
        self.assertEqual(receipt['trigger'], 'deadline')

    def test_host_floor_triggers_an_early_stop(self):
        self.free = 19 << 30
        receipt = self.run_actor()
        self.assertEqual(receipt['trigger'], 'host_floor')
        self.assertLess(self.clock[0], 120)

    def test_changed_disk_after_stop_writes_no_receipt(self):
        def changing(_config):
            return self.identity if self.state[0] == 'active' else dict(self.identity, disk_ino=55)
        patches = self.patches()
        for patcher in patches:
            patcher.start()
        try:
            with mock.patch.object(helper, 'host_disk_identity', side_effect=changing), \
                 self.assertRaisesRegex(RuntimeError, 'actual_stopped_same_disk_required'):
                helper.kvm_stop(self.args)
        finally:
            for patcher in reversed(patches):
                patcher.stop()
        self.assertFalse((self.out / 'stopped.json').exists())

    def test_actor_refuses_changed_source_preflight_and_window(self):
        for changes, reason in (({'helper_sha256': '0' * 64}, 'detached_stop_actor_source_changed'),
                                ({'vm': 'other'}, 'pinned_stop_identity_required')):
            record = json.loads(self.preflight_raw)
            record.update(changes)
            raw = (json.dumps(record, sort_keys=True) + '\n').encode()
            (self.out / 'preflight.json').write_bytes(raw)
            self.args.preflight_sha = sha(raw)
            with self.subTest(reason=reason), mock.patch.object(helper.sys, 'platform', 'linux'), \
                 self.assertRaisesRegex(RuntimeError, reason):
                helper.kvm_stop(self.args)
        (self.out / 'preflight.json').write_bytes(self.preflight_raw)
        self.args.preflight_sha = '0' * 64
        with mock.patch.object(helper.sys, 'platform', 'linux'), \
             self.assertRaisesRegex(RuntimeError, 'stop_preflight_sha_changed'):
            helper.kvm_stop(self.args)
        self.args.preflight_sha = sha(self.preflight_raw)
        self.args.deadline = 100 + 7201
        with mock.patch.object(helper.sys, 'platform', 'linux'), \
             mock.patch.object(helper.time, 'time', return_value=100), \
             self.assertRaisesRegex(RuntimeError, 'bounded_host_deadline_required'):
            helper.kvm_stop(self.args)

    def test_restart_after_completion_only_reverifies(self):
        self.run_actor()
        before = (self.out / 'stopped.json').read_bytes()
        self.stops.clear()
        self.run_actor()
        self.assertEqual(self.stops, [])
        self.assertEqual((self.out / 'stopped.json').read_bytes(), before)

    def test_stop_escalates_acpi_quit_systemctl(self):
        stopped = []
        qmp = mock.Mock()

        def systemctl(argv, **_kwargs):
            stopped.append(list(argv))
            return b''
        clock = iter(float(value) for value in range(0, 100000, 7))
        with mock.patch.object(helper, 'unit_active', side_effect=lambda unit: not stopped), \
             mock.patch.object(helper, 'qmp_identity', return_value=Path('/q')), \
             mock.patch.object(helper, 'qmp', qmp), \
             mock.patch.object(helper, 'command', side_effect=systemctl), \
             mock.patch.object(helper.time, 'sleep'), \
             mock.patch.object(helper.time, 'monotonic', side_effect=lambda: next(clock)):
            method = helper.stop_vm({}, QEMU_UNIT, {'qmp_dev': 1, 'qmp_ino': 2})
        self.assertEqual([call.args[1] for call in qmp.call_args_list],
                         ['system_powerdown', 'quit'])
        self.assertEqual(method, 'systemctl_stop')
        self.assertEqual(stopped, [['/usr/bin/sudo', '-n', '--', '/usr/bin/systemctl', 'stop',
                                    QEMU_UNIT]])
        with mock.patch.object(helper, 'unit_active', return_value=True), \
             mock.patch.object(helper, 'qmp_identity', return_value=None), \
             mock.patch.object(helper, 'command'), \
             mock.patch.object(helper.time, 'sleep'), \
             mock.patch.object(helper.time, 'monotonic',
                               side_effect=lambda: next(clock)), \
             self.assertRaisesRegex(RuntimeError, 'kvm_guest_stop_refused'):
            helper.stop_vm({}, QEMU_UNIT, {'qmp_dev': 1, 'qmp_ino': 2})
        with mock.patch.object(helper, 'unit_active', return_value=False):
            self.assertEqual(helper.stop_vm({}, QEMU_UNIT, None), 'already_stopped')

    def test_host_stopped_requires_signed_same_disk_receipt(self):
        raw = self.request()
        self.run_actor()
        self.armed = {'schema': helper.WATCHDOG_SCHEMA, 'vm': helper.EXACT_VM,
                      'deadline_epoch': 120, 'stop_unit': STOP_UNIT, 'qemu_unit': QEMU_UNIT}
        (self.out / 'watchdog.json').write_bytes((json.dumps(self.armed) + '\n').encode())
        args = types.SimpleNamespace(vm=helper.EXACT_VM, run_dir=str(self.out))
        common = lambda active=False: (  # noqa: E731
            mock.patch.object(helper.sys, 'platform', 'linux'),
            mock.patch.object(helper.os, 'geteuid', return_value=1000),
            mock.patch.object(helper, 'EXACT_BASE', self.base),
            mock.patch.object(helper, 'load_config', return_value=(
                {'vm_directory': str(self.directory)}, 'c' * 64)),
            mock.patch.object(helper, 'require_stopped'),
            mock.patch.object(helper, 'host_disk_identity', return_value=self.identity),
            mock.patch.object(helper, 'unit_active', return_value=active),
            mock.patch.object(helper, 'PUBLIC_KEY', self.public),
            mock.patch.object(helper, 'OPENSSL', OPENSSL))

        def run(active=False):
            patches = common(active)
            for patcher in patches:
                patcher.start()
            try:
                helper.host_stopped(args)
            finally:
                for patcher in reversed(patches):
                    patcher.stop()
        with self.assertRaisesRegex(RuntimeError, 'actual_stopped_same_disk_required'):
            run(active=True)
        stopped = self.out / 'stopped.json'
        original = stopped.read_bytes()
        stopped.write_bytes(original.replace(b'"signed_request"', b'"deadline"'))
        with self.assertRaisesRegex(RuntimeError, 'signed_host_stop_receipt_required'):
            run()
        stopped.write_bytes(original)
        request = self.out / 'stop-request.json'
        request.write_bytes(raw.replace(b'"nonce":"' + b'0' * 32, b'"nonce":"' + b'1' * 32))
        with self.assertRaisesRegex(RuntimeError, 'signed_stop_request_binding_changed'):
            run()
        request.write_bytes(raw)
        run()
        review = json.loads((self.out / 'host-stopped.json').read_text())
        self.assertEqual((review['status'], review['trigger']), ('Stopped', 'signed_request'))


class FakeQmp(threading.Thread):
    """A real AF_UNIX QMP peer: greeting, then one reply per command."""

    def __init__(self, path):
        super().__init__(daemon=True)
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind(str(path))
        self.server.listen(4)
        self.commands = []
        self.powered_down = threading.Event()

    def run(self):
        while True:
            try:
                connection, _ = self.server.accept()
            except OSError:
                return
            with connection:
                stream = connection.makefile('rwb', buffering=0)
                stream.write(b'{"QMP": {"version": {}, "capabilities": []}}\n')
                while True:
                    line = stream.readline()
                    if not line:
                        break
                    message = json.loads(line)
                    self.commands.append(message['execute'])
                    if message['execute'] == 'system_powerdown':
                        self.powered_down.set()
                    stream.write(json.dumps({'return': {}, 'id': message['id']}).encode() + b'\n')

    def close(self):
        self.server.close()


class ActorCopyTests(unittest.TestCase, FixtureMixin):
    """r23a: the actor is a byte copy in the run directory, outside the
    checkout. Its stop and signing path must not need any sibling file."""

    def test_actor_copy_outside_the_checkout_stops_over_qmp_and_signs(self):
        with home_scratch() as scratch:
            base, out, directory = self.make_out(scratch)
            actor_path = out / 'watchdog.actor.py'
            actor_path.write_bytes(helper_path.read_bytes())
            actor_path.chmod(0o500)
            spec = importlib.util.spec_from_file_location('kvm_actor_copy', actor_path)
            actor = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(actor)
            self.assertFalse(actor.running_from_checkout())
            self.assertTrue(helper.running_from_checkout())
            with self.assertRaisesRegex(RuntimeError, 'hosted_driver_requires_checkout'):
                actor.hosted()
            key, public = test_key(scratch)
            identity = self.disk(directory)
            now = int(actor.time.time())
            preflight = {'schema': actor.PREFLIGHT_SCHEMA, 'vm': actor.EXACT_VM,
                         'observed_epoch': now - 10, 'source_sha': 'a' * 40,
                         'observed_status': 'Stopped',
                         'helper_sha256': sha(helper_path.read_bytes()), **identity}
            preflight_raw = (json.dumps(preflight, sort_keys=True) + '\n').encode()
            (out / 'preflight.json').write_bytes(preflight_raw)
            server = FakeQmp(directory / 'qmp.sock')
            server.start()
            self.addCleanup(server.close)
            socket_info = (directory / 'qmp.sock').lstat()
            start = {'schema': actor.START_SCHEMA, 'qemu_unit': QEMU_UNIT,
                     'qmp_dev': socket_info.st_dev, 'qmp_ino': socket_info.st_ino}
            (out / 'start.json').write_bytes((json.dumps(start) + '\n').encode())
            deadline = now + 600
            request = {'schema': actor.REQUEST_SCHEMA, 'vm': actor.EXACT_VM,
                       'stop_unit': STOP_UNIT, 'qemu_unit': QEMU_UNIT,
                       'preflight_sha256': sha(preflight_raw), 'disk_identity': identity,
                       'deadline_epoch': deadline, 'nonce': '0' * 32,
                       'requested_epoch': now, 'release_acceptance': False}
            active = lambda *_args: not server.powered_down.is_set()  # noqa: E731
            with mock.patch.object(actor.sys, 'platform', 'linux'), \
                 mock.patch.object(actor, 'KEY', key), \
                 mock.patch.object(actor, 'PUBLIC_KEY', public), \
                 mock.patch.object(actor, 'OPENSSL', OPENSSL), \
                 mock.patch.object(actor, 'load_config', return_value=(
                     {'vm_directory': str(directory)}, 'c' * 64)), \
                 mock.patch.object(actor, 'host_disk_identity', return_value=identity), \
                 mock.patch.object(actor, 'host_free', return_value=100 << 30), \
                 mock.patch.object(actor, 'unit_active', side_effect=active), \
                 mock.patch.object(actor, 'stopped_state',
                                   side_effect=lambda _c: (not active(), True)), \
                 mock.patch.object(actor, 'systemctl_show', side_effect=lambda _u: {
                     'ActiveState': 'active' if active() else 'inactive', 'Result': 'success'}), \
                 mock.patch.object(actor.runpy, 'run_path',
                                   side_effect=AssertionError('sibling module loaded')):
                request_raw = actor.write_signed(out / 'stop-request.json', request)
                actor.kvm_stop(types.SimpleNamespace(
                    run_dir=str(out), preflight_sha=sha(preflight_raw), unit=STOP_UNIT,
                    qemu_unit=QEMU_UNIT, deadline=deadline))
                raw, receipt = actor.signed_file(out / 'stopped.json', 'unsigned')
            self.assertEqual(server.commands, ['qmp_capabilities', 'system_powerdown'])
            self.assertEqual((receipt['trigger'], receipt['stop_method']),
                             ('signed_request', 'acpi_powerdown'))
            self.assertEqual(receipt['stop_request_sha256'], sha(request_raw))
            self.assertEqual(receipt['qemu_unit_active_state'], 'inactive')

    def test_local_qmp_client_speaks_the_protocol(self):
        with home_scratch() as scratch:
            path = Path(scratch) / 'q.sock'
            server = FakeQmp(path)
            server.start()
            self.addCleanup(server.close)
            self.assertEqual(helper.qmp(path, 'query-status'), {})
            self.assertEqual(server.commands, ['qmp_capabilities', 'query-status'])


class GuestTests(unittest.TestCase):
    def test_guest_admission_requires_the_truthful_kvm_marker_and_role(self):
        for marker in (None, 'lima-local-disposable', 'github-hosted'):
            env = {} if marker is None else {'AEGIS_AUTO_DISPOSABLE_CI': marker}
            with self.subTest(marker=marker), mock.patch.dict(os.environ, env, clear=True), \
                 mock.patch.object(helper.sys, 'platform', 'linux'), \
                 self.assertRaisesRegex(RuntimeError, 'truthful_kvm_disposable_marker_required'):
                helper.guest_admission('build')
        with mock.patch.dict(os.environ, {'AEGIS_AUTO_DISPOSABLE_CI': 'linux-local-kvm'}, clear=True), \
             mock.patch.object(helper.sys, 'platform', 'linux'):
            for mode, euid in (('build', 0), ('native', 1000), ('supervisors', 0)):
                with self.subTest(mode=mode), \
                     mock.patch.object(helper.os, 'geteuid', return_value=euid), \
                     self.assertRaisesRegex(RuntimeError, 'lane_user_role_refused'):
                    helper.guest_admission(mode)

    def test_guest_admission_requires_false_null_custody(self):
        custody = json.loads(helper.CUSTODY.read_text())
        for changes in ({'dispatch_admitted': True}, {'accepted_native_evidence': {}},
                        {'accepted_native_evidence': 'missing'}):
            record = dict(custody, **changes)
            if changes.get('accepted_native_evidence') == 'missing':
                del record['accepted_native_evidence']
            fake_custody = mock.Mock()
            fake_custody.read_text.return_value = json.dumps(record)
            with self.subTest(changes=list(changes)), \
                 mock.patch.dict(os.environ, {'AEGIS_AUTO_DISPOSABLE_CI': 'linux-local-kvm',
                                              'AEGIS_EXPECTED_SOURCE_SHA': 'a' * 40}, clear=True), \
                 mock.patch.object(helper.sys, 'platform', 'linux'), \
                 mock.patch.object(helper.os, 'geteuid', return_value=0), \
                 mock.patch.object(helper.Path, 'cwd', return_value=helper.ROOT), \
                 mock.patch.object(helper.runpy, 'run_path',
                                   return_value={'disposable_boundary': lambda: None}), \
                 mock.patch.object(helper, 'command', side_effect=[b'a' * 40 + b'\n', b'']), \
                 mock.patch.object(helper, 'CUSTODY', fake_custody), \
                 self.assertRaisesRegex(RuntimeError, 'false_null_preadmission_custody_required'):
                helper.guest_admission('native')

    def test_root_git_trusts_exactly_the_checkout_before_admission(self):
        # r23b: the validator's server closure ran git as root from a guest
        # systemd unit (no SUDO_UID) before safe.directory was set.
        seen = []

        def admission(mode):
            seen.append((mode, {key: os.environ.get(key) for key in (
                'GIT_CONFIG_COUNT', 'GIT_CONFIG_KEY_0', 'GIT_CONFIG_VALUE_0')}))
            raise RuntimeError('stop_after_admission')
        expected = {'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'safe.directory',
                    'GIT_CONFIG_VALUE_0': str(helper.ROOT)}
        for call, argument in ((helper.guest_stage, types.SimpleNamespace(
                mode='preflight', directory='/tmp/x', build_directory=None)),
                (helper.guest_retain, types.SimpleNamespace(
                    run_id='1', attempt='1', destination='/tmp/y'))):
            with mock.patch.dict(os.environ, {}, clear=True), \
                 mock.patch.object(helper, 'guest_admission', side_effect=admission), \
                 self.assertRaisesRegex(RuntimeError, 'stop_after_admission'):
                call(argument)
        self.assertEqual(seen, [('preflight', expected), ('native', expected)])

    def test_guest_stage_refusal_before_any_lane_import(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(helper.runpy, 'run_path') as loaded, \
             self.assertRaisesRegex(RuntimeError, 'truthful_kvm_disposable_marker_required'):
            helper.guest_stage(types.SimpleNamespace(mode='native', directory='/tmp/x',
                                                     build_directory=None))
        loaded.assert_not_called()

    def test_third_boot_step_must_be_listed_reviewed_and_committed(self):
        with self.assertRaisesRegex(RuntimeError, 'admitted_third_boot_step_required'):
            helper.admitted_third_boot_step('scripts/qa/auto-native/initrd-normal-boot-guest-r43.py')
        path = 'scripts/qa/auto-native/initrd-normal-boot-guest-r44.py'
        raw = (ROOT / path).read_bytes()
        with mock.patch.object(helper, 'command', return_value=raw):
            step, files = helper.admitted_third_boot_step(path)
        self.assertEqual(step, raw)
        self.assertIn('scripts/lib/aegis_initrd_policy.py', files)
        with mock.patch.object(helper, 'command', return_value=raw + b'#'), \
             self.assertRaisesRegex(RuntimeError, 'third_boot_step_differs_from_commit'):
            helper.admitted_third_boot_step(path)
        fake = mock.Mock()
        fake.read_text.return_value = json.dumps({'frozen_recipe_sha256': {path: '0' * 64}})
        with mock.patch.object(helper, 'CUSTODY', fake), \
             self.assertRaisesRegex(RuntimeError, 'reviewed_third_boot_step_required'):
            helper.admitted_third_boot_step(path)

    def test_third_boot_receipt_vocabulary(self):
        receipt = {'schema': 'aegis_r44_initrd_normal_boot_guest_v1', 'phase': 'prepare',
                   'step_sha256': 's', 'release_acceptance': False,
                   'installed_auto_acceptance': False, 'native39_acceptance': False}
        self.assertTrue(helper.third_receipt_ok(receipt, 'prepare', 's'))
        for changes in ({'schema': 'other'}, {'phase': 'attest'}, {'step_sha256': 't'},
                        {'native39_acceptance': True}, {'release_acceptance': None}):
            with self.subTest(changes=changes):
                self.assertFalse(helper.third_receipt_ok(dict(receipt, **changes), 'prepare', 's'))

    def test_libvpx_archive_pin_refused_before_any_transfer(self):
        with home_scratch() as scratch:
            archive = Path(scratch) / 'libvpx.tar'
            archive.write_bytes(b'not libvpx')
            state = {'config': {}, 'out': Path(scratch)}
            with mock.patch.object(helper, 'host_state', return_value=state), \
                 mock.patch.object(helper, 'push') as push, \
                 mock.patch.object(helper, 'hosted') as hosted, \
                 self.assertRaisesRegex(RuntimeError, 'pinned_libvpx_source_archive_required'):
                helper.guest_setup(types.SimpleNamespace(libvpx_archive=str(archive),
                                                         attempt='r1'))
            push.assert_not_called()
            hosted.assert_not_called()

    def test_setup_script_installs_static_libvpx_in_the_default_prefix(self):
        script = helper.setup_script('t' * 64, 'n' * 64, 'r3')
        # The status names this attempt, so a stale earlier one is detectable.
        self.assertIn('"schema":1,"attempt":"r3","setup_exit_code":%d', script)
        with self.assertRaisesRegex(RuntimeError, 'attempt_name_required'):
            helper.setup_script('t' * 64, 'n' * 64, 'r3; true')
        self.assertIn('$V/src/configure --prefix=/usr/local --libdir=/usr/local/lib '
                      '--disable-examples --disable-tools --disable-docs --disable-unit-tests '
                      '--disable-shared --enable-static --enable-vp8 --enable-vp9', script)
        self.assertIn('(umask 022; cd $V/build && $V/src/configure', script)
        self.assertIn('echo "' + helper.LIBVPX_SHA256 + '  $H/libvpx-1.17.0-source.tar"', script)
        self.assertIn('env -i PATH=/usr/bin:/bin pkg-config --modversion vpx)" = 1.17.0', script)
        self.assertNotIn('PKG_CONFIG_PATH', script)
        self.assertIn('echo "' + 't' * 64 + '  $H/toolchain.tar"', script)
        self.assertIn('systemctl mask --now apt-daily.timer apt-daily-upgrade.timer', script)
        self.assertIn('(umask 022; /usr/bin/python3 -I $H/nss-normalize.py)', script)
        self.assertIn('echo "' + 'n' * 64 + '  $H/nss-normalize.py"', script)
        # r23a: libvpx's x86_64 configure refused without an assembler.
        self.assertIn(' perl nasm > $G/setup/apt.log', script)
        # The controller hides CARGO_BUILD_JOBS; the build user's config sets 2.
        self.assertIn("printf '[build]\\njobs = 2\\n' > $H/.cargo/config.toml", script)
        self.assertLess(script.index('jobs = 2'), script.index('step libvpx'))

    def test_stage_scripts_use_the_kvm_boundary_and_closed_stage_order(self):
        first = helper.stages_script('A', 'a' * 40, '2026110723', '1', 'r2')
        second = helper.stages_script('B', 'a' * 40, '2026110723', '1', 'r2')
        order = [line.split()[1] for line in first.splitlines() if line.startswith('step ')]
        self.assertEqual(order, ['preflight', 'supervisors', 'build', 'lists', 'provision', 'done'])
        for script in (first, second):
            self.assertIn('AEGIS_AUTO_DISPOSABLE_CI=linux-local-kvm', script)
            self.assertNotIn('lima-local-disposable', script)
            self.assertNotIn('github-hosted', script)
            self.assertIn('AEGIS_AUTO_LOCAL_VM=' + helper.EXACT_VM, script)
            self.assertIn('P=/tmp/aegis-auto-2026110723-1', script)
            self.assertIn('"attempt":"r2","exit_code":%d,"head":"' + 'a' * 40 + '"', script)
        self.assertIn('guest-retain --run-id 2026110723 --attempt 1', second)
        self.assertIn('retain-failed-diagnostics.py --run-id 2026110723 --attempt 1', second)
        with self.assertRaisesRegex(RuntimeError, 'closed_stage_part_required'):
            helper.stages_script('C', 'a' * 40, '1', '1', 'r1')
        with self.assertRaisesRegex(RuntimeError, 'attempt_name_required'):
            helper.stages_script('A', 'a' * 40, '1', '1', 'x')

    def test_hosted_source_verifier_is_rebound_exactly(self):
        text = (ROOT / 'scripts/qa/auto-native/run-hosted-guest-r10.py').read_text()
        verifier = text.split("return r'''", 1)[1].split("'''", 1)[0]
        rebound = helper.rebind_verifier(verifier)
        self.assertIn(("root=Path('" + QA_GUEST_HOME + "/aegis')"), rebound)
        self.assertNotIn('/home/ubuntu', rebound)
        with self.assertRaisesRegex(RuntimeError, 'hosted_source_verifier_shape_changed'):
            helper.rebind_verifier(verifier + "\n# /home/ubuntu/other\n")

    def test_guest_transfer_paths_are_closed(self):
        for remote in ('/etc/passwd', (QA_GUEST_HOME + '/../x'), (QA_GUEST_HOME + '/a b')):
            with self.subTest(remote=remote), \
                 self.assertRaisesRegex(RuntimeError, 'guest_transfer_path_refused'):
                helper.push({}, '/dev/null', remote)


class DynamicKeyMixin:
    """Throw-away Ed25519 keys sign fixtures whose content the pinned key never saw."""

    @classmethod
    def setUpClass(cls):
        cls.key_scratch = home_scratch()
        cls.key, cls.public = test_key(cls.key_scratch.name)

    @classmethod
    def tearDownClass(cls):
        cls.key_scratch.cleanup()

    def keyed(self):
        return (mock.patch.object(helper, 'KEY', self.key),
                mock.patch.object(helper, 'PUBLIC_KEY', self.public),
                mock.patch.object(helper, 'OPENSSL', OPENSSL))

    def sign(self, raw):
        patches = self.keyed()
        for patcher in patches:
            patcher.start()
        try:
            return helper.sign(raw)
        finally:
            for patcher in reversed(patches):
                patcher.stop()

    def write_signed(self, path, record):
        patches = self.keyed()
        for patcher in patches:
            patcher.start()
        try:
            return helper.write_signed(path, record)
        finally:
            for patcher in reversed(patches):
                patcher.stop()


class ControllerClauseCoverageTests(DynamicKeyMixin, unittest.TestCase):
    """Review finding 5: each controller clause is the only refusal in a case."""

    def run_case(self, record, env=None, objects=None, machine='x86_64'):
        case = KvmBoundaryTests('test_pinned_host_signature_and_identity_pass')
        case.setUp()
        case.record, case.signature, case.machine = record, self.sign(canonical(record)), machine
        case.env.update(env or {})
        with mock.patch.object(controller, 'LINUX_KVM_ATTESTATION_PUBLIC_KEY', self.public), \
             mock.patch.object(KvmFakePath, 'overrides', objects or {}):
            case.check()

    def test_freshly_signed_baseline_passes(self):
        self.run_case(dict(VALID))

    def test_attestation_directory_file_and_signature_metadata(self):
        directory, regular = stat.S_IFDIR, stat.S_IFREG
        cases = [('aegis-auto-kvm', {'st_uid': 1000}),
                 ('aegis-auto-kvm', {'st_mode': directory | 0o775}),
                 ('aegis-auto-kvm', {'st_mode': regular | 0o755})]
        for name in ('attestation.json', 'attestation.sig'):
            cases += [(name, {'st_uid': 1000}), (name, {'st_nlink': 2}),
                      (name, {'st_mode': regular | 0o664}),
                      (name, {'st_mode': stat.S_IFIFO | 0o644})]
        for name, values in cases:
            with self.subTest(name=name, values=values), \
                 self.assertRaisesRegex(RuntimeError, 'kvm_disposable_attestation_refused'):
                self.run_case(dict(VALID), objects={name: values})

    def test_each_record_field_clause(self):
        other_vm = 'aegis-b03-kvm39-20261107-r99'
        cases = [
            ({'schema': 'aegis_auto_lima_disposable_v1'}, None),
            ({'vm': other_vm}, {'AEGIS_AUTO_LOCAL_VM': other_vm}),
            ({'source_sha': 'Z' * 40}, {'AEGIS_EXPECTED_SOURCE_SHA': 'Z' * 40}),
            ({'nonce': 'Z' * 32}, {'AEGIS_AUTO_LOCAL_NONCE': 'Z' * 32}),
            ({'image_sha256': '0' * 64}, None),
            ({'vm_directory': DIRECTORY + 'x'}, None),
            ({'disk_path': DIRECTORY + '/other.qcow2'}, None),
            ({'disk_dev': 0}, None), ({'disk_dev': True}, None), ({'disk_ino': 0}, None),
            ({'qmp_dev': 0}, None), ({'qmp_ino': 0}, None),
            ({'qemu_main_pid': 1}, None), ({'qemu_main_pid': 0}, None),
            ({'qemu_invocation_id': 'g' * 32}, None),
            ({'stop_unit': 'aegis-kvm-stop-x.service'}, None),
            ({'qemu_unit': 'aegis-kvm-qemu-x.service'}, None),
            ({'host_boot_id': 'not-a-boot'}, None),
            ({'vm_config_sha256': 'x' * 64}, None),
            ({'ssh_host_key_sha256': 'x' * 64}, None),
            ({'host_readiness_sha256': 'x' * 64}, None),
            ({'deadline_epoch': 2000000000.0}, None), ({'deadline_epoch': '2000000000'}, None),
            ({'guest_arch': 'aarch64'}, None),
            ({'release_acceptance': False}, None),
        ]
        for changes, env in cases:
            with self.subTest(changes=changes), \
                 self.assertRaisesRegex(RuntimeError, 'kvm_disposable_attestation_refused'):
                self.run_case(dict(VALID, **changes), env=env)
        with self.assertRaisesRegex(RuntimeError, 'kvm_disposable_attestation_refused'):
            self.run_case(dict(VALID), machine='aarch64')


class ActorBoundTests(unittest.TestCase, FixtureMixin):
    """Review finding 1: bounded actor restarts, QEMU bound to the actor."""

    GOOD_ACTOR = {'Restart': 'on-failure', 'RestartUSec': '5s', 'StartLimitBurst': '5',
                  'StartLimitIntervalUSec': '10min', 'RuntimeMaxUSec': '2h 15min'}

    def test_timespan_parser(self):
        for text, seconds in (('5s', 5), ('10min', 600), ('2h 15min', 8100),
                              ('1h 51min 3s', 6663), ('500ms', 0.5), ('1d 2h', 93600)):
            self.assertEqual(helper.timespan_seconds(text), seconds)
        for text in ('', 'infinity', '5 s', '1x'):
            with self.subTest(text=text), \
                 self.assertRaisesRegex(RuntimeError, 'unit_property_timespan_refused'):
                helper.timespan_seconds(text)

    def test_actor_restart_bound_is_read_back(self):
        with mock.patch.object(helper, 'unit_properties', return_value=dict(self.GOOD_ACTOR)):
            helper.require_actor_properties(STOP_UNIT, 8100)
        for key, value in (('Restart', 'always'), ('Restart', 'no'), ('RestartUSec', '1s'),
                           ('StartLimitBurst', '0'), ('StartLimitBurst', '6'),
                           ('StartLimitIntervalUSec', '0'), ('StartLimitIntervalUSec', '1min'),
                           ('RuntimeMaxUSec', '3h'), ('RuntimeMaxUSec', 'infinity')):
            with self.subTest(key=key, value=value), \
                 mock.patch.object(helper, 'unit_properties',
                                   return_value=dict(self.GOOD_ACTOR, **{key: value})), \
                 self.assertRaisesRegex(RuntimeError, 'stop_actor_unit_properties_refused'):
                helper.require_actor_properties(STOP_UNIT, 8100)

    def config(self):
        return {'vm_directory': DIRECTORY}

    def good_qemu(self):
        return {'RuntimeMaxUSec': '2h 5min', 'BindsTo': STOP_UNIT,
                'After': 'basic.target system.slice ' + STOP_UNIT,
                'IPAddressDeny': '127.0.0.0/8 ::1/128', 'IPAddressAllow': '127.0.0.2/32',
                'BindReadOnlyPaths': DIRECTORY + '/resolv.conf:/etc/resolv.conf:rbind',
                'SupplementaryGroups': 'kvm'}

    def test_qemu_unit_requests_binding_isolation_and_private_resolver(self):
        armed = {'stop_unit': STOP_UNIT, 'qemu_unit': QEMU_UNIT}
        properties = helper.qemu_unit_properties(self.config(), armed, 7500)
        for item in ('BindsTo=' + STOP_UNIT, 'After=' + STOP_UNIT, 'IPAddressDeny=localhost',
                     'IPAddressAllow=127.0.0.2/32', 'SupplementaryGroups=kvm',
                     'BindReadOnlyPaths=' + DIRECTORY + '/resolv.conf:/etc/resolv.conf'):
            self.assertIn(item, properties)
        self.assertNotIn(b'127.', helper.GUEST_RESOLV_CONF)
        self.assertNotIn(b'::1', helper.GUEST_RESOLV_CONF)

    def test_qemu_unit_properties_are_read_back(self):
        armed = {'stop_unit': STOP_UNIT, 'qemu_unit': QEMU_UNIT}
        with mock.patch.object(helper, 'unit_properties', return_value=self.good_qemu()):
            helper.require_qemu_properties(self.config(), armed, 7500)
        for key, value in (('BindsTo', ''), ('BindsTo', 'other.service'),
                           ('After', 'basic.target'), ('IPAddressDeny', ''),
                           ('IPAddressDeny', '127.0.0.1/32'), ('IPAddressAllow', ''),
                           ('IPAddressAllow', '127.0.0.0/8'), ('BindReadOnlyPaths', ''),
                           ('BindReadOnlyPaths', '/etc/hosts:/etc/resolv.conf:rbind'),
                           ('SupplementaryGroups', ''), ('RuntimeMaxUSec', '3h'),
                           ('RuntimeMaxUSec', 'infinity')):
            with self.subTest(key=key, value=value), \
                 mock.patch.object(helper, 'unit_properties',
                                   return_value=dict(self.good_qemu(), **{key: value})), \
                 self.assertRaisesRegex(RuntimeError, 'qemu_unit_properties_refused'):
                helper.require_qemu_properties(self.config(), armed, 7500)

    def test_arm_requests_and_reads_back_the_restart_bound(self):
        with home_scratch() as scratch:
            base, out, directory = self.make_out(scratch)
            raw = HostGateTests.preflight(self, out, directory)
            calls = []
            with mock.patch.object(helper.sys, 'platform', 'linux'), \
                 mock.patch.object(helper.os, 'geteuid', return_value=1000), \
                 mock.patch.object(helper, 'EXACT_BASE', base), \
                 mock.patch.object(helper, 'load_config', return_value=(
                     {'vm_directory': str(directory)}, 'c' * 64)), \
                 mock.patch.object(helper, 'require_never_started'), \
                 mock.patch.object(helper, 'require_stopped'), \
                 mock.patch.object(helper, 'require_seed_and_resolver'), \
                 mock.patch.object(helper, 'toolkit_env', return_value={}), \
                 mock.patch.object(helper, 'host_disk_identity', return_value=self.disk(directory)), \
                 mock.patch.object(helper.time, 'time', return_value=1000), \
                 mock.patch.object(helper, 'transient_unit',
                                   side_effect=lambda *a, **k: calls.append(a)), \
                 mock.patch.object(helper, 'observe_unit', return_value=({}, 7)), \
                 mock.patch.object(helper, 'require_actor_properties',
                                   side_effect=RuntimeError('stop_actor_unit_properties_refused')), \
                 mock.patch('builtins.print'), \
                 self.assertRaisesRegex(RuntimeError, 'stop_actor_unit_properties_refused'):
                helper.arm_watchdog(types.SimpleNamespace(vm=helper.EXACT_VM, run_dir=str(out),
                                                          deadline=4000))
            self.assertFalse((out / 'watchdog.json').exists())
            unit, _program, runtime, _stdout, _stderr, properties, _env = calls[0]
            self.assertEqual(runtime, 3900)
            self.assertEqual(properties, ('Restart=on-failure', 'RestartSec=5',
                                          'StartLimitIntervalSec=600', 'StartLimitBurst=5'))
            self.assertTrue(helper.STOP_UNIT.fullmatch(unit))
            self.assertIsNotNone(raw)

    def test_check_watchdog_rereads_the_actor_bound(self):
        with home_scratch() as scratch:
            _base, out, directory = self.make_out(scratch)
            raw = HostGateTests.preflight(self, out, directory)
            HostGateTests.armed(self, out, raw, 1000 + 3600)
            with mock.patch.object(helper.time, 'time', return_value=1000), \
                 mock.patch.object(helper, 'observe_unit', return_value=({}, 7)), \
                 mock.patch.object(helper, 'unit_properties', return_value=dict(
                     self.GOOD_ACTOR, RuntimeMaxUSec='1h 31min 40s')):
                helper.check_watchdog(out, raw)
                with mock.patch.object(helper, 'unit_properties', return_value=dict(
                        self.GOOD_ACTOR, Restart='always', RuntimeMaxUSec='1h 31min 40s')), \
                     self.assertRaisesRegex(RuntimeError, 'stop_actor_unit_properties_refused'):
                    helper.check_watchdog(out, raw)

    def test_check_watchdog_clauses(self):
        with home_scratch() as scratch:
            _base, out, directory = self.make_out(scratch)
            raw = HostGateTests.preflight(self, out, directory)
            cases = []
            for deadline in (1000, 999, 1000 + 7201):
                cases.append((deadline, {}, None))
            cases.append((4600, {'stop_unit_runtime_max_sec': None}, None))
            cases.append((4600, {}, b'tampered actor'))
            for deadline, changes, actor in cases:
                for name in ('watchdog.json', 'watchdog.actor.py'):
                    (out / name).unlink(missing_ok=True)
                _armed_raw, record = HostGateTests.armed(self, out, raw, deadline)
                if changes:
                    record.update(changes)
                    (out / 'watchdog.json').write_text(json.dumps(record) + '\n')
                if actor:
                    (out / 'watchdog.actor.py').write_bytes(actor)
                with self.subTest(deadline=deadline, changes=changes, actor=bool(actor)), \
                     mock.patch.object(helper.time, 'time', return_value=1000), \
                     mock.patch.object(helper, 'observe_unit', return_value=({}, 7)), \
                     mock.patch.object(helper, 'require_actor_properties'), \
                     self.assertRaisesRegex(RuntimeError, 'independent_stop_watchdog_required'):
                    helper.check_watchdog(out, raw)

    def test_actor_reports_a_qemu_unit_that_ended_on_its_own(self):
        case = StopActorTests('test_host_floor_triggers_an_early_stop')
        case.setUp()
        try:
            (case.out / 'start.json').write_text(json.dumps({'qemu_unit': QEMU_UNIT}) + '\n')
            case.state[0] = 'inactive'
            receipt = case.run_actor()
            self.assertEqual(receipt['trigger'], 'qemu_inactive')
            self.assertLess(case.clock[0], 120)
        finally:
            case.doCleanups()


class IsolationTests(unittest.TestCase):
    """Review finding 2: no host-side use of 127.0.0.1 for the guest."""

    def test_helper_never_names_host_loopback_127_0_0_1(self):
        self.assertNotIn('127.0.0.1', helper_path.read_text())
        self.assertEqual(helper.SSH_ADDRESS, '127.0.0.2')

    def test_ssh_and_scp_bind_the_allowed_source_address(self):
        config = {'vm_directory': DIRECTORY, 'ssh_port': 47611}
        argv = helper.ssh_argv(config)
        self.assertIn('BindAddress=127.0.0.2', argv)
        self.assertEqual(argv[-1], (QA_GUEST_USER + '@127.0.0.2'))
        calls = []
        with mock.patch.object(helper, 'file_sha', return_value='d' * 64), \
             mock.patch.object(helper, 'command', side_effect=lambda a, **k: calls.append(a)), \
             mock.patch.object(helper, 'fresh_ssh', return_value=b'd' * 64 + b'  x\n'):
            helper.push(config, '/dev/null', (QA_GUEST_HOME + '/x.tar'))
        self.assertIn('BindAddress=127.0.0.2', calls[0])
        self.assertEqual(calls[0][-1], (QA_GUEST_USER + '@127.0.0.2:' + QA_GUEST_HOME + '/x.tar'))

    def test_push_refuses_a_digest_mismatch(self):
        config = {'vm_directory': DIRECTORY, 'ssh_port': 47611}
        for observed in (b'e' * 64 + b'  x\n', b''):
            with self.subTest(observed=observed[:2]), \
                 mock.patch.object(helper, 'file_sha', return_value='d' * 64), \
                 mock.patch.object(helper, 'command'), \
                 mock.patch.object(helper, 'fresh_ssh', return_value=observed), \
                 self.assertRaisesRegex(RuntimeError, 'guest_transfer_digest_refused'):
                helper.push(config, '/dev/null', (QA_GUEST_HOME + '/x.tar'))

    def test_free_port_probes_the_dedicated_address(self):
        bound = []

        class Probe:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def bind(self, address):
                bound.append(address)
        with mock.patch.object(helper.socket, 'socket', return_value=Probe()):
            self.assertEqual(helper.free_port(), 47300)
        self.assertEqual(bound, [('127.0.0.2', 47300)])


class SingleUseTests(unittest.TestCase, FixtureMixin):
    """Review finding 4: one disk, one boot, one evidence chain."""

    def test_started_marker_refuses_preflight_arm_and_start(self):
        with home_scratch() as scratch:
            base, out, directory = self.make_out(scratch)
            config = {'vm_directory': str(directory)}
            helper.require_never_started(config)
            (directory / 'started.json').write_text('{}')
            with self.assertRaisesRegex(RuntimeError, 'single_use_kvm_vm_already_started'):
                helper.require_never_started(config)
            common = (mock.patch.object(helper.sys, 'platform', 'linux'),
                      mock.patch.object(helper.os, 'geteuid', return_value=1000),
                      mock.patch.object(helper, 'EXACT_BASE', base),
                      mock.patch.object(helper, 'load_config', return_value=(config, 'c' * 64)),
                      mock.patch.object(helper, 'require_stopped'),
                      mock.patch.object(helper, 'source_identity'))
            self.addCleanup(mock.patch.stopall)
            for patcher in common:
                patcher.start()
            for call, extra in ((helper.host_preflight, {'source_sha': 'a' * 40,
                                                          'source_root': str(ROOT)}),
                                (helper.arm_watchdog, {'deadline': 1 << 40}),
                                (helper.start_vm, {})):
                with self.subTest(call=call.__name__), \
                     self.assertRaisesRegex(RuntimeError, 'single_use_kvm_vm_already_started'):
                    call(types.SimpleNamespace(vm=helper.EXACT_VM, run_dir=str(out), **extra))

    def test_start_writes_the_marker_before_qemu_and_stops_on_bad_readback(self):
        with home_scratch() as scratch:
            base, out, directory = self.make_out(scratch)
            raw = HostGateTests.preflight(self, out, directory)
            HostGateTests.armed(self, out, raw, 1000 + 3600)
            config = {'vm_directory': str(directory), 'qemu_system': '/q', 'ovmf_code': '/o',
                      'qemu_system_sha256': 'q', 'ovmf_code_sha256': 'o', 'qemu_argv': ['q'],
                      'lib_dir': '/l', 'module_dir': '/m'}
            seen, stopped = [], []

            def launch(unit, *_args, **_kwargs):
                seen.append((directory / 'started.json').exists())
            with mock.patch.object(helper.sys, 'platform', 'linux'), \
                 mock.patch.object(helper.os, 'geteuid', return_value=1000), \
                 mock.patch.object(helper, 'EXACT_BASE', base), \
                 mock.patch.object(helper, 'load_config', return_value=(config, 'c' * 64)), \
                 mock.patch.object(helper, 'require_stopped'), \
                 mock.patch.object(helper, 'require_seed_and_resolver'), \
                 mock.patch.object(helper, 'host_disk_identity', return_value=self.disk(directory)), \
                 mock.patch.object(helper.time, 'time', return_value=1000), \
                 mock.patch.object(helper, 'observe_unit', return_value=({}, 5)), \
                 mock.patch.object(helper, 'require_actor_properties'), \
                 mock.patch.object(helper, 'host_memory_available', return_value=1 << 40), \
                 mock.patch.object(helper, 'file_sha', side_effect=lambda p: {
                     '/q': 'q', '/o': 'o'}.get(str(p), 'm')), \
                 mock.patch.object(helper, 'transient_unit', side_effect=launch), \
                 mock.patch.object(helper, 'require_qemu_properties',
                                   side_effect=RuntimeError('qemu_unit_properties_refused')), \
                 mock.patch.object(helper, 'command',
                                   side_effect=lambda argv, **k: stopped.append(argv)), \
                 self.assertRaisesRegex(RuntimeError, 'qemu_unit_properties_refused'):
                helper.start_vm(types.SimpleNamespace(vm=helper.EXACT_VM, run_dir=str(out)))
            self.assertEqual(seen, [True])
            self.assertEqual(stopped, [['/usr/bin/sudo', '-n', '--', '/usr/bin/systemctl',
                                        'stop', QEMU_UNIT]])
            marker = json.loads((directory / 'started.json').read_text())
            self.assertEqual((marker['vm'], marker['qemu_unit']), (helper.EXACT_VM, QEMU_UNIT))
            self.assertFalse((out / 'start.json').exists())

    def test_seed_and_private_resolver_are_rechecked(self):
        with home_scratch() as scratch:
            _base, _out, directory = self.make_out(scratch)
            (directory / 'seed.img').write_bytes(b'seed')
            (directory / 'resolv.conf').write_bytes(helper.GUEST_RESOLV_CONF)
            (directory / 'resolv.conf').chmod(0o400)
            config = {'vm_directory': str(directory), 'seed_sha256': sha(b'seed')}
            helper.require_seed_and_resolver(config)
            for changes in ({'seed_sha256': '0' * 64},):
                with self.subTest(changes=changes), \
                     self.assertRaisesRegex(RuntimeError, 'kvm_seed_or_resolver_changed'):
                    helper.require_seed_and_resolver(dict(config, **changes))
            (directory / 'resolv.conf').chmod(0o600)
            (directory / 'resolv.conf').write_bytes(b'nameserver 127.0.0.53\n')
            with self.assertRaisesRegex(RuntimeError, 'kvm_seed_or_resolver_changed'):
                helper.require_seed_and_resolver(config)

    def test_arm_start_and_readiness_recheck_seed_and_resolver(self):
        refusal = RuntimeError('kvm_seed_or_resolver_changed')
        with home_scratch() as scratch:
            base, out, directory = self.make_out(scratch)
            raw = HostGateTests.preflight(self, out, directory)
            config = {'vm_directory': str(directory)}
            with mock.patch.object(helper.sys, 'platform', 'linux'), \
                 mock.patch.object(helper.os, 'geteuid', return_value=1000), \
                 mock.patch.object(helper, 'EXACT_BASE', base), \
                 mock.patch.object(helper, 'load_config', return_value=(config, 'c' * 64)), \
                 mock.patch.object(helper, 'require_stopped'), \
                 mock.patch.object(helper, 'host_disk_identity', return_value=self.disk(directory)), \
                 mock.patch.object(helper.time, 'time', return_value=1000), \
                 mock.patch.object(helper, 'require_seed_and_resolver', side_effect=refusal), \
                 mock.patch.object(helper, 'transient_unit') as unit:
                with self.assertRaisesRegex(RuntimeError, 'kvm_seed_or_resolver_changed'):
                    helper.arm_watchdog(types.SimpleNamespace(vm=helper.EXACT_VM,
                                                              run_dir=str(out), deadline=4000))
                HostGateTests.armed(self, out, raw, 1000 + 3600)
                config.update({'qemu_system': '/q', 'ovmf_code': '/o',
                               'qemu_system_sha256': 'q', 'ovmf_code_sha256': 'o'})
                with mock.patch.object(helper, 'observe_unit', return_value=({}, 5)), \
                     mock.patch.object(helper, 'require_actor_properties'), \
                     mock.patch.object(helper, 'host_memory_available', return_value=1 << 40), \
                     mock.patch.object(helper, 'file_sha', side_effect=lambda p: {
                         '/q': 'q', '/o': 'o'}[str(p)]), \
                     self.assertRaisesRegex(RuntimeError, 'kvm_seed_or_resolver_changed'):
                    helper.start_vm(types.SimpleNamespace(vm=helper.EXACT_VM, run_dir=str(out)))
                unit.assert_not_called()
                self.assertFalse((directory / 'started.json').exists())
        readiness = ReadinessTests('test_readiness_writes_exact_controller_attestation')
        lines = ['x86_64', VALID['boot_id'], 'a' * 40, 'clean']
        with self.assertRaisesRegex(RuntimeError, 'kvm_seed_or_resolver_changed'):
            readiness.run_readiness(FakeGuest(lines), seed=refusal)

    def test_detached_clears_old_status_and_checks_its_identity(self):
        with home_scratch() as scratch:
            out = Path(scratch)
            state = {'config': {}, 'out': out, 'armed': {'deadline_epoch': 1 << 40}}
            commands = []
            status = {'schema': 1, 'part': 'A', 'attempt': 'r2', 'exit_code': 0,
                      'head': 'a' * 40}
            expected = {'attempt': 'r2', 'part': 'A', 'head': 'a' * 40}
            for changes, ok in (({}, True), ({'attempt': 'r1'}, False),
                                ({'part': 'B'}, False), ({'head': 'b' * 40}, False)):
                for name in out.glob('stages-A.r2.*'):
                    name.unlink()
                reply = subprocess.CompletedProcess(
                    [], 0, (json.dumps(dict(status, **changes)) + '\n').encode(), b'')
                with self.subTest(changes=changes), \
                     mock.patch.object(helper, 'push', return_value='f' * 64), \
                     mock.patch.object(helper, 'fresh_ssh',
                                       side_effect=lambda c, r, **k: commands.append(r)), \
                     mock.patch.object(helper, 'ssh_run', return_value=reply), \
                     mock.patch('builtins.print'):
                    run = lambda: helper.detached(  # noqa: E731
                        state, 'stages-A', 'r2', '#!/bin/bash\n', ('n',),
                        '/var/lib/aegis-auto-ci/kvm-stages/status-A.json', 100, expected)
                    if ok:
                        self.assertEqual(run()['attempt'], 'r2')
                    else:
                        with self.assertRaisesRegex(RuntimeError, 'guest_status_identity_refused'):
                            run()
                self.assertTrue(commands[-1].startswith(
                    'sudo -n rm -f -- /var/lib/aegis-auto-ci/kvm-stages/status-A.json && '
                    'sudo -n test ! -e /var/lib/aegis-auto-ci/kvm-stages/status-A.json && '))


class BootBindingTests(DynamicKeyMixin, unittest.TestCase):
    """Review finding 4: the retained success names the attested boot."""

    def attestation(self, scratch, **changes):
        record = dict(VALID, **changes)
        path = Path(scratch) / 'attestation.json'
        raw = canonical(record)
        path.write_bytes(raw)
        path.with_suffix('.sig').write_bytes(b's' * 64)
        boot = Path(scratch) / 'boot_id'
        boot.write_text(VALID['boot_id'] + '\n')
        return path, boot, raw

    def env(self):
        return {'AEGIS_AUTO_LOCAL_NONCE': VALID['nonce'], 'AEGIS_AUTO_LOCAL_VM': VALID['vm'],
                'AEGIS_EXPECTED_SOURCE_SHA': VALID['source_sha']}

    def test_guest_binding_names_attestation_nonce_and_this_boot(self):
        with home_scratch() as scratch:
            path, boot, raw = self.attestation(scratch)
            with mock.patch.object(helper, 'ATTESTATION', path), \
                 mock.patch.object(helper, 'BOOT_ID', boot), \
                 mock.patch.dict(os.environ, self.env(), clear=True):
                binding = helper.attested_boot_binding()
            self.assertEqual(binding, {'attestation_sha256': sha(raw),
                                       'attestation_signature_sha256': sha(b's' * 64),
                                       'nonce': VALID['nonce'], 'boot_id': VALID['boot_id']})
            for key, value in (('AEGIS_AUTO_LOCAL_NONCE', 'e' * 32),
                               ('AEGIS_AUTO_LOCAL_VM', 'other'),
                               ('AEGIS_EXPECTED_SOURCE_SHA', 'd' * 40)):
                with self.subTest(key=key), mock.patch.object(helper, 'ATTESTATION', path), \
                     mock.patch.object(helper, 'BOOT_ID', boot), \
                     mock.patch.dict(os.environ, dict(self.env(), **{key: value}), clear=True), \
                     self.assertRaisesRegex(RuntimeError, 'attested_boot_binding_refused'):
                    helper.attested_boot_binding()
            boot.write_text('00000000-0000-0000-0000-000000000009\n')
            with mock.patch.object(helper, 'ATTESTATION', path), \
                 mock.patch.object(helper, 'BOOT_ID', boot), \
                 mock.patch.dict(os.environ, self.env(), clear=True), \
                 self.assertRaisesRegex(RuntimeError, 'attested_boot_binding_refused'):
                helper.attested_boot_binding()

    def test_guest_retain_writes_the_binding_into_the_candidate(self):
        run_id = str(int.from_bytes(os.urandom(6), 'big'))
        prefix = Path('/tmp/aegis-auto-' + run_id + '-1')
        made = []
        try:
            for folder, label, bound in helper.STAGES:
                stage = Path(str(prefix) + '-' + folder)
                if not stage.exists():
                    stage.mkdir(mode=0o700)
                    made.append(stage)
                mode = 'build' if folder == 'build-receipts' else folder
                (stage / 'lane-stage-complete.json').write_text(json.dumps(
                    {'status': 'pass_scoped_' + mode, 'release_acceptance': False}))
                status = ('expected_original_causal_refusal' if label == 'original-causal'
                          else 'pass')
                (stage / (label + '.receipt.json')).write_text(json.dumps(
                    {'status': status, 'bound_seconds': bound, 'elapsed_seconds': 1,
                     'release_acceptance': False}))
            with home_scratch() as scratch:
                path, boot, raw = self.attestation(scratch)
                destination = Path(scratch) / 'success'
                destination.mkdir(mode=0o700)

                def retainer(_path):
                    return {'main': lambda: (destination / 'native39-success.json')
                            .write_text('{}')}
                with mock.patch.object(helper, 'guest_admission'), \
                     mock.patch.object(helper.os, 'geteuid', return_value=0), \
                     mock.patch.object(helper.runpy, 'run_path', side_effect=retainer), \
                     mock.patch.object(helper, 'ATTESTATION', path), \
                     mock.patch.object(helper, 'BOOT_ID', boot), \
                     mock.patch.dict(os.environ, self.env(), clear=True):
                    helper.guest_retain(types.SimpleNamespace(
                        run_id=run_id, attempt='1', destination=str(destination)))
                candidate = json.loads((destination / 'local-six-stage-candidate.json')
                                       .read_text())
                self.assertEqual((candidate['attestation_sha256'], candidate['nonce'],
                                  candidate['boot_id']),
                                 (sha(raw), VALID['nonce'], VALID['boot_id']))
        finally:
            import shutil
            for stage in made:
                shutil.rmtree(stage, ignore_errors=True)

    def test_host_extract_verifies_the_binding_against_the_signed_attestation(self):
        with home_scratch() as scratch:
            out = Path(scratch)
            raw = self.write_signed(out / 'attestation.json', dict(VALID))
            signature = (out / 'attestation.sig').read_bytes()
            candidate = {'schema': 'aegis_auto_kvm_preadmission_candidate_v1',
                         'attestation_sha256': sha(raw),
                         'attestation_signature_sha256': sha(signature),
                         'nonce': VALID['nonce'], 'boot_id': VALID['boot_id'],
                         'vm': VALID['vm'], 'source_sha': VALID['source_sha']}
            path = out / 'candidate.json'
            patches = (mock.patch.object(helper, 'PUBLIC_KEY', self.public),
                       mock.patch.object(helper, 'OPENSSL', OPENSSL))
            for patcher in patches:
                patcher.start()
            self.addCleanup(mock.patch.stopall)
            self.assertEqual(helper.verify_success_boot_binding(out, path),
                             'no_success_candidate')
            path.write_text(json.dumps(candidate))
            self.assertEqual(helper.verify_success_boot_binding(out, path), 'verified')
            for key, value in (('attestation_sha256', '0' * 64),
                               ('attestation_signature_sha256', '0' * 64),
                               ('nonce', 'e' * 32),
                               ('boot_id', '00000000-0000-0000-0000-000000000009'),
                               ('vm', 'other'), ('source_sha', 'd' * 40), ('schema', 'x')):
                path.write_text(json.dumps(dict(candidate, **{key: value})))
                with self.subTest(key=key), \
                     self.assertRaisesRegex(RuntimeError, 'stopped_success_boot_binding_refused'):
                    helper.verify_success_boot_binding(out, path)


class HostStoppedClauseTests(DynamicKeyMixin, unittest.TestCase, FixtureMixin):
    """Review finding 5: every host-stopped clause refuses on its own."""

    def setUp(self):
        self.scratch = home_scratch()
        self.addCleanup(self.scratch.cleanup)
        self.base, self.out, self.directory = self.make_out(self.scratch.name)
        self.identity = self.disk(self.directory)
        record = {'schema': helper.PREFLIGHT_SCHEMA, 'vm': helper.EXACT_VM,
                  'source_sha': 'a' * 40, 'observed_status': 'Stopped', 'observed_epoch': 90,
                  'helper_sha256': sha(helper_path.read_bytes()), **self.identity}
        self.preflight_raw = (json.dumps(record, sort_keys=True) + '\n').encode()
        (self.out / 'preflight.json').write_bytes(self.preflight_raw)
        self.armed = {'schema': helper.WATCHDOG_SCHEMA, 'vm': helper.EXACT_VM,
                      'deadline_epoch': 120, 'stop_unit': STOP_UNIT, 'qemu_unit': QEMU_UNIT}
        (self.out / 'watchdog.json').write_text(json.dumps(self.armed) + '\n')
        self.request_raw = self.write_signed(self.out / 'stop-request.json', {
            'schema': helper.REQUEST_SCHEMA, 'nonce': '1' * 32})

    def receipt(self, **changes):
        value = {'schema': helper.STOPPED_SCHEMA, 'vm': helper.EXACT_VM, 'status': 'Stopped',
                 'deadline_epoch': 120, 'preflight_sha256': sha(self.preflight_raw),
                 'trigger': 'signed_request', 'stop_request_sha256': sha(self.request_raw),
                 'stop_unit': STOP_UNIT, 'qemu_unit': QEMU_UNIT,
                 'disk_identity': self.identity, 'release_acceptance': False}
        value.update(changes)
        for name in ('stopped.json', 'stopped.sig', 'host-stopped.json'):
            (self.out / name).unlink(missing_ok=True)
        self.write_signed(self.out / 'stopped.json', value)

    def run_stopped(self, *extra):
        patches = (mock.patch.object(helper.sys, 'platform', 'linux'),
                   mock.patch.object(helper.os, 'geteuid', return_value=1000),
                   mock.patch.object(helper, 'EXACT_BASE', self.base),
                   mock.patch.object(helper, 'load_config', return_value=(
                       {'vm_directory': str(self.directory)}, 'c' * 64)),
                   mock.patch.object(helper, 'require_stopped'),
                   mock.patch.object(helper, 'host_disk_identity', return_value=self.identity),
                   mock.patch.object(helper, 'unit_active', return_value=False),
                   mock.patch.object(helper, 'PUBLIC_KEY', self.public),
                   mock.patch.object(helper, 'OPENSSL', OPENSSL),
                   mock.patch('builtins.print'), *extra)
        for patcher in patches:
            patcher.start()
        try:
            helper.host_stopped(types.SimpleNamespace(vm=helper.EXACT_VM, run_dir=str(self.out)))
        finally:
            for patcher in reversed(patches):
                patcher.stop()

    def test_valid_signed_request_and_qemu_inactive_pass(self):
        self.receipt()
        self.run_stopped()
        self.receipt(trigger='qemu_inactive', stop_request_sha256=None)
        self.run_stopped()

    def test_each_receipt_clause(self):
        cases = ({'schema': 'other'}, {'vm': 'other'}, {'status': 'Running'},
                 {'deadline_epoch': 121}, {'preflight_sha256': '0' * 64},
                 {'stop_unit': 'aegis-kvm-stop-' + '9' * 32 + '.service'},
                 {'qemu_unit': 'aegis-kvm-qemu-' + '9' * 32 + '.service'},
                 {'trigger': 'manual', 'stop_request_sha256': None},
                 {'disk_identity': dict(self.disk(self.directory), disk_ino=99)},
                 {'release_acceptance': None})
        for changes in cases:
            self.receipt(**changes)
            with self.subTest(changes=list(changes)), \
                 self.assertRaisesRegex(RuntimeError, 'actual_stopped_same_disk_required'):
                self.run_stopped()

    def test_request_binding_and_deadline_null_rule(self):
        self.receipt(stop_request_sha256='0' * 64)
        with self.assertRaisesRegex(RuntimeError, 'signed_stop_request_binding_changed'):
            self.run_stopped()
        for trigger in ('deadline', 'host_floor', 'qemu_inactive'):
            self.receipt(trigger=trigger)
            with self.subTest(trigger=trigger), \
                 self.assertRaisesRegex(RuntimeError, 'deadline_stop_request_binding_refused'):
                self.run_stopped()

    def test_require_stopped_running_unit_and_preflight_disk(self):
        self.receipt()
        with self.assertRaisesRegex(RuntimeError, 'actual_stopped_same_disk_required'):
            self.run_stopped(mock.patch.object(helper, 'require_stopped', side_effect=RuntimeError(
                'actual_stopped_same_disk_required')))
        with self.assertRaisesRegex(RuntimeError, 'actual_stopped_same_disk_required'):
            self.run_stopped(mock.patch.object(helper, 'unit_active', return_value=True))
        # host-stopped's own same_disk(identity, preflight) clause, isolated
        # from check_preflight's equivalent check.
        other = dict(json.loads(self.preflight_raw), disk_ino=98)
        with self.assertRaisesRegex(RuntimeError, 'actual_stopped_same_disk_required'):
            self.run_stopped(mock.patch.object(helper, 'check_preflight',
                                               return_value=(self.preflight_raw, other)))


class GuestAdmissionClauseTests(unittest.TestCase):
    """Review finding 5: each guest_admission clause refuses on its own."""

    def setUp(self):
        self.scratch = home_scratch()
        self.addCleanup(self.scratch.cleanup)
        root = Path(self.scratch.name).resolve() / 'repo'
        here = root / 'scripts/qa/auto-native'
        security = root / 'scripts/security'
        here.mkdir(parents=True)
        security.mkdir(parents=True)
        (root / 'product').mkdir()
        (here / 'frozen.py').write_text('x = 1\n')
        self.pins = {}
        for index in range(232):
            path = root / 'product' / ('f%03d' % index)
            path.write_text(str(index))
            self.pins['product/f%03d' % index] = sha(path.read_bytes())
        (here / 'cohort-source-binding-r10.json').write_text('{}')
        self.selection = {'cohort_receipt_sha256': sha(b'{}'), 'source_pins': dict(self.pins)}
        self.write_selection()
        (here / 'recipe-source-custody-r10.json').write_text(json.dumps({
            'schema': 1, 'dispatch_admitted': False, 'accepted_native_evidence': None,
            'frozen_recipe_sha256': {'scripts/qa/auto-native/frozen.py': sha(b'x = 1\n')}}))
        (here / 'validate-cohort-r10.py').write_text(
            "import os\ndef verify():\n    if os.environ.get('KVM_TEST_VALIDATOR'):\n"
            "        raise RuntimeError('validator_refused')\n")
        (security / 'run-installer-auto-native-ci-r10.py').write_text(
            "import os\ndef disposable_boundary():\n    if os.environ.get('KVM_TEST_BOUNDARY'):\n"
            "        raise RuntimeError('boundary_refused')\n")
        self.root, self.here = root, here
        self.head, self.dirty, self.cwd = 'a' * 40, b'', root

    def write_selection(self):
        path = Path(self.scratch.name).resolve() / 'repo/scripts/security'
        (path / 'installer-auto-native-selection-r10.json').write_text(json.dumps(self.selection))

    def admit(self, env=None):
        def git(argv, **_kwargs):
            return self.head.encode() + b'\n' if 'rev-parse' in argv else self.dirty
        environment = {'AEGIS_AUTO_DISPOSABLE_CI': 'linux-local-kvm',
                       'AEGIS_EXPECTED_SOURCE_SHA': 'a' * 40, **(env or {})}
        with mock.patch.dict(os.environ, environment, clear=True), \
             mock.patch.object(helper.sys, 'platform', 'linux'), \
             mock.patch.object(helper.os, 'geteuid', return_value=0), \
             mock.patch.object(helper, 'ROOT', self.root), \
             mock.patch.object(helper, 'HERE', self.here), \
             mock.patch.object(helper, 'CUSTODY', self.here / 'recipe-source-custody-r10.json'), \
             mock.patch.object(helper, 'CONTROLLER',
                               self.root / 'scripts/security/run-installer-auto-native-ci-r10.py'), \
             mock.patch.object(helper.Path, 'cwd', return_value=self.cwd), \
             mock.patch.object(helper, 'command', side_effect=git):
            helper.guest_admission('native')

    def test_baseline_passes(self):
        self.admit()

    def test_each_clause(self):
        def cwd():
            self.cwd = self.root / 'product'

        def head():
            self.head = 'b' * 40

        def dirty():
            self.dirty = b' M product/f000\n'

        def frozen():
            (self.here / 'frozen.py').write_text('x = 2\n')

        def cohort():
            (self.here / 'cohort-source-binding-r10.json').write_text('{"x": 1}')

        def roster():
            del self.selection['source_pins']['product/f000']
            self.write_selection()

        def pin():
            (self.root / 'product/f001').write_text('changed')
        cases = ((cwd, None, 'guest_checkout_cwd_refused'),
                 (head, None, 'exact_guest_source_commit_required'),
                 (dirty, None, 'clean_guest_source_required'),
                 (frozen, None, 'frozen_recipe_source_changed'),
                 (cohort, None, 'cohort_receipt_binding_changed'),
                 (roster, None, 'exact_product_pin_count_required'),
                 (pin, None, 'product_source_pin_changed'),
                 (None, {'KVM_TEST_VALIDATOR': '1'}, 'validator_refused'),
                 (None, {'KVM_TEST_BOUNDARY': '1'}, 'boundary_refused'))
        for mutate, env, reason in cases:
            self.setUp()
            if mutate:
                mutate()
            with self.subTest(reason=reason), self.assertRaisesRegex(RuntimeError, reason):
                self.admit(env)
        self.setUp()
        self.head = 'Z' * 40
        with self.assertRaisesRegex(RuntimeError, 'exact_guest_source_commit_required'):
            self.admit({'AEGIS_EXPECTED_SOURCE_SHA': 'Z' * 40})


class KeyGuardTests(DynamicKeyMixin, unittest.TestCase):
    def test_a_valid_key_under_the_resolved_tmp_is_refused(self):
        directory = Path(tempfile.mkdtemp(prefix='aegis-kvm-tmpkey-', dir=os.path.realpath('/tmp')))
        try:
            key, public = test_key(directory)
            with mock.patch.object(helper, 'KEY', key), \
                 mock.patch.object(helper, 'PUBLIC_KEY', public), \
                 mock.patch.object(helper, 'OPENSSL', OPENSSL), \
                 self.assertRaisesRegex(RuntimeError, 'private_host_signing_key_required'):
                helper.sign(b'payload\n')
        finally:
            import shutil
            shutil.rmtree(directory, ignore_errors=True)


class SurvivorClosingTests(DynamicKeyMixin, unittest.TestCase, FixtureMixin):
    """Mutation survivors of r1: each case isolates one remaining clause."""

    def test_controller_payload_shape_signature_length_and_pid_type(self):
        clause = ControllerClauseCoverageTests('test_freshly_signed_baseline_passes')
        case = KvmBoundaryTests('test_pinned_host_signature_and_identity_pass')
        case.setUp()
        listed = [sorted(VALID)]
        case.raw = canonical(listed)
        case.signature = self.sign(case.raw)
        with mock.patch.object(controller, 'LINUX_KVM_ATTESTATION_PUBLIC_KEY', self.public), \
             self.assertRaisesRegex(RuntimeError, 'kvm_disposable_signed_payload_refused'):
            case.check()
        case.raw = None
        for signature in (b'', SIGNATURE[:63], SIGNATURE + b'x'):
            case.signature = signature
            with self.subTest(length=len(signature)), \
                 self.assertRaisesRegex(RuntimeError, r'^kvm_disposable_signed_payload_refused$'):
                case.check()
        clause.key, clause.public = self.key, self.public
        with self.assertRaisesRegex(RuntimeError, 'kvm_disposable_attestation_refused'):
            clause.run_case(dict(VALID, qemu_main_pid=4242.0))

    def test_guest_admission_platform_custody_schema_and_symlinks(self):
        case = GuestAdmissionClauseTests('test_baseline_passes')
        case.setUp()
        self.addCleanup(case.doCleanups)
        with mock.patch.object(helper.sys, 'platform', 'darwin'), \
             mock.patch.dict(os.environ, {'AEGIS_AUTO_DISPOSABLE_CI': 'linux-local-kvm'}, clear=True), \
             self.assertRaisesRegex(RuntimeError, 'truthful_kvm_disposable_marker_required'):
            helper.guest_admission('native')
        custody = json.loads((case.here / 'recipe-source-custody-r10.json').read_text())
        (case.here / 'recipe-source-custody-r10.json').write_text(json.dumps(dict(custody, schema=2)))
        with self.assertRaisesRegex(RuntimeError, 'false_null_preadmission_custody_required'):
            case.admit()
        (case.here / 'recipe-source-custody-r10.json').write_text(json.dumps(custody))
        frozen = case.here / 'frozen.py'
        (case.here / 'frozen-real.py').write_text('x = 1\n')
        frozen.unlink()
        frozen.symlink_to('frozen-real.py')
        with self.assertRaisesRegex(RuntimeError, 'frozen_recipe_source_changed'):
            case.admit()
        frozen.unlink()
        frozen.write_text('x = 1\n')
        pin = case.root / 'product/f002'
        (case.root / 'product/f002-real').write_text('2')
        pin.unlink()
        pin.symlink_to('f002-real')
        with self.assertRaisesRegex(RuntimeError, 'product_source_pin_changed'):
            case.admit()

    def test_host_stopped_requires_the_exact_watchdog_receipt(self):
        case = HostStoppedClauseTests('test_valid_signed_request_and_qemu_inactive_pass')
        case.key, case.public = self.key, self.public
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.receipt()
        for changes in ({'schema': 'other'}, {'vm': 'other'}):
            (case.out / 'watchdog.json').write_text(json.dumps(dict(case.armed, **changes)) + '\n')
            with self.subTest(changes=changes), \
                 self.assertRaisesRegex(RuntimeError, 'exact_stop_actor_receipt_required'):
                case.run_stopped()

    def test_check_watchdog_record_clauses(self):
        with home_scratch() as scratch:
            _base, out, directory = self.make_out(scratch)
            raw = HostGateTests.preflight(self, out, directory)
            for changes in ({'schema': 'other'}, {'vm': 'other'}, {'preflight_sha256': '0' * 64},
                            {'stop_unit': 'aegis-kvm-stop-x.service'},
                            {'qemu_unit': 'aegis-kvm-qemu-x.service'},
                            {'deadline_epoch': 4600.0}, {'actor_program': ['/bin/true']}):
                for name in ('watchdog.json', 'watchdog.actor.py'):
                    (out / name).unlink(missing_ok=True)
                _armed_raw, record = HostGateTests.armed(self, out, raw, 4600)
                record.update(changes)
                if 'actor_program' not in changes:
                    # Keep the program consistent so only the targeted clause refuses.
                    record['actor_program'] = helper.actor_program(
                        out, record['preflight_sha256'] if 'preflight_sha256' not in changes
                        else sha(raw), record['stop_unit'], record['qemu_unit'],
                        record['deadline_epoch'])
                (out / 'watchdog.json').write_text(json.dumps(record) + '\n')
                with self.subTest(changes=list(changes)), \
                     mock.patch.object(helper.time, 'time', return_value=1000), \
                     mock.patch.object(helper, 'observe_unit', return_value=({}, 7)), \
                     mock.patch.object(helper, 'require_actor_properties'), \
                     self.assertRaisesRegex(RuntimeError, 'independent_stop_watchdog_required'):
                    helper.check_watchdog(out, raw)

    def test_third_boot_exit_codes_status_and_step_each_refuse(self):
        readiness = ReadinessTests('test_readiness_requires_the_verified_third_boot_in_this_boot')
        lines = ['x86_64', VALID['boot_id'], 'a' * 40, 'clean']
        step = ReadinessTests.STEP

        def write(out, prepare_exit=0, prepare_status='networkless_initrd_reboot_pending',
                  attest_exit=0, attest_step=step, prepare=True):
            preparation = {'status': prepare_status}
            if prepare:
                (out / 'third.prepare.r1.json').write_text(json.dumps(
                    {'exit': prepare_exit, 'step': step, 'receipt': preparation}))
            (out / 'third.attest.r1.json').write_text(json.dumps(
                {'exit': attest_exit, 'step': attest_step,
                 'receipt': {'status': 'networkless_boot_component_verified',
                             'identity': {'boot_id': VALID['boot_id']}},
                 'args': {'prepared': preparation}}))
        cases = {'no_prepare': {'prepare': False}, 'prepare_exit': {'prepare_exit': 1},
                 'attest_exit': {'attest_exit': 1}, 'prepare_status': {'prepare_status': 'other'},
                 'step_differs': {'attest_step': 'scripts/qa/auto-native/other.py'}}
        for name, values in cases.items():
            with self.subTest(case=name), \
                 self.assertRaisesRegex(RuntimeError, 'verified_third_boot_required'):
                readiness.run_readiness(FakeGuest(lines), third=lambda out, v=values: write(out, **v))

    def test_readiness_identity_line_signature_readback_and_source_shape(self):
        readiness = ReadinessTests('test_readiness_writes_exact_controller_attestation')
        with self.assertRaisesRegex(RuntimeError, 'fresh_ssh_guest_identity_refused'):
            readiness.run_readiness(FakeGuest(['x86_64', VALID['boot_id'], 'a' * 40, 'dirty']))

        class SignatureCorrupt(FakeGuest):
            def __call__(self, config, remote, **kwargs):
                value = super().__call__(config, remote, **kwargs)
                return value + b'!' if remote.endswith('attestation.sig') else value
        with self.assertRaisesRegex(RuntimeError, 'guest_attestation_readback_refused'):
            readiness.run_readiness(SignatureCorrupt(['x86_64', VALID['boot_id'], 'a' * 40,
                                                      'clean']))
        state = ReadinessTests.state
        with mock.patch.object(ReadinessTests, 'state', lambda self_, o, d, dl: dict(
                state(self_, o, d, dl), preflight={'source_sha': 'Z' * 40})), \
             self.assertRaisesRegex(RuntimeError, 'same_stopped_vm_preflight_required'):
            readiness.run_readiness(FakeGuest(['x86_64', VALID['boot_id'], 'Z' * 40, 'clean']),
                                    source_sha='Z' * 40)

    def test_running_guest_rereads_qemu_properties_and_start_receipt(self):
        with home_scratch() as scratch:
            _base, out, directory = self.make_out(scratch)
            raw = HostGateTests.preflight(self, out, directory)
            watchdog_raw, armed = HostGateTests.armed(self, out, raw, 5000)
            good = HostGateTests.running_fixture(self, out, directory, raw, watchdog_raw, armed)
            config = {'vm_directory': str(directory), 'qemu_argv': ['qemu']}
            qmp = mock.Mock(return_value={'running': True})
            base = (mock.patch.object(helper, 'observe_unit',
                                      return_value=({'InvocationID': '9' * 32}, 4242)),
                    mock.patch.object(helper, 'qmp_identity', return_value=Path('/q')),
                    mock.patch.object(helper, 'qmp', qmp),
                    mock.patch.object(helper, 'host_disk_identity', return_value=self.disk(directory)))
            self.addCleanup(mock.patch.stopall)
            for patcher in base:
                patcher.start()
            with mock.patch.object(helper, 'require_qemu_properties',
                                   side_effect=RuntimeError('qemu_unit_properties_refused')), \
                 self.assertRaisesRegex(RuntimeError, 'qemu_unit_properties_refused'):
                helper.require_running(out, config, raw, watchdog_raw, armed)
            for changes in ({'schema': 'x'}, {'vm': 'x'}, {'qemu_unit': 'x'},
                            {'preflight_sha256': '0' * 64}, {'watchdog_sha256': '0' * 64},
                            {'deadline_epoch': 5001}):
                (out / 'start.json').write_text(json.dumps(dict(good, **changes)) + '\n')
                with self.subTest(changes=list(changes)), \
                     mock.patch.object(helper, 'require_qemu_properties'), \
                     self.assertRaisesRegex(RuntimeError, 'exact_start_receipt_required'):
                    helper.require_running(out, config, raw, watchdog_raw, armed)
            (out / 'start.json').write_text(json.dumps(good) + '\n')
            with mock.patch.object(helper, 'require_qemu_properties'), \
                 mock.patch.object(helper, 'host_disk_identity',
                                   return_value=dict(self.disk(directory), disk_ino=77)), \
                 self.assertRaisesRegex(RuntimeError, 'kvm_disk_identity_changed'):
                helper.require_running(out, config, raw, watchdog_raw, armed)

    def preflight_patches(self, config, identity, sums, **extra):
        values = {'source_identity': None, 'toolkit': ({}, '7' * 64), 'host_free': 30 << 30,
                  'host_boot_id': VALID['host_boot_id'], 'require_stopped': None,
                  'require_never_started': None, 'require_seed_and_resolver': None}
        values.update(extra)
        patches = [mock.patch.object(helper.sys, 'platform', 'linux'),
                   mock.patch.object(helper.os, 'geteuid', return_value=1000),
                   mock.patch.object(helper, 'run_dir', return_value=Path('/x')),
                   mock.patch.object(helper, 'load_config', return_value=(config, 'c' * 64)),
                   mock.patch.object(helper, 'file_sha', side_effect=lambda p: sums[str(p)]),
                   mock.patch.object(helper, 'host_disk_identity', return_value=identity),
                   mock.patch.object(helper, 'write_once'), mock.patch('builtins.print')]
        for name, value in values.items():
            if isinstance(value, BaseException):
                patches.append(mock.patch.object(helper, name, side_effect=value))
            else:
                patches.append(mock.patch.object(helper, name, return_value=value))
        return patches

    def test_preflight_remaining_clauses(self):
        config = {'toolkit_manifest_sha256': '7' * 64, 'qemu_system': '/q', 'ovmf_code': '/o',
                  'qemu_system_sha256': 'q', 'ovmf_code_sha256': 'o', 'vm_directory': '/d'}
        identity = self.disk(Path('/d'))
        sums = {'/q': 'q', '/o': 'o', identity['base_image_path']: helper.IMAGE_SHA256}
        args = types.SimpleNamespace(vm=helper.EXACT_VM, source_sha='a' * 40,
                                     source_root=str(ROOT), run_dir='/x')
        cases = (
            ({}, dict(sums, **{'/q': 'x'}), {}, 'admitted_kvm_toolkit_changed'),
            ({}, dict(sums, **{'/o': 'x'}), {}, 'admitted_kvm_toolkit_changed'),
            ({}, sums, {'require_seed_and_resolver': RuntimeError('kvm_seed_or_resolver_changed')},
             'kvm_seed_or_resolver_changed'),
            ({'source_sha': 'Z' * 40}, sums, {}, 'exact_source_required'),
            ({}, sums, {'host_disk_identity': dict(identity, vm_config_sha256='9' * 64)},
             'kvm_vm_config_changed'),
        )
        for arg_changes, observed, extra, reason in cases:
            patches = self.preflight_patches(config, extra.pop('host_disk_identity', identity),
                                             observed, **extra)
            for patcher in patches:
                patcher.start()
            try:
                with self.subTest(reason=reason), self.assertRaisesRegex(RuntimeError, reason):
                    helper.host_preflight(types.SimpleNamespace(**dict(vars(args), **arg_changes)))
            finally:
                for patcher in reversed(patches):
                    patcher.stop()

    def test_key_custody_type_links_and_checkout(self):
        with home_scratch() as scratch:
            key, public = test_key(scratch)
            directory_key = key.parent / 'dir.key'
            directory_key.mkdir(mode=0o700)
            alias = key.parent / 'hard.key'
            os.link(key, alias)
            # A single-link non-regular key (a socket): only the S_ISREG clause.
            socket_key = key.parent / 'sock.key'
            listener = socket.socket(socket.AF_UNIX)
            self.addCleanup(listener.close)
            listener.bind(str(socket_key))
            socket_key.chmod(0o400)
            for candidate in (directory_key, alias, socket_key, key):
                with self.subTest(candidate=candidate.name), \
                     mock.patch.object(helper, 'KEY', candidate), \
                     mock.patch.object(helper, 'PUBLIC_KEY', public), \
                     mock.patch.object(helper, 'OPENSSL', OPENSSL), \
                     self.assertRaisesRegex(RuntimeError, 'private_host_signing_key_required'):
                    helper.sign(b'payload\n')
            os.unlink(alias)
            checkout = Path(scratch).resolve()
            with mock.patch.object(helper, 'KEY', key), \
                 mock.patch.object(helper, 'PUBLIC_KEY', public), \
                 mock.patch.object(helper, 'OPENSSL', OPENSSL), \
                 mock.patch.object(helper, 'ROOT', checkout), \
                 mock.patch.object(helper, 'HERE', checkout / 'scripts' / 'qa' / 'auto-native'), \
                 self.assertRaisesRegex(RuntimeError, 'private_host_signing_key_required'):
                helper.sign(b'payload\n')

    def test_stop_actor_identity_units_config_and_stopped_proof(self):
        for changes, reason in ((('schema', 'x'), 'pinned_stop_identity_required'),):
            case = StopActorTests('test_partial_request_still_stops_at_deadline_and_retains_refusal')
            case.setUp()
            self.addCleanup(case.doCleanups)
            record = json.loads(case.preflight_raw)
            record[changes[0]] = changes[1]
            raw = (json.dumps(record, sort_keys=True) + '\n').encode()
            (case.out / 'preflight.json').write_bytes(raw)
            case.args.preflight_sha = sha(raw)
            with mock.patch.object(helper.sys, 'platform', 'linux'), \
                 self.assertRaisesRegex(RuntimeError, reason):
                helper.kvm_stop(case.args)
        case = StopActorTests('test_partial_request_still_stops_at_deadline_and_retains_refusal')
        case.setUp()
        self.addCleanup(case.doCleanups)
        with mock.patch.object(helper.sys, 'platform', 'darwin'), \
             self.assertRaisesRegex(RuntimeError, 'linux_kvm_stop_required'):
            helper.kvm_stop(case.args)
        for name, value in (('unit', 'aegis-kvm-stop-x.service'),
                            ('qemu_unit', 'aegis-kvm-qemu-x.service')):
            args = types.SimpleNamespace(**dict(vars(case.args), **{name: value}))
            with self.subTest(name=name), mock.patch.object(helper.sys, 'platform', 'linux'), \
                 self.assertRaisesRegex(RuntimeError, 'exact_kvm_units_required'):
                helper.kvm_stop(args)
        record = json.loads(case.preflight_raw)
        raw = (json.dumps(dict(record, vm_config_sha256='9' * 64), sort_keys=True) + '\n').encode()
        (case.out / 'preflight.json').write_bytes(raw)
        args = types.SimpleNamespace(**dict(vars(case.args), preflight_sha=sha(raw)))
        patches = case.patches()
        for patcher in patches:
            patcher.start()
        try:
            with self.assertRaisesRegex(RuntimeError, 'kvm_vm_config_changed'):
                helper.kvm_stop(args)
            (case.out / 'preflight.json').write_bytes(case.preflight_raw)
            for stopped in ((False, True), (True, False)):
                with self.subTest(stopped=stopped), \
                     mock.patch.object(helper, 'stopped_state', return_value=stopped), \
                     self.assertRaisesRegex(RuntimeError, 'actual_stopped_same_disk_required'):
                    helper.kvm_stop(case.args)
            case.clock[0] = 100.0
            helper.kvm_stop(case.args)
            stopped = case.out / 'stopped.json'
            receipt = json.loads(stopped.read_text())
            for changes in ({'schema': 'other'}, {'deadline_epoch': 121}):
                stopped.unlink()
                (case.out / 'stopped.sig').unlink()
                helper.write_signed(stopped, dict(receipt, **changes))
                with self.subTest(restart=list(changes)), \
                     self.assertRaisesRegex(RuntimeError, 'signed_host_stop_receipt_required'):
                    helper.kvm_stop(case.args)
        finally:
            for patcher in reversed(patches):
                patcher.stop()

    def test_guest_retain_rechecks_every_stage_receipt(self):
        run_id = str(int.from_bytes(os.urandom(6), 'big'))
        prefix = '/tmp/aegis-auto-' + run_id + '-1'
        import shutil

        def clear():
            for folder, _label, _bound in helper.STAGES:
                path = Path(prefix + '-' + folder)
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
                elif path.exists() or path.is_symlink():
                    path.unlink()

        def build(mutate=None):
            clear()
            for folder, label, bound in helper.STAGES:
                stage = Path(prefix + '-' + folder)
                if not stage.exists():
                    stage.mkdir(mode=0o700)
                mode = 'build' if folder == 'build-receipts' else folder
                (stage / 'lane-stage-complete.json').write_text(json.dumps(
                    {'status': 'pass_scoped_' + mode, 'release_acceptance': False}))
                receipt = {'status': ('expected_original_causal_refusal'
                                      if label == 'original-causal' else 'pass'),
                           'bound_seconds': bound, 'elapsed_seconds': 1,
                           'release_acceptance': False}
                if mutate and folder == 'lists':
                    mutate(stage, receipt)
                    if getattr(mutate, 'replaces', False):
                        continue
                (stage / (label + '.receipt.json')).write_text(json.dumps(receipt))

        def mode(stage, _receipt):
            stage.chmod(0o750)

        def not_directory(stage, _receipt):
            shutil.rmtree(stage)
            stage.write_text('')
            stage.chmod(0o600)
        not_directory.replaces = True

        def complete(stage, _receipt):
            (stage / 'lane-stage-complete.json').write_text('{"status": "x"}')
        cases = {'mode': mode, 'not_directory': not_directory, 'complete': complete,
                 'status': lambda s, r: r.update(status='failed'),
                 'bound': lambda s, r: r.update(bound_seconds=101),
                 'elapsed_type': lambda s, r: r.update(elapsed_seconds='1'),
                 'elapsed_bound': lambda s, r: r.update(elapsed_seconds=101),
                 'acceptance': lambda s, r: r.update(release_acceptance=None)}
        try:
            with home_scratch() as scratch:
                destination = Path(scratch)
                common = (mock.patch.object(helper, 'guest_admission'),
                          mock.patch.dict(os.environ, {}),
                          mock.patch.object(helper.runpy, 'run_path', side_effect=AssertionError(
                              'retainer reached')))
                for patcher in common:
                    patcher.start()
                self.addCleanup(mock.patch.stopall)
                build()
                with mock.patch.object(helper.os, 'geteuid', return_value=1000), \
                     self.assertRaisesRegex(RuntimeError, 'root_retainer_required'):
                    helper.guest_retain(types.SimpleNamespace(run_id=run_id, attempt='1',
                                                              destination=str(destination)))
                for run, attempt in (('x1', '1'), (run_id, 'a')):
                    with mock.patch.object(helper.os, 'geteuid', return_value=0), \
                         self.assertRaisesRegex(RuntimeError, 'numeric_run_identity_required'):
                        helper.guest_retain(types.SimpleNamespace(run_id=run, attempt=attempt,
                                                                  destination=str(destination)))
                expected = {'mode': 'private_six_stage_directory_required',
                            'not_directory': 'private_six_stage_directory_required',
                            'complete': 'six_stage_completion_required'}
                for name, mutate in cases.items():
                    build(mutate)
                    with self.subTest(case=name), \
                         mock.patch.object(helper.os, 'geteuid', return_value=0), \
                         self.assertRaisesRegex(RuntimeError, expected.get(
                             name, 'six_stage_bounded_receipt_required')):
                        helper.guest_retain(types.SimpleNamespace(
                            run_id=run_id, attempt='1', destination=str(destination)))
        finally:
            clear()

    def test_load_config_each_identity_clause(self):
        identity = HostIdentityTests('test_vm_config_must_reproduce_the_exact_qemu_argv')
        with home_scratch() as scratch:
            _base, _out, directory = self.make_out(scratch)
            config = directory / 'vm.json'
            good = identity.config(directory)
            cases = [{'schema': 'x'}, {'vm': 'x'}, {'vm_directory': '/x'},
                     {'image_sha256': '0' * 64}, {'guest_user': 'ubuntu'},
                     {'guest_arch': 'aarch64'}, {'smp': 2}, {'ssh_port': '47311'},
                     {'ssh_port': 48000}, {'toolkit_manifest_sha256': 'x'},
                     {'ssh_host_key_sha256': 'x'}]
            with mock.patch.object(helper, 'EXACT_VM_DIRECTORY', directory):
                for changes in cases:
                    value = dict(good, **changes)
                    value['qemu_argv'] = helper.qemu_argv(value)
                    config.unlink(missing_ok=True)
                    config.write_bytes(canonical(value))
                    with self.subTest(changes=changes), \
                         self.assertRaisesRegex(RuntimeError, 'exact_kvm_vm_config_required'):
                        helper.load_config(helper.EXACT_VM)
                config.unlink()
                config.write_bytes(canonical([good]))
                with self.assertRaisesRegex(RuntimeError, 'exact_kvm_vm_config_required'):
                    helper.load_config(helper.EXACT_VM)

    def start_case(self, **overrides):
        """start_vm through every pre-launch gate; returns the stopped-unit calls."""
        with home_scratch() as scratch:
            base, out, directory = self.make_out(scratch)
            raw = HostGateTests.preflight(self, out, directory)
            HostGateTests.armed(self, out, raw, 1000 + 3600)
            (directory / 'qmp.sock').write_text('')
            config = {'vm_directory': str(directory), 'qemu_system': '/q', 'ovmf_code': '/o',
                      'qemu_system_sha256': 'q', 'ovmf_code_sha256': 'o', 'qemu_argv': ['q'],
                      'lib_dir': '/l', 'module_dir': '/m'}
            stopped = []
            self.last_stopped = stopped
            sock = types.SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=os.getuid(),
                                         st_dev=1, st_ino=2)
            values = {'require_stopped': None, 'require_seed_and_resolver': None,
                      'require_actor_properties': None, 'require_qemu_properties': None,
                      'observe_unit': ({'InvocationID': '9' * 32}, 5),
                      'host_memory_available': 1 << 40, 'transient_unit': None,
                      'qmp': {'running': True}}
            values.update(overrides.pop('helper', {}))
            patches = [mock.patch.object(helper.sys, 'platform', 'linux'),
                       mock.patch.object(helper.os, 'geteuid', return_value=1000),
                       mock.patch.object(helper, 'EXACT_BASE', base),
                       mock.patch.object(helper, 'load_config', return_value=(config, 'c' * 64)),
                       mock.patch.object(helper, 'host_disk_identity',
                                         return_value=self.disk(directory)),
                       mock.patch.object(helper.time, 'time', return_value=1000),
                       mock.patch.object(helper, 'file_sha', side_effect=lambda p: overrides.get(
                           'sums', {'/q': 'q', '/o': 'o'}).get(str(p), 'm')),
                       mock.patch.object(helper.os, 'readlink',
                                         return_value=overrides.get('exe', '/q')),
                       mock.patch.object(helper.Path, 'lstat', autospec=True,
                                         side_effect=lambda path: overrides.get('sock', sock)
                                         if path.name == 'qmp.sock' else os.lstat(path)),
                       mock.patch.object(helper, 'command',
                                         side_effect=lambda argv, **k: stopped.append(argv)),
                       mock.patch('builtins.print')]
            for name, value in values.items():
                if isinstance(value, BaseException):
                    patches.append(mock.patch.object(helper, name, side_effect=value))
                else:
                    patches.append(mock.patch.object(helper, name, return_value=value))
            for patcher in patches:
                patcher.start()
            try:
                helper.start_vm(types.SimpleNamespace(vm=helper.EXACT_VM, run_dir=str(out)))
                return stopped, json.loads((out / 'start.json').read_text())
            finally:
                for patcher in reversed(patches):
                    patcher.stop()

    def test_start_vm_pre_and_post_launch_gates(self):
        stopped, record = self.start_case()
        self.assertEqual((stopped, record['invocation_id']), ([], '9' * 32))
        with self.assertRaisesRegex(RuntimeError, 'stopped_disposable_vm_required'):
            self.start_case(helper={'require_stopped': RuntimeError('stopped_disposable_vm_required')})
        self.assertEqual(self.last_stopped, [])
        for sums in ({'/q': 'x', '/o': 'o'}, {'/q': 'q', '/o': 'x'}):
            with self.subTest(sums=sums), \
                 self.assertRaisesRegex(RuntimeError, 'admitted_kvm_toolkit_changed'):
                self.start_case(sums=sums)
        regular = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=os.getuid(),
                                        st_dev=1, st_ino=2)
        foreign = types.SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=os.getuid() + 1,
                                        st_dev=1, st_ino=2)
        post = (({'exe': '/other'}, 'exact_qemu_executable_required'),
                ({'sock': regular}, 'host_qmp_boundary_missing'),
                ({'sock': foreign}, 'host_qmp_boundary_missing'),
                ({'helper': {'qmp': {'running': False}}}, 'kvm_guest_qmp_not_running'),
                ({'helper': {'observe_unit': ({'InvocationID': 'x'}, 5)}},
                 'exact_running_unit_required'),
                ({'helper': {'require_qemu_properties':
                             RuntimeError('qemu_unit_properties_refused')}},
                 'qemu_unit_properties_refused'))
        for overrides, reason in post:
            with self.subTest(reason=reason), self.assertRaisesRegex(RuntimeError, reason):
                self.start_case(**overrides)
            # Every post-launch refusal stops the QEMU unit it started.
            self.assertEqual(self.last_stopped, [['/usr/bin/sudo', '-n', '--',
                                                  '/usr/bin/systemctl', 'stop', QEMU_UNIT]])

    def test_guest_stage_closed_mode(self):
        with self.assertRaisesRegex(RuntimeError, 'closed_six_stage_mode_required'):
            helper.guest_stage(types.SimpleNamespace(mode='install', directory='/tmp/x',
                                                     build_directory=None))


class PreadmissionExitDurabilityTests(unittest.TestCase):
    """The guest transport log carries one closed refusal line, fsynced."""

    def run_helper(self, *argv):
        with tempfile.TemporaryDirectory(prefix='aegis-kvm-transport-log-') as scratch:
            log = Path(scratch) / 'native.transport.log'
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith('AEGIS_')}
            with log.open('xb') as stream:
                result = subprocess.run([sys.executable, '-I', '-B', str(helper_path), *argv],
                                        stdin=subprocess.DEVNULL, stdout=stream,
                                        stderr=stream, env=env, timeout=60, check=False)
            return result.returncode, log.read_text()

    def test_guest_stage_refusal_ends_with_one_closed_token_line(self):
        code, text = self.run_helper('guest-stage', 'native', '--directory',
                                     '/tmp/aegis-auto-1-1-native',
                                     '--build-directory', '/tmp/aegis-auto-1-1-build')
        self.assertEqual(code, 1)
        lines = text.splitlines()
        self.assertEqual(sum(line.startswith('AUTO QA stage refused: ') for line in lines), 1)
        self.assertEqual(lines[-1],
                         'AUTO QA stage refused: truthful_kvm_disposable_marker_required')

    def test_argument_errors_keep_their_exit_status_and_no_token(self):
        code, text = self.run_helper()
        self.assertEqual(code, 2)
        self.assertNotIn('AUTO QA stage refused', text)

    def test_exit_streams_fsync_both_descriptors_and_tolerate_pipes(self):
        calls = []

        def fsync(fd):
            calls.append(fd)
            raise OSError(errno.EINVAL, 'pipe')
        with mock.patch.object(helper.os, 'fsync', fsync):
            helper.sync_exit_streams()
        self.assertEqual(calls, [1, 2])

    def test_refusal_token_is_closed(self):
        token = helper.refusal_token
        self.assertEqual(token(RuntimeError('kvm_guest_restarted_or_replaced')),
                         'kvm_guest_restarted_or_replaced')
        self.assertEqual(token(RuntimeError('x /tmp/secret')), 'RuntimeError')
        self.assertEqual(token(PermissionError(13, 'no', '/root/key')), 'PermissionError')



class NativeMethodBudgetTests(unittest.TestCase):
    """r23e: method 35 (all three modes, formatter, finalize, exact re-entry)
    finished every socks-only step and was still progressing at 60 s."""

    def test_each_method_gets_the_measured_budget_inside_the_suite_cutoff(self):
        import ast
        tree = ast.parse(CONTROLLER.read_text())
        self.assertEqual(controller.NATIVE_METHOD_SECONDS, 180)
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and getattr(node.func, 'id', None) == 'owned' and len(node.args) >= 4
                 and isinstance(node.args[2], ast.BinOp)
                 and ast.unparse(node.args[2]) == "'test-' + str(index)"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(ast.unparse(calls[0].args[3]), 'min(NATIVE_METHOD_SECONDS, remaining)')
        cutoffs = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                   and [ast.unparse(t) for t in node.targets] == ['cutoff']
                   and ast.unparse(node.value) == 'time.monotonic() + 700']
        self.assertEqual(len(cutoffs), 1)

if __name__ == '__main__':
    unittest.main()
