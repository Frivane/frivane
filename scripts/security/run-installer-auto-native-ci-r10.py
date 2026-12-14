"""Owned disposable Linux CI source build, installed fixture and native tests."""
import argparse
import base64
import binascii
import fcntl
import hashlib
import json
import os
import grp
import pwd
import select
import re
import secrets
import ssl
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
import types

# Operator-site identity is configuration, never a source literal (public
# export D-09). AEGIS_QA_GUEST_USER names the Lima/KVM guest account (Lima
# mirrors the invoking operator account) and AEGIS_QA_OPERATOR_HOME the
# operator's home (default: the sudo invoker's or the caller's home).
def qa_guest_user():
    return (os.environ.get('AEGIS_QA_GUEST_USER') or os.environ.get('SUDO_USER')
            or pwd.getpwuid(os.getuid()).pw_name)


def qa_operator_home():
    if os.environ.get('AEGIS_QA_OPERATOR_HOME'):
        return os.environ['AEGIS_QA_OPERATOR_HOME']
    uid, sudo_uid = os.getuid(), os.environ.get('SUDO_UID', '')
    return pwd.getpwuid(int(sudo_uid) if uid == 0 and sudo_uid.isdigit() else uid).pw_dir


QA_GUEST_USER = qa_guest_user()
QA_GUEST_HOME = '/home/' + QA_GUEST_USER + '.guest'
QA_HOME = qa_operator_home()

SELECTION_SHA256 = '2896e26719eb7e7acbd201990b13a306d0e34c5d99e3b262a5f76900ed232391'
COHORT_RECEIPT_SHA256 = '14ab421a99a5af77bf08319adf91554b6fe4ca8d2cf9abd2d9776f13d826c093'
# Per-method bound for the 39 native methods (suite cutoff 700 s, stage 900 s).
NATIVE_METHOD_SECONDS = 180
LOCAL_ARM64_IMAGE_SHA256 = 'sha256:7df0201546f75b8bcc1044594c806c35749421ad3c9bc1be2a3ab806cfae39cc'
LOCAL_ATTESTATION_PUBLIC_KEY = (b'-----BEGIN PUBLIC KEY-----\n'
    b'MCowBQYDK2VwAyEAjq5uM6dOOUc/ASDzaCYXsw9/73KNG0hayfa8VcIPEgQ=\n'
    b'-----END PUBLIC KEY-----\n')
LOCAL_ATTESTATION_PATH = Path('/run/aegis-auto-local/attestation.json')
LOCAL_BOOT_ID_PATH = Path('/proc/sys/kernel/random/boot_id')
LOCAL_OPENSSL = '/usr/bin/openssl'
# Scoped x86_64 KVM guest on the physical Linux host .134. The run-only key
# signs from that host (scripts/qa/auto-native/run-kvm-preadmission-r10.py).
LINUX_KVM_ATTESTATION_PUBLIC_KEY = (b'-----BEGIN PUBLIC KEY-----\n'
    b'MCowBQYDK2VwAyEA0Te7JKGCGZiql/9iQOD5GiOWAVEm++SPjJ9UDEQ18Co=\n'
    b'-----END PUBLIC KEY-----\n')
LINUX_KVM_ATTESTATION_PATH = Path('/run/aegis-auto-kvm/attestation.json')
LINUX_KVM_VM = 'aegis-b03-kvm39-20261111-r24'
LINUX_KVM_VM_DIRECTORY = (QA_HOME + '/.aegis-cold-execution/'
                          'linux134-r24-20261111-8cb51ad1-reviewer_a/vm-r24')
LINUX_KVM_IMAGE_SHA256 = '6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2'
LINUX_KVM_GUEST_ARCH = 'x86_64'
LINUX_KVM_ATTESTATION_FIELDS = frozenset((
    'schema', 'vm', 'source_sha', 'boot_id', 'nonce', 'deadline_epoch',
    'host_readiness_sha256', 'stop_unit', 'qemu_unit', 'qemu_invocation_id',
    'qemu_main_pid', 'qmp_dev', 'qmp_ino', 'host_boot_id', 'guest_arch',
    'image_sha256', 'vm_directory', 'disk_path', 'disk_dev', 'disk_ino',
    'vm_config_sha256', 'ssh_host_key_sha256'))

MODULES = (
    'profile_auto',
    'profile_auto_activation',
    'profile_auto_active_service',
    'profile_auto_backend',
    'profile_auto_backend_integration_tests',
    'profile_auto_capture',
    'profile_auto_finalized_stop',
    'profile_auto_guardian',
    'profile_auto_install_receipt',
    'profile_auto_launch_service',
    'profile_auto_namespace',
    'profile_auto_pid1',
    'profile_auto_prepare',
    'profile_auto_prepare_admission',
    'profile_auto_publication',
    'profile_auto_receipt_admission_tests',
    'profile_auto_receipt_store',
    'profile_auto_render',
    'profile_auto_runtime_identity',
    'profile_auto_socks',
    'profile_auto_runtime_publication',
    'profile_auto_runtime_state',
    'profile_auto_stage_authority',
    'profile_auto_state_context',
    'profile_auto_state_publication',
    'profile_auto_stop_service',
    'profile_auto_stopped_service',
    'profile_auto_stderr_drain',
    'profile_auto_store_context',
    'profile_auto_transaction',
    'profile_auto_transaction_cli',
    'profile_auto_unit_binding',
    'profile_auto_unit_namespace',
    'profile_auto_unit_policy',
    'profile_auto_unit_store',
    'profile_auto_v2_state_reader',
    'profile_auto_worker_successor_tests',
)
EXTRAS = {
    'aegis-boot-policy/src/linux_fs.rs',
    'aegis-boot-policy/src/linux_fs/tests.rs',
    'aegis-boot-policy/src/debian13/data/editions/files.jsonl',
    'aegis-boot-policy/src/debian13/data/editions/header.json',
    'aegis-boot-policy/src/debian13/data/editions/modules.jsonl',
    'aegis-boot-policy/src/debian13/editions.rs',
    'aegis-boot-policy/src/debian13/tests/edition_tests.rs',
    'aegis-boot-policy/src/debian13/data/libc_editions.json',
    'aegis-boot-policy/src/debian13/libc_editions.rs',
    'aegis-boot-policy/src/debian13/tests/libc_edition_tests.rs',
    'aegis-boot-policy/src/dracut_editions.json',
    'scripts/tests/public_initrd_fixtures.py',
             'aegis-boot-policy/src/cloud_inert/owned_boot.rs',
             'scripts/tests/test_initrd_classic_predecessor.py',
    'Cargo.lock', 'Cargo.toml', 'aegis-boot-policy/Cargo.toml', 'aegis-boot-policy/src/actors.rs', 'aegis-boot-policy/src/bin/aegis-debian13.rs', 'aegis-boot-policy/src/debian13/archive/dependencies.rs', 'aegis-boot-policy/src/debian13/archive/elf.rs', 'aegis-boot-policy/src/debian13/archive/mod.rs', 'aegis-boot-policy/src/debian13/archive/newc.rs', 'aegis-boot-policy/src/debian13/archive/parent.rs', 'aegis-boot-policy/src/debian13/archive/roles.rs', 'aegis-boot-policy/src/debian13/boot.rs', 'aegis-boot-policy/src/debian13/cloud.rs', 'aegis-boot-policy/src/debian13/cmdline.rs', 'aegis-boot-policy/src/debian13/command.rs',
    'aegis-boot-policy/src/debian13/command_linux.rs', 'aegis-boot-policy/src/debian13/data/catalog.json', 'aegis-boot-policy/src/debian13/data/cloud.json', 'aegis-boot-policy/src/debian13/data/initramfs.json', 'aegis-boot-policy/src/debian13/data/publisher/files.jsonl', 'aegis-boot-policy/src/debian13/data/publisher/header.json', 'aegis-boot-policy/src/debian13/data/publisher/modules.jsonl', 'aegis-boot-policy/src/debian13/error.rs', 'aegis-boot-policy/src/debian13/gate.rs', 'aegis-boot-policy/src/debian13/host.rs', 'aegis-boot-policy/src/debian13/mod.rs', 'aegis-boot-policy/src/debian13/modules.rs', 'aegis-boot-policy/src/debian13/modules/index.rs', 'aegis-boot-policy/src/debian13/policy/authority.rs', 'aegis-boot-policy/src/debian13/policy/boot.rs',
    'aegis-boot-policy/src/debian13/policy/cli.rs', 'aegis-boot-policy/src/debian13/policy/engine.rs', 'aegis-boot-policy/src/debian13/policy/host.rs', 'aegis-boot-policy/src/debian13/policy/mod.rs', 'aegis-boot-policy/src/debian13/policy/owned.rs', 'aegis-boot-policy/src/debian13/policy/owner.rs', 'aegis-boot-policy/src/debian13/policy/recovery.rs', 'aegis-boot-policy/src/debian13/policy/release.rs', 'aegis-boot-policy/src/debian13/policy/store.rs', 'aegis-boot-policy/src/debian13/process.rs', 'aegis-boot-policy/src/debian13/publisher.rs', 'aegis-boot-policy/src/debian13/reader.rs', 'aegis-boot-policy/src/debian13/sources.rs', 'aegis-boot-policy/src/debian13/tests/archive_tests.rs', 'aegis-boot-policy/src/debian13/tests/cmdline_tests.rs',
    'aegis-boot-policy/src/debian13/tests/command_tests.rs', 'aegis-boot-policy/src/debian13/tests/elf_fixture.rs', 'aegis-boot-policy/src/debian13/tests/fixture.rs', 'aegis-boot-policy/src/debian13/tests/gate_tests.rs', 'aegis-boot-policy/src/debian13/tests/host_tests.rs', 'aegis-boot-policy/src/debian13/tests/module_tests.rs', 'aegis-boot-policy/src/debian13/tests/policy_tests.rs', 'aegis-boot-policy/src/debian13/tests/process_tests.rs', 'aegis-boot-policy/src/debian13/tests/reader_tests.rs', 'aegis-boot-policy/src/debian13/tests/source_tests.rs', 'aegis-boot-policy/src/debian13/tests/tool_tests.rs', 'aegis-boot-policy/src/debian13/tool.rs', 'aegis-boot-policy/src/files.rs', 'aegis-boot-policy/src/guard.rs', 'aegis-boot-policy/src/inherited.rs',
    'aegis-boot-policy/src/lease.rs', 'aegis-boot-policy/src/lexical.rs', 'aegis-boot-policy/src/classic_editions.rs', 'aegis-boot-policy/src/lib.rs', 'aegis-boot-policy/src/profile.rs', 'aegis-boot-policy/src/runtime/elf.rs', 'aegis-boot-policy/src/runtime/execute.rs', 'aegis-boot-policy/src/runtime/held.rs', 'aegis-boot-policy/src/runtime/io.rs', 'aegis-boot-policy/src/runtime/mod.rs', 'aegis-boot-policy/src/runtime/owner.rs', 'aegis-boot-policy/src/runtime/receipt.rs', 'aegis-boot-policy/src/runtime/tests/debian_tests.rs', 'aegis-boot-policy/src/runtime/tests/dracut_tests.rs', 'aegis-boot-policy/src/runtime/tests/elf_tests.rs', 'aegis-boot-policy/src/runtime/tests/execute_tests.rs',
    'aegis-boot-policy/src/runtime/tests/held_tests.rs', 'aegis-boot-policy/src/runtime/tests/helper_tests.rs', 'aegis-boot-policy/src/runtime/tests/inherited_tests.rs', 'aegis-boot-policy/src/runtime/tests/internal_crash_tests.rs', 'aegis-boot-policy/src/runtime/tests/mod.rs', 'aegis-boot-policy/src/runtime/tests/owner_tests.rs', 'aegis-boot-policy/src/runtime/tests/receipt_tests.rs', 'aegis-boot-policy/src/runtime/tests/source_race_tests.rs', 'aegis-boot-policy/src/runtime/tests/store_tests.rs', 'aegis-boot-policy/src/runtime/unsupported.rs', 'aegis-boot-policy/src/runtime/writer/mod.rs', 'aegis-boot-policy/src/runtime/writer/process.rs', 'aegis-boot-policy/src/runtime/writer/proof.rs', 'aegis-boot-policy/src/runtime/writer/tests.rs', 'aegis-boot-policy/src/state.rs',
    'aegis-boot-policy/src/tests/actor_tests.rs', 'aegis-boot-policy/src/tests/file_tests.rs', 'aegis-boot-policy/src/tests/guard_tests.rs', 'aegis-boot-policy/src/tests/lease_tests.rs', 'aegis-boot-policy/src/tests/mod.rs', 'aegis-boot-policy/src/tests/state_tests.rs', 'aegis-boot-policy/src/tests/systemd_tests.rs', 'aegis-boot-policy/tests/client_cli.rs', 'aegis-boot-policy/tests/debian13_cli.rs', 'aegis-boot-policy/tests/debian13_profile.rs', 'aegis-boot-policy/tests/fixtures/debian13/etc/initramfs-tools/initramfs.conf', 'aegis-boot-policy/tests/fixtures/debian13/initramfs-tools-core-copyright', 'aegis-boot-policy/tests/fixtures/debian13/publisher/README.md', 'aegis-boot-policy/tests/fixtures/debian13/publisher/cloud-initramfs-growroot-copyright', 'aegis-boot-policy/tests/fixtures/debian13/publisher/dmsetup-copyright',
    'aegis-boot-policy/tests/fixtures/debian13/publisher/fixture-paths.json', 'aegis-boot-policy/tests/fixtures/debian13/publisher/host-paths.json', 'aegis-boot-policy/tests/fixtures/debian13/publisher/udev-copyright', 'aegis-boot-policy/tests/fixtures/debian13/publisher/usr/share/initramfs-tools/hooks/dmsetup', 'aegis-boot-policy/tests/fixtures/debian13/publisher/usr/share/initramfs-tools/hooks/growroot', 'aegis-boot-policy/tests/fixtures/debian13/publisher/usr/share/initramfs-tools/scripts/init-bottom/udev', 'aegis-boot-policy/tests/fixtures/debian13/publisher/usr/share/initramfs-tools/scripts/init-top/udev', 'aegis-boot-policy/tests/fixtures/debian13/publisher/usr/share/initramfs-tools/scripts/local-bottom/growroot', 'aegis-boot-policy/tests/fixtures/debian13/usr/sbin/mkinitramfs', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/hook-functions', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/hooks/fsck', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/hooks/keymap', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/hooks/resume', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/hooks/thermal', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/init',
    'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/modules', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/functions', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/init-top/all_generic_ide', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/init-top/blacklist', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/init-top/keymap', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/local', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/local-premount/resume', 'aegis-boot-policy/tests/fixtures/debian13/usr/share/initramfs-tools/scripts/nfs', 'aegis-client/Cargo.toml', 'aegis-client/src/config.rs', 'aegis-client/src/ingress/wide/linux.rs', 'aegis-client/src/main.rs', 'aegis-client/src/profile.rs', 'aegis-client/src/profile_auto_transaction/installer_v2_boot.rs', 'aegis-client/src/profile_auto_transaction/installer_v2_generation.rs',
    'aegis-core/Cargo.toml', 'aegis-core/src/config_types.rs', 'aegis-server/Cargo.toml', 'aegis-server/build.rs', 'aegis-server/src/config.rs', 'aegis-server/src/lib.rs', 'aegis-server/src/main.rs', 'aegis-web-carrier/Cargo.toml', 'aegis-web-carrier/src/lib.rs', 'install.sh', 'packaging/env/aegis-client.env.example', 'packaging/systemd/aegis-auto-capture-topology.service', 'packaging/systemd/aegis-auto-clean-shutdown.service', 'packaging/systemd/aegis-auto-config.service', 'packaging/systemd/aegis-auto-guardian-watchdog.service',
    'packaging/systemd/aegis-auto-guardian.service', 'packaging/systemd/aegis-auto-terminal-a@.service', 'packaging/systemd/aegis-auto-terminal-b@.service', 'packaging/systemd/aegis-auto-terminal-observer.service', 'packaging/systemd/aegis-auto-terminal-transition.service', 'packaging/systemd/aegis-auto-trace-rollback-actor.service', 'packaging/systemd/aegis-auto-trace-rollback.service', 'packaging/systemd/aegis-auto-trace-rollback.timer', 'packaging/systemd/aegis-auto-witness-topology.service', 'packaging/systemd/aegis-client.service', 'packaging/systemd/aegis-device-dhcp-refresh.service', 'packaging/systemd/aegis-device-dhcp-refresh.timer', 'packaging/systemd/aegis-foreign-policy-monitor.service', 'packaging/systemd/system-shutdown/aegis-auto-terminal-hook', 'scripts/aegis-device-egress-guard.sh', 'scripts/lib/aegis-device-guard-ruleset-settle.sh',
    'scripts/aegis-ubuntu-uninstall.sh', 'scripts/build-package-root.sh', 'scripts/build-release-bundle.sh', 'scripts/build-split-deb-packages.sh', 'scripts/lib/aegis_auto_boot_transition.py', 'scripts/lib/aegis_auto_capture.py', 'scripts/lib/aegis_auto_capture_topology.py', 'scripts/lib/aegis_auto_endpoint.py', 'scripts/lib/aegis_auto_foreign_monitor.py', 'scripts/lib/aegis_auto_foreign_policy.py', 'scripts/lib/aegis_auto_guard_policy.py', 'scripts/lib/aegis_auto_guardian.py', 'scripts/lib/aegis_auto_guardian_watchdog.py', 'scripts/lib/aegis_auto_launch.py', 'scripts/lib/aegis_auto_native_witness.py',
    'scripts/lib/aegis_auto_sink.py', 'scripts/lib/aegis_auto_terminal_boot_store.py', 'scripts/lib/aegis_auto_terminal_register.py', 'scripts/lib/aegis_auto_terminal_witness.py', 'scripts/lib/aegis_auto_trace_rollback.py', 'scripts/lib/aegis_auto_ufw_pins.json', 'scripts/lib/aegis_auto_uninstall_journal.py', 'scripts/lib/aegis_auto_witness_topology.py', 'scripts/lib/aegis_initrd_classic.py', 'scripts/lib/aegis_initrd_classic_editions.json', 'scripts/tests/test_initrd_classic_editions.py', 'scripts/lib/aegis_initrd_policy.py', 'scripts/lib/aegis_installer_auto_v2.py', 'scripts/lib/root-state.sh', 'scripts/lib/aegis-ubuntu-manual-purge.sh', 'scripts/purge-installed-aegis.sh', 'scripts/qa/auto-native/create-fulltun-v2-inputs.sh', 'tools/measure/src/release_artifacts.rs',
    'aegis-boot-policy/src/cloud_inert/README.md',
    'aegis-boot-policy/src/cloud_inert/boot.rs',
    'aegis-boot-policy/src/cloud_inert/config.rs',
    'aegis-boot-policy/src/cloud_inert/frozen.rs',
    'aegis-boot-policy/src/cloud_inert/factory.rs',
    'aegis-boot-policy/src/cloud_inert/host_boot.rs',
    'aegis-boot-policy/src/cloud_inert/frozen_tests.rs',
    'aegis-boot-policy/src/cloud_inert/gate.rs',
    'aegis-boot-policy/src/cloud_inert/collect.rs',
    'aegis-boot-policy/src/cloud_inert/command.rs',
    'aegis-boot-policy/src/cloud_inert/mod.rs',
    'aegis-boot-policy/src/cloud_inert/mounts.rs',
    'aegis-boot-policy/src/cloud_inert/packages.rs',
    'aegis-boot-policy/src/cloud_inert/parser_tests.rs',
    'aegis-boot-policy/src/cloud_inert/tests.rs',
    'aegis-boot-policy/src/cloud_inert/unit.rs',
    'scripts/tests/test_public_boot_cloud_absence.py',
    'scripts/tests/test_initrd_policy.py',
    'scripts/test-device-boot-assessment-contract.sh',
    'scripts/test-device-dracut-assessment-contract.sh',
    'scripts/test-installer-auto-first-arm-contract.py',
}
SOURCES = ['aegis-client/src/' + name + '.rs' for name in MODULES] + list(EXTRAS) + [
    'scripts/security/run-installer-auto-native-ci-r10.py',
    'scripts/security/installer-auto-native-selection-r10.json']
SERVER_CLOSURE_ROOTS = ('aegis-server', 'aegis-core', 'aegis-web-carrier',
                        'aegis-chrome-profile', 'aegis-browser-profile',
                    'aegis-family-chromium', 'aegis-browser-catalog', 'aegis-geneva', 'third_party/h2',
                        'third_party/quinn-proto', 'third_party/tungstenite',
                        'aegis-own-server-policy', 'aegis-explain')
SERVER_CLOSURE_FILES = ('Cargo.toml', 'Cargo.lock', 'LICENSE-MIT', 'LICENSE-APACHE',
                        'NOTICE', 'THIRD-PARTY-NOTICES', 'rust-toolchain.toml')


def refuse(code):
    raise RuntimeError(code)


def linux_kvm_machine():
    return os.uname().machine


def linux_kvm_boundary():
    """Verify the Linux-host-signed scoped KVM identity (the Lima rules)."""
    path = LINUX_KVM_ATTESTATION_PATH
    signature = path.with_suffix('.sig')
    try:
        parent = path.parent.lstat()
        info = path.lstat()
        signature_info = signature.lstat()
        raw = regular(path, 4096)
        record = json.loads(raw)
        signature_raw = regular(signature, 128)
        boot_id = LOCAL_BOOT_ID_PATH.read_text().strip()
        machine = linux_kvm_machine()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        refuse('kvm_disposable_attestation_missing')
    if (not isinstance(record, dict) or len(signature_raw) != 64
            or raw != (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()):
        refuse('kvm_disposable_signed_payload_refused')
    with tempfile.TemporaryDirectory(prefix='aegis-auto-kvm-key-') as temporary:
        public = Path(temporary) / 'attestation.pub'
        payload = Path(temporary) / 'attestation.json'
        detached = Path(temporary) / 'attestation.sig'
        public.write_bytes(LINUX_KVM_ATTESTATION_PUBLIC_KEY)
        payload.write_bytes(raw)
        detached.write_bytes(signature_raw)
        try:
            verified = subprocess.run([LOCAL_OPENSSL, 'pkeyutl', '-verify',
                '-pubin', '-inkey', str(public), '-rawin', '-in', str(payload),
                '-sigfile', str(detached)], capture_output=True, timeout=10,
                env={'PATH': '/usr/bin:/bin', 'OPENSSL_CONF': '/dev/null'})
        except (OSError, subprocess.TimeoutExpired):
            refuse('kvm_disposable_signature_verifier_missing')
    if verified.returncode != 0:
        refuse('kvm_disposable_signature_refused')

    def positive(name):
        return type(record.get(name)) is int and record[name] > 0

    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
            or parent.st_mode & 0o022 or not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022
            or not stat.S_ISREG(signature_info.st_mode) or signature_info.st_uid != 0
            or signature_info.st_nlink != 1 or signature_info.st_mode & 0o022
            or set(record) != LINUX_KVM_ATTESTATION_FIELDS
            or record.get('schema') != 'aegis_auto_linux_kvm_disposable_v1'
            or record.get('vm') != LINUX_KVM_VM
            or record.get('vm') != os.environ.get('AEGIS_AUTO_LOCAL_VM')
            or not re.fullmatch(r'[0-9a-f]{40}', str(record.get('source_sha', '')))
            or record.get('source_sha') != os.environ.get('AEGIS_EXPECTED_SOURCE_SHA')
            or record.get('boot_id') != boot_id
            or not re.fullmatch(r'[0-9a-f]{32}', str(record.get('nonce', '')))
            or record.get('nonce') != os.environ.get('AEGIS_AUTO_LOCAL_NONCE')
            or record.get('guest_arch') != LINUX_KVM_GUEST_ARCH
            or machine != LINUX_KVM_GUEST_ARCH
            or record.get('image_sha256') != LINUX_KVM_IMAGE_SHA256
            or record.get('vm_directory') != LINUX_KVM_VM_DIRECTORY
            or record.get('disk_path') != LINUX_KVM_VM_DIRECTORY + '/disk.qcow2'
            or not positive('disk_dev') or not positive('disk_ino')
            or not positive('qmp_dev') or not positive('qmp_ino')
            or not positive('qemu_main_pid') or record['qemu_main_pid'] <= 1
            or not re.fullmatch(r'[0-9a-f]{32}', str(record.get('qemu_invocation_id', '')))
            or not re.fullmatch(r'aegis-kvm-stop-[0-9a-f]{32}\.service',
                                str(record.get('stop_unit', '')))
            or not re.fullmatch(r'aegis-kvm-qemu-[0-9a-f]{32}\.service',
                                str(record.get('qemu_unit', '')))
            or not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',
                                str(record.get('host_boot_id', '')))
            or not re.fullmatch(r'[0-9a-f]{64}', str(record.get('vm_config_sha256', '')))
            or not re.fullmatch(r'[0-9a-f]{64}', str(record.get('ssh_host_key_sha256', '')))
            or not re.fullmatch(r'[0-9a-f]{64}', str(record.get('host_readiness_sha256', '')))
            or type(record.get('deadline_epoch')) is not int
            or not time.time() < record['deadline_epoch'] <= time.time() + 7200):
        refuse('kvm_disposable_attestation_refused')


def disposable_boundary():
    """Keep hosted admission unchanged; verify Mac-signed scoped Lima identity
    or the Linux-host-signed scoped KVM identity."""
    boundary = os.environ.get('AEGIS_AUTO_DISPOSABLE_CI')
    if boundary == 'github-hosted':
        return
    if boundary == 'linux-local-kvm' and sys.platform == 'linux':
        linux_kvm_boundary()
        return
    if boundary != 'lima-local-disposable' or sys.platform != 'linux':
        refuse('disposable_ci_boundary_missing')
    path = LOCAL_ATTESTATION_PATH
    signature = path.with_suffix('.sig')
    try:
        parent = path.parent.lstat()
        info = path.lstat()
        signature_info = signature.lstat()
        raw = regular(path, 4096)
        record = json.loads(raw)
        signature_raw = regular(signature, 128)
        boot_id = LOCAL_BOOT_ID_PATH.read_text().strip()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        refuse('local_disposable_attestation_missing')
    if (not isinstance(record, dict) or len(signature_raw) != 64
            or raw != (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()):
        refuse('local_disposable_signed_payload_refused')
    with tempfile.TemporaryDirectory(prefix='aegis-auto-local-key-') as temporary:
        public = Path(temporary) / 'attestation.pub'
        payload = Path(temporary) / 'attestation.json'
        detached = Path(temporary) / 'attestation.sig'
        public.write_bytes(LOCAL_ATTESTATION_PUBLIC_KEY)
        payload.write_bytes(raw)
        detached.write_bytes(signature_raw)
        try:
            verified = subprocess.run([LOCAL_OPENSSL, 'pkeyutl', '-verify',
                '-pubin', '-inkey', str(public), '-rawin', '-in', str(payload),
                '-sigfile', str(detached)], capture_output=True, timeout=10,
                env={'PATH': '/usr/bin:/bin', 'OPENSSL_CONF': '/dev/null'})
        except (OSError, subprocess.TimeoutExpired):
            refuse('local_disposable_signature_verifier_missing')
    if verified.returncode != 0:
        refuse('local_disposable_signature_refused')
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
            or parent.st_mode & 0o022 or not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022
            or not stat.S_ISREG(signature_info.st_mode) or signature_info.st_uid != 0
            or signature_info.st_nlink != 1 or signature_info.st_mode & 0o022
            or record.get('schema') != 'aegis_auto_lima_disposable_v1'
            or record.get('vm') != 'aegis-b03-native39-20261107-r22d'
            or record.get('vm') != os.environ.get('AEGIS_AUTO_LOCAL_VM')
            or not re.fullmatch(r'[0-9a-f]{40}', str(record.get('source_sha', '')))
            or record.get('source_sha') != os.environ.get('AEGIS_EXPECTED_SOURCE_SHA')
            or record.get('boot_id') != boot_id
            or not re.fullmatch(r'[0-9a-f]{32}', str(record.get('nonce', '')))
            or record.get('nonce') != os.environ.get('AEGIS_AUTO_LOCAL_NONCE')
            or record.get('image_digest') != LOCAL_ARM64_IMAGE_SHA256
            or record.get('vm_directory') != (QA_HOME + '/.lima/aegis-b03-native39-20261107-r22d')
            or record.get('disk_path') != record['vm_directory'] + '/disk'
            or not re.fullmatch(r'[0-9a-f]{64}', str(record.get('vm_config_sha256', '')))
            or not re.fullmatch(r'[0-9a-f]{64}', str(record.get('ssh_config_sha256', '')))
            or type(record.get('disk_dev')) is not int or record['disk_dev'] <= 0
            or type(record.get('disk_ino')) is not int or record['disk_ino'] <= 0
            or not re.fullmatch(r'[0-9a-f]{64}', str(record.get('host_readiness_sha256', '')))
            or not re.fullmatch(r'dev\.aegis\.qa\.r22d\.[0-9a-f]{32}',
                                str(record.get('stop_job_label', '')))
            or type(record.get('deadline_epoch')) is not int
            or not time.time() < record['deadline_epoch'] <= time.time() + 7200):
        refuse('local_disposable_attestation_refused')


def regular(path, limit, admission_receipt=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if admission_receipt is not None:
            # Descriptor observed BEFORE the unchanged admission gate; no path
            # or file contents are included in this numeric/class projection.
            save(admission_receipt, {'schema': 1, 'descriptor_fstat_observed': True,
                'is_regular': stat.S_ISREG(info.st_mode), 'size_bytes': info.st_size,
                'link_count': info.st_nlink, 'limit_bytes': limit,
                'regular_gate_would_admit': stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit})
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            refuse('input_admission')
        value = stream.read(limit + 1)
        if len(value) != info.st_size or len(value) > limit:
            refuse('input_generation')
        return value


class QARelayReceiptLease:
    """Hold the installed QA relay receipt through the selected native run."""

    PATH = Path('/var/lib/aegis-install/client/auto-capture-relay-install.json')
    LIMIT = 16384

    def __init__(self, expected_sha256):
        if (not isinstance(expected_sha256, str)
                or re.fullmatch(r'[0-9a-f]{64}', expected_sha256) is None):
            refuse('qa_relay_receipt_digest_refused')
        self.fd = os.open(self.PATH, os.O_RDONLY | os.O_NOFOLLOW |
                          os.O_NONBLOCK | os.O_CLOEXEC)
        self.sha256 = expected_sha256
        self.identity = None
        self.before_methods = 0
        self.after_methods = 0
        try:
            self.identity = self._identity(os.fstat(self.fd))
            self.verify()
        except BaseException:
            self.close()
            raise

    @classmethod
    def _identity(cls, info):
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_nlink != 1 or not 0 < info.st_size <= cls.LIMIT
                or stat.S_IMODE(info.st_mode) != 0o600):
            refuse('qa_relay_receipt_file_refused')
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                info.st_ctime_ns, info.st_nlink, info.st_mode, info.st_uid,
                info.st_gid)

    @classmethod
    def _bytes(cls, fd, size):
        value = os.pread(fd, size + 1, 0)
        if len(value) != size:
            refuse('qa_relay_receipt_bytes_changed')
        return value

    def verify(self):
        if self.fd is None:
            refuse('qa_relay_receipt_lease_closed')
        held_before = self._identity(os.fstat(self.fd))
        if held_before != self.identity:
            refuse('qa_relay_receipt_held_generation_changed')
        held_bytes = self._bytes(self.fd, held_before[2])
        named_fd = os.open(self.PATH, os.O_RDONLY | os.O_NOFOLLOW |
                           os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            named_before = self._identity(os.fstat(named_fd))
            named_bytes = self._bytes(named_fd, named_before[2])
            named_after = self._identity(os.fstat(named_fd))
        finally:
            os.close(named_fd)
        held_after = self._identity(os.fstat(self.fd))
        if (held_before != held_after or named_before != named_after
                or named_after != self.identity or held_bytes != named_bytes
                or digest(held_bytes) != self.sha256):
            refuse('qa_relay_receipt_continuity_changed')

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def admit_compiler_executable(path, directory, label):
    """Seal a Cargo hardlink into a private inode before the regular gate."""
    limit = 512 * 1024 * 1024
    target = directory / 'cargo-target'
    if not path.is_relative_to(target) or path == target:
        refuse('compiler_executable_outside_target')
    ancestor = path.parent
    while True:
        info = os.lstat(ancestor)
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            refuse('compiler_executable_ancestor_refused')
        if ancestor == target:
            break
        ancestor = ancestor.parent
    source_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(source_fd, 'rb') as source:
        before = os.fstat(source.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_size == 0
                or before.st_size > limit or before.st_nlink < 1):
            refuse('compiler_executable_source_refused')
        if before.st_nlink == 1:
            return path, digest(regular(path, limit,
                directory / ('compiled-' + label + '-elf-admission.json')))
        sealed_dir = Path(tempfile.mkdtemp(prefix='compiled-' + label + '-',
                                            dir=directory / 'cargo-target'))
        os.chmod(sealed_dir, 0o700)
        sealed = sealed_dir / (label + '.elf')
        output_fd = os.open(sealed, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                            os.O_NOFOLLOW, 0o500)
        copied = 0
        original_hash = hashlib.sha256()
        with os.fdopen(output_fd, 'wb') as output:
            while True:
                chunk = source.read(min(1024 * 1024, limit + 1 - copied))
                if not chunk:
                    break
                copied += len(chunk)
                if copied > limit:
                    refuse('compiler_executable_size_changed')
                original_hash.update(chunk)
                output.write(chunk)
            output.flush()
            os.fsync(output.fileno())
        source.seek(0)
        second_hash = hashlib.sha256()
        reread = 0
        while True:
            chunk = source.read(1024 * 1024)
            if not chunk:
                break
            reread += len(chunk)
            if reread > limit:
                refuse('compiler_executable_size_changed')
            second_hash.update(chunk)
        after = os.fstat(source.fileno())
        current = os.stat(path, follow_symlinks=False)
        identity = lambda info: (info.st_dev, info.st_ino, info.st_size,
                                 info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)
        if (copied != before.st_size or reread != copied
                or second_hash.digest() != original_hash.digest()
                or identity(before) != identity(after)
                or identity(before) != identity(current)):
            refuse('compiler_executable_changed_during_seal')
        admitted_sha = digest(regular(sealed, limit,
            directory / ('compiled-' + label + '-elf-admission.json')))
        if admitted_sha != original_hash.hexdigest():
            refuse('compiler_executable_sealed_bytes_changed')
        save(directory / ('compiled-' + label + '-source-seal.json'), {
            'schema': 1, 'source_path': str(path), 'source_dev': before.st_dev,
            'source_ino': before.st_ino, 'source_nlink': before.st_nlink,
            'source_size': before.st_size, 'source_sha256': admitted_sha,
            'sealed_path': str(sealed), 'sealed_sha256': admitted_sha,
            'sealed_nlink': os.stat(sealed, follow_symlinks=False).st_nlink})
        return sealed, admitted_sha


def digest(value):
    return hashlib.sha256(value).hexdigest()


def save(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


NATIVE_STAGE_PARENT = Path('/var/lib')
NATIVE_STAGE_ROOT = re.compile(r'aegis-auto-native-[A-Za-z0-9_-]{6,64}')
NATIVE_STAGE_LEAF = re.compile(r'\.auto-[0-9a-f]{32}')
NATIVE_STAGE_COUNTS = {35: 3, 36: 2, 38: 2}
NATIVE_STAGE_MODES = {35: ('socks-only', 'wide-redirect-safe', 'full-wide-tun'),
                      36: ('wide-redirect-safe', 'full-wide-tun'),
                      38: ('socks-only', 'socks-only')}
NATIVE_INSPECTOR_PHASES = frozenset({
    'admission', 'start_terminal', 'start_job', 'stop_job', 'sealed_start',
    'terminal_outcome', 'role_history', 'current_fixed',
    'current_publications', 'output',
})
NATIVE_ROLE_FIELDS = ('role', 'path', 'kind', 'sha256', 'uid', 'gid',
                      'mode', 'size')
NATIVE_INSPECTION_REFUSALS = frozenset({
    'suite_deadline_before_stage_inspection',
    'native_stage_inspector_unavailable', 'native_stage_inspector_refused',
    'native_stage_inspector_json_refused', 'native_stage_method_mode_changed',
    'native_stage_mode_owner_changed', 'native_stage_inspection_schema_refused',
    'native_stage_inspection_identity_refused', 'native_stage_role_roster_refused',
    'native_stage_role_schema_refused', 'native_stage_role_path_refused',
    'native_stage_role_value_refused', 'native_stage_missing_role_metadata_refused',
    'native_stage_present_role_metadata_refused', 'native_stage_fixed_role_missing',
    'native_stage_singleton_role_changed', 'native_stage_transition_schema_refused',
    'native_stage_transition_refused', 'native_stage_forward_incomplete',
    'native_stage_terminal_schema_refused', 'native_stage_private_unit_refused',
    'native_stage_terminal_context_refused', 'native_stage_terminal_outcome_refused',
    'native_stage_terminal_hash_refused', 'native_stage_stop_receipt_refused',
    'native_stage_stop_hash_refused', 'native_stage_restoration_history_refused',
    'native_stage_inverse_missing', 'native_stage_unexpected_inverse',
    'native_stage_unexpected_capture', 'native_stage_capture_missing',
    'native_stage_publication_schema_refused',
    'native_stage_historical_publication_refused',
    'native_private_unit_name_refused', 'native_private_unit_readback_unavailable',
    'native_private_unit_readback_refused', 'native_private_unit_schema_refused',
    'native_private_unit_not_stopped', 'native_stage_inspected_inode_changed',
})


def native_stage_inventory():
    """Locate fixture roots without treating names as stage authority."""
    parent = NATIVE_STAGE_PARENT.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
            or parent.st_mode & 0o022):
        refuse('native_stage_parent_refused')
    found = {}
    with os.scandir(NATIVE_STAGE_PARENT) as entries:
        for entry in entries:
            if NATIVE_STAGE_ROOT.fullmatch(entry.name) is None:
                continue
            path = NATIVE_STAGE_PARENT / entry.name
            info = path.lstat()
            found[str(path)] = [info.st_dev, info.st_ino]
    return found


def native_stage_locator(path, expected, service_gid):
    """Admit one new root and its unique stage path before the typed inspector."""
    path = Path(path)
    if (path.parent != NATIVE_STAGE_PARENT
            or NATIVE_STAGE_ROOT.fullmatch(path.name) is None):
        refuse('native_stage_locator_refused')
    info = path.lstat()
    if ([info.st_dev, info.st_ino] != expected or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != 0 or (info.st_gid, stat.S_IMODE(info.st_mode))
            not in ((0, 0o700), (service_gid, 0o750))):
        refuse('native_stage_root_changed')
    admin = path / 'admin'
    admin_info = admin.lstat()
    if (not stat.S_ISDIR(admin_info.st_mode) or admin_info.st_uid != 0
            or admin_info.st_gid != 0 or stat.S_IMODE(admin_info.st_mode) != 0o700):
        refuse('native_stage_admin_refused')
    children = list(admin.iterdir())
    if len(children) != 1 or NATIVE_STAGE_LEAF.fullmatch(children[0].name) is None:
        refuse('native_stage_unique_leaf_required')
    stage = children[0]
    stage_info = stage.lstat()
    if (not stat.S_ISDIR(stage_info.st_mode) or stage_info.st_uid != 0
            or stage_info.st_gid != 0 or stat.S_IMODE(stage_info.st_mode) != 0o700):
        refuse('native_stage_leaf_refused')
    return stage


def native_fixed_seed(runtime_account, guarded=False):
    """Capture fixed roles before methods, with the separately admitted arm."""
    roles = []
    for role, path in (('base-unit', Path('/etc/systemd/system/aegis-client.service')),
                       ('environment', Path('/etc/default/aegis-client'))):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_gid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o644):
            refuse('native_seed_fixed_role_refused')
        sha = digest(regular(path, 1 << 20))
        expected = (runtime_account['unit_sha256'] if role == 'base-unit'
                    else runtime_account['environment_sha256'])
        if sha != expected:
            refuse('native_seed_fixed_generation_changed')
        roles.append({'role': role, 'path': str(path), 'kind': 'regular',
                      'sha256': sha, 'uid': info.st_uid, 'gid': info.st_gid,
                      'mode': info.st_mode, 'size': info.st_size,
                      'device': info.st_dev, 'inode': info.st_ino})
    dropins = Path('/etc/systemd/system/aegis-client.service.d')
    if not guarded:
        if dropins.exists() or dropins.is_symlink():
            refuse('native_seed_foreign_dropins_refused')
        roles.append({'role': 'dropins', 'path': str(dropins),
                      'kind': 'missing-directory', 'sha256': None, 'uid': None,
                      'gid': None, 'mode': None, 'size': None,
                      'device': None, 'inode': None})
        return roles
    dropin = dropins / '30-device-egress-guard.conf'
    expected = native_guard_dropin_expected()
    directory_info = dropins.lstat()
    if (not stat.S_ISDIR(directory_info.st_mode) or directory_info.st_uid != 0
            or directory_info.st_gid != 0
            or stat.S_IMODE(directory_info.st_mode) != 0o700
            or sorted(item.name for item in dropins.iterdir()) != [dropin.name]):
        refuse('native_guard_dropin_directory_changed')
    info = dropin.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o644
            or regular(dropin, 65536) != expected):
        refuse('native_guard_dropin_source_changed')
    roles.extend((
        {'role': 'dropins', 'path': str(dropins), 'kind': 'directory',
         'sha256': None, 'uid': directory_info.st_uid, 'gid': directory_info.st_gid,
         'mode': directory_info.st_mode, 'size': 0,
         'device': directory_info.st_dev, 'inode': directory_info.st_ino},
        {'role': 'dropins', 'path': str(dropin), 'kind': 'regular',
         'sha256': digest(expected), 'uid': info.st_uid, 'gid': info.st_gid,
         'mode': info.st_mode, 'size': info.st_size,
         'device': info.st_dev, 'inode': info.st_ino},
    ))
    return roles


def native_guard_dropin_expected():
    guard_state = Path('/var/lib/aegis-install/client/device-guard.conf')
    guard_helper = Path('/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh')
    # install.sh renders the guard hooks privileged but narrowed (B2).
    hook = ('+/usr/bin/setpriv --bounding-set=-all,+net_admin,+net_raw,+sys_admin,+sys_ptrace '
            '--inh-caps=-all --ambient-caps=-all --no-new-privs -- /bin/bash ')
    return ("[Unit]\nRequires=aegis-device-egress-guard.service\n"
                "After=aegis-device-egress-guard.service ufw.service\n[Service]\nType=notify\n"
                "NotifyAccess=main\nTimeoutStartSec=60\n"
                f"Environment=AEGIS_DEVICE_GUARD_STATE={guard_state}\n"
                f"ExecStartPre={hook}{guard_helper} bind\n"
                f"ExecStartPost={hook}{guard_helper} capture-bind-legacy\n"
                f"ExecStopPost={hook}{guard_helper} block\n").encode('ascii')


def native_role_projection(nodes, physical=False):
    """Compare fixed-role bodies and, at stage boundaries, physical identity."""
    if not isinstance(nodes, list) or not 2 <= len(nodes) <= 132:
        refuse('native_stage_role_roster_refused')
    projected = []
    seen = set()
    for node in nodes:
        if not isinstance(node, dict) or set(node) != set(NATIVE_ROLE_FIELDS) | {'device', 'inode'}:
            refuse('native_stage_role_schema_refused')
        role, path, kind = (node[key] for key in ('role', 'path', 'kind'))
        if (role not in ('base-unit', 'environment', 'dropins')
                or not isinstance(path, str) or not path.startswith('/')
                or '..' in Path(path).parts or type(kind) is not str
                or (role == 'base-unit' and path != '/etc/systemd/system/aegis-client.service')
                or (role == 'environment' and path != '/etc/default/aegis-client')
                or (role == 'dropins' and not (path == '/etc/systemd/system/aegis-client.service.d'
                    or Path(path).parent == Path('/etc/systemd/system/aegis-client.service.d')))
                or path in seen):
            refuse('native_stage_role_path_refused')
        seen.add(path)
        sha = node['sha256']
        numeric = (node[key] for key in ('uid', 'gid', 'mode', 'size', 'device', 'inode'))
        if (kind not in ('regular', 'directory', 'missing-file', 'missing-directory')
                or (sha is not None and (type(sha) is not str
                    or re.fullmatch(r'[0-9a-f]{64}', sha) is None))
                or any(value is not None and (type(value) is not int or value < 0)
                       for value in numeric)):
            refuse('native_stage_role_value_refused')
        if kind.startswith('missing'):
            if any(node[key] is not None for key in ('sha256', 'uid', 'gid',
                                                     'mode', 'size', 'device', 'inode')):
                refuse('native_stage_missing_role_metadata_refused')
        elif (any(type(node[key]) is not int for key in
                  ('uid', 'gid', 'mode', 'size', 'device', 'inode'))
              or (kind == 'regular' and sha is None)
              or (kind == 'directory' and sha is not None)):
            refuse('native_stage_present_role_metadata_refused')
        entry = (role, path, kind, sha, node['uid'], node['gid'],
                 None if node['mode'] is None else node['mode'] & 0o7777,
                 node['size'] if kind == 'regular' else None)
        if physical:
            entry += (node['device'], node['inode'])
        projected.append(entry)
    if not {'base-unit', 'environment', 'dropins'} <= {item[0] for item in projected}:
        refuse('native_stage_fixed_role_missing')
    if sum(item[0] == 'base-unit' for item in projected) != 1 or sum(
            item[0] == 'environment' for item in projected) != 1:
        refuse('native_stage_singleton_role_changed')
    return sorted(projected)


def native_stage_inspection_shape(value, path, mode, selector_index,
                                  final_current=False):
    """Pure rejection gate for the read-only installed-client projection."""
    if (not isinstance(value, dict) or set(value) != {
            'schema', 'stage', 'original_roles', 'final_roles', 'transition',
            'terminal', 'published_paths', 'current_fixed'}
            or value['schema'] != 'aegis_auto_native_stage_inspection_v1'):
        refuse('native_stage_inspection_schema_refused')
    stage = value['stage']
    if (not isinstance(stage, dict) or set(stage) != {'path', 'device', 'inode',
            'transaction_nonce', 'mode', 'phase', 'input_generation', 'planned_generation'}
            or stage['path'] != str(path) or stage['mode'] != mode
            or type(stage['device']) is not int or stage['device'] <= 0
            or type(stage['inode']) is not int or stage['inode'] <= 0
            or type(stage['transaction_nonce']) is not str
            or re.fullmatch(r'[0-9a-f]{32}', stage['transaction_nonce']) is None
            or any(type(stage[key]) is not str or re.fullmatch(r'[0-9a-f]{64}', stage[key]) is None
                   for key in ('input_generation', 'planned_generation'))):
        refuse('native_stage_inspection_identity_refused')
    original = native_role_projection(value['original_roles'], physical=True)
    final = native_role_projection(value['final_roles'], physical=True)
    native_role_projection(value['current_fixed'])
    transition = value['transition']
    if not isinstance(transition, dict) or set(transition) != {'forward', 'restored'}:
        refuse('native_stage_transition_schema_refused')
    for label in ('forward', 'restored'):
        records = transition[label]
        if (not isinstance(records, list) or len(records) > 3
                or any(not isinstance(item, dict) or set(item) != {'role', 'generation'}
                       or item['role'] not in ('base-unit', 'environment', 'dropins')
                       or type(item['generation']) is not str
                       or re.fullmatch(r'[0-9a-f]{64}', item['generation']) is None
                       for item in records)
                or len({item['role'] for item in records}) != len(records)):
            refuse('native_stage_transition_refused')
    if {item['role'] for item in transition['forward']} != {
            'base-unit', 'environment', 'dropins'}:
        refuse('native_stage_forward_incomplete')
    terminal = value['terminal']
    if (not isinstance(terminal, dict) or set(terminal) != {
            'outcome', 'start_terminal_sha256', 'stop_terminal_sha256',
            'stop_submitted_sha256', 'stop_completed_sha256',
            'native_inverse_sha256', 'private_unit', 'boot_id', 'pid1_socket',
            'pid1_netns', 'prior_invocation_id', 'installed_generation_sha256',
            'installed_manifest_sha256', 'policy_generation',
            'native_guardian_receipt_sha256', 'native_capture_sha256',
            'post_deny_policy_sha256'}):
        refuse('native_stage_terminal_schema_refused')
    if (type(terminal['private_unit']) is not str or re.fullmatch(
            r'aegis-auto@[0-9a-f]{64}\.service', terminal['private_unit']) is None):
        refuse('native_stage_private_unit_refused')
    if (terminal['boot_id'] != Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            or any(not isinstance(terminal[key], list) or len(terminal[key]) != 2
                   or any(type(number) is not int or number <= 0
                          for number in terminal[key])
                   for key in ('pid1_socket', 'pid1_netns'))
            or type(terminal['prior_invocation_id']) is not str
            or re.fullmatch(r'[0-9a-f]{32}', terminal['prior_invocation_id']) is None
            or any(type(terminal[key]) is not str or
                   re.fullmatch(r'[0-9a-f]{64}', terminal[key]) is None
                   for key in ('installed_generation_sha256',
                               'installed_manifest_sha256', 'policy_generation'))):
        refuse('native_stage_terminal_context_refused')
    expected_outcome = ('compensated-failure' if selector_index == 36
                        else 'finalized-stopped')
    if (terminal['outcome'] != expected_outcome
            or stage['phase'] != ('metadata' if expected_outcome == 'compensated-failure'
                                  else 'finalized')):
        refuse('native_stage_terminal_outcome_refused')
    for key in ('start_terminal_sha256', 'stop_submitted_sha256',
                'stop_completed_sha256'):
        if type(terminal[key]) is not str or re.fullmatch(r'[0-9a-f]{64}', terminal[key]) is None:
            refuse('native_stage_terminal_hash_refused')
    if (terminal['stop_terminal_sha256'] is None) != (expected_outcome == 'compensated-failure'):
        refuse('native_stage_stop_receipt_refused')
    if terminal['stop_terminal_sha256'] is not None and re.fullmatch(
            r'[0-9a-f]{64}', terminal['stop_terminal_sha256']) is None:
        refuse('native_stage_stop_hash_refused')
    if transition['restored']:
        refuse('native_stage_restoration_history_refused')
    if mode != 'socks-only':
        if any(type(terminal[key]) is not str or re.fullmatch(
                r'[0-9a-f]{64}', terminal[key]) is None for key in
               ('native_inverse_sha256', 'native_guardian_receipt_sha256',
                'post_deny_policy_sha256')):
            refuse('native_stage_inverse_missing')
        capture = terminal['native_capture_sha256']
        if expected_outcome == 'compensated-failure':
            if capture is not None:
                refuse('native_stage_unexpected_capture')
        elif type(capture) is not str or re.fullmatch(r'[0-9a-f]{64}', capture) is None:
            refuse('native_stage_capture_missing')
    elif any(terminal[key] is not None for key in
             ('native_inverse_sha256', 'native_guardian_receipt_sha256',
              'native_capture_sha256', 'post_deny_policy_sha256')):
        refuse('native_stage_unexpected_inverse')
    if (final_current and native_role_projection(value['current_fixed'], physical=True)
            != final):
        refuse('native_stage_final_current_fixed_changed')
    # Full publication-path and live-root checks are performed by the Rust
    # inspector's --current mode only on the last retained stage.
    published = value['published_paths']
    outer = path.parent.parent
    if (not isinstance(published, dict) or set(published) != {
            'config_root', 'state_dir', 'runtime_events',
            'current_verified', 'current_publications'}
            or published['config_root'] != str(outer / 'config')
            or published['state_dir'] != str(outer / 'state')
            or type(published['runtime_events']) is not str
            or not published['runtime_events'].startswith('/')
            or '..' in Path(published['runtime_events']).parts
            or published['current_verified'] is not final_current):
        refuse('native_stage_publication_schema_refused')
    if final_current:
        generations = published['current_publications']
        if (not isinstance(generations, dict) or set(generations) != {'config', 'state'}
                or any(type(item) is not str or re.fullmatch(r'[0-9a-f]{64}', item) is None
                       for item in generations.values())):
            refuse('native_stage_current_publication_refused')
    elif published['current_publications'] is not None:
        refuse('native_stage_historical_publication_refused')
    return original, final


def native_private_unit_stopped(unit):
    if type(unit) is not str or re.fullmatch(r'aegis-auto@[0-9a-f]{64}\.service', unit) is None:
        refuse('native_private_unit_name_refused')
    try:
        process = subprocess.run(['/usr/bin/systemctl', 'show', unit,
            '-p', 'LoadState', '-p', 'ActiveState', '-p', 'MainPID',
            '-p', 'ControlPID', '--no-pager'], stdin=subprocess.DEVNULL,
            capture_output=True, timeout=5, check=False,
            env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C'})
    except (OSError, subprocess.TimeoutExpired):
        refuse('native_private_unit_readback_unavailable')
    if process.returncode or len(process.stdout) > 4096 or process.stderr:
        refuse('native_private_unit_readback_refused')
    try:
        lines = process.stdout.decode('ascii').splitlines()
        fields = dict(line.split('=', 1) for line in lines)
    except (UnicodeError, ValueError):
        refuse('native_private_unit_schema_refused')
    if (len(lines) != 4 or set(fields) !=
            {'LoadState', 'ActiveState', 'MainPID', 'ControlPID'}
            or fields['LoadState'] not in ('loaded', 'not-found')
            or fields['ActiveState'] != 'inactive'
            or fields['MainPID'] != '0' or fields['ControlPID'] != '0'):
        refuse('native_private_unit_not_stopped')


def native_inspector(installed_binary, stage, current=False, seconds=15,
                     diagnostic=None):
    """Read-only typed inspector; an optional caller-owned dict records safe facts."""
    argv = [str(installed_binary), 'auto-inspect-finalized-stage', str(stage)]
    if current:
        argv.append('--current')
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=seconds, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C'})
    except subprocess.TimeoutExpired as error:
        if diagnostic is not None:
            stdout = error.stdout if isinstance(error.stdout, bytes) else b''
            stderr = error.stderr if isinstance(error.stderr, bytes) else b''
            diagnostic.update(status='timeout', current=current,
                stdout_bytes=len(stdout), stdout_sha256=digest(stdout),
                stderr_bytes=len(stderr), stderr_sha256=digest(stderr),
                exit_code=None, phase=None)
        refuse('native_stage_inspector_unavailable')
    except OSError:
        if diagnostic is not None:
            diagnostic.update(status='spawn_error', current=current,
                stdout_bytes=0, stdout_sha256=digest(b''),
                stderr_bytes=0, stderr_sha256=digest(b''),
                exit_code=None, phase=None)
        refuse('native_stage_inspector_unavailable')
    if diagnostic is not None:
        phase = None
        if result.returncode != 0:
            match = re.fullmatch(
                rb'AUTO_FINALIZED_STAGE_INSPECT_DIAGNOSTIC phase=([a-z_]+)\n'
                rb'AUTO finalized stage inspection refused\n', result.stderr)
            if match is not None:
                candidate = match.group(1).decode('ascii')
                if candidate in NATIVE_INSPECTOR_PHASES:
                    phase = candidate
        diagnostic.update(status='completed', current=current,
            stdout_bytes=len(result.stdout), stdout_sha256=digest(result.stdout),
            stderr_bytes=len(result.stderr), stderr_sha256=digest(result.stderr),
            exit_code=result.returncode, phase=phase)
    if (result.returncode != 0 or len(result.stdout) > 128 * 1024 + 1
            or len(result.stderr) > 4096 or result.stdout.count(b'\n') != 1
            or not result.stdout.endswith(b'\n')):
        refuse('native_stage_inspector_refused')
    try:
        value = json.loads(result.stdout)
    except (UnicodeError, ValueError):
        refuse('native_stage_inspector_json_refused')
    return value


def native_immutable_inspection_sha(value):
    # These three fields are explicitly live. The remaining exact-schema
    # projection is stable across historical and --current inspection.
    stable = {key: item for key, item in value.items() if key != 'current_fixed'}
    published = dict(stable['published_paths'])
    published.pop('current_verified')
    published.pop('current_publications')
    stable['published_paths'] = published
    return digest(json.dumps(stable, sort_keys=True, separators=(',', ':')).encode('utf-8'))


def native_order_inspections(candidates, prior_roles, selector_index):
    """Order actual new stages by authenticated original/final role continuity."""
    remaining = list(candidates)
    ordered = []
    for expected_mode in NATIVE_STAGE_MODES.get(selector_index, ()):
        matches = [(path, value, original, final) for path, value, original, final
                   in remaining if value['stage']['mode'] == expected_mode
                   and original == prior_roles]
        if len(matches) != 1:
            refuse('native_stage_order_or_original_changed')
        chosen = matches[0]
        remaining.remove(chosen)
        ordered.append(chosen)
        prior_roles = chosen[3]
    if remaining:
        refuse('native_stage_unordered_extra')
    return ordered, prior_roles


def native_final_pid1(final_roles):
    dropins = sorted(node['path'] for node in final_roles
                     if node['role'] == 'dropins' and node['kind'] == 'regular')
    if dropins != [
            '/etc/systemd/system/aegis-client.service.d/10-dedicated-uid.conf',
            '/etc/systemd/system/aegis-client.service.d/30-device-egress-guard.conf']:
        refuse('native_final_dropin_members_changed')
    try:
        readback = subprocess.run(['/usr/bin/systemctl', 'show', 'aegis-client.service',
            '-p', 'ActiveState', '-p', 'SubState', '-p', 'MainPID', '-p', 'ControlPID',
            '-p', 'ControlGroup', '-p', 'NeedDaemonReload', '-p', 'FragmentPath',
            '-p', 'DropInPaths', '-p', 'Type', '-p', 'NotifyAccess',
            '-p', 'User', '-p', 'Group', '--no-pager'], stdin=subprocess.DEVNULL,
            capture_output=True, timeout=5, check=False,
            env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C'})
    except (OSError, subprocess.TimeoutExpired):
        refuse('native_final_pid1_unavailable')
    if readback.returncode or len(readback.stdout) > 4096 or readback.stderr:
        refuse('native_final_pid1_refused')
    try:
        lines = readback.stdout.decode('ascii').splitlines()
        if any(line.count('=') != 1 for line in lines):
            refuse('native_final_pid1_schema_refused')
        fields = dict(line.split('=', 1) for line in lines)
    except UnicodeError:
        refuse('native_final_pid1_text_refused')
    expected = {'ActiveState': 'inactive', 'SubState': 'dead',
                'MainPID': '0', 'ControlPID': '0', 'ControlGroup': '',
                'NeedDaemonReload': 'no',
                'FragmentPath': '/etc/systemd/system/aegis-client.service',
                'DropInPaths': ' '.join(dropins), 'Type': 'notify',
                'NotifyAccess': 'main', 'User': 'aegis-svc', 'Group': 'aegis-svc'}
    if len(lines) != len(expected) or fields != expected:
        refuse('native_final_pid1_generation_changed')
    return fields


def native_post_policy_replay(directory, record, source, installed):
    """Reattest the seven original retained stages from the installed client."""
    if (not directory.name.endswith('-build') or
            re.fullmatch(r'aegis-auto-[0-9]{1,20}-[0-9]{1,5}-build',
                         directory.name) is None):
        refuse('native_post_build_directory_refused')
    native = directory.with_name(directory.name[:-6] + '-native')
    seed_path = directory / 'native-stage-seed.json'
    postarm_path = directory / 'native-stage-postarm-seed.json'
    final_path = directory / 'native-stage-final-policy.json'
    for path in (seed_path, postarm_path, final_path):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_gid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            refuse('native_post_receipt_file_refused')
    seed_raw = regular(seed_path, 65536)
    postarm_raw = regular(postarm_path, 65536)
    final_raw = regular(final_path, 131072)
    seed, postarm, final = (json.loads(value) for value in
                            (seed_raw, postarm_raw, final_raw))
    provision_sha = digest(regular(directory / 'provision-receipt.json', 65536))
    identity = {'head': record['head'], 'source_pins': source,
                'binary_sha256': record['binary_sha256'],
                'client_binary_sha256': record['client_binary_sha256'],
                'server_binary_sha256': record['server_binary_sha256'],
                'provision_sha256': provision_sha}
    if (not isinstance(seed, dict) or set(seed) != set(identity) | {
            'schema', 'run_root', 'retention_anchor', 'original_fixed_roles',
            'inventory_before'}
            or seed.get('schema') != 'aegis_auto_native_stage_seed_v1'
            or any(seed.get(key) != value for key, value in identity.items())
            or not native_initial_seed_shape(seed.get('original_fixed_roles'),
                                             installed['native_runtime_account'])
            or not isinstance(postarm, dict)
            or set(postarm) != {'schema', 'original_seed_sha256', 'fulltun_stage',
                                'fixed_roles', 'inventory_before_methods'}
            or postarm.get('schema') != 'aegis_auto_native_stage_postarm_seed_v1'
            or postarm.get('original_seed_sha256') != digest(seed_raw)
            or postarm.get('inventory_before_methods') != seed.get('inventory_before')
            or not native_postarm_seed_shape(postarm.get('fixed_roles'),
                                             seed['original_fixed_roles'],
                                             installed['native_runtime_account'])
            or not isinstance(final, dict)
            or set(final) != set(identity) | {
                'schema', 'initial_seed_sha256', 'postarm_seed_sha256',
                'run_root', 'retention_anchor', 'stages', 'final_fixed_roles',
                'final_current_fixed', 'final_published_paths', 'final_pid1',
                'inventory_before', 'inventory_after', 'selector_outcomes',
                'qa_relay_receipt_sha256', 'fulltun_stage'}
            or final.get('schema') != 'aegis_auto_native_final_policy_v1'
            or any(final.get(key) != value for key, value in identity.items())
            or final.get('initial_seed_sha256') != digest(seed_raw)
            or final.get('postarm_seed_sha256') != digest(postarm_raw)
            or final.get('run_root') != seed.get('run_root')
            or final.get('retention_anchor') != seed.get('retention_anchor')
            or final.get('inventory_before') != seed.get('inventory_before')
            or final.get('qa_relay_receipt_sha256') !=
            installed['relay_install_receipt_sha256']
            or final.get('fulltun_stage') != postarm.get('fulltun_stage')):
        refuse('native_post_receipt_binding_refused')
    root = Path(seed['run_root'])
    anchor = Path(seed['retention_anchor'])
    if (root.parent != Path('/tmp') or not root.name.startswith('aegis-auto-fs-owned-')
            or anchor != root / 'retained-stages'):
        refuse('native_post_run_root_refused')
    for path in (root, anchor):
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o700):
            refuse('native_post_run_anchor_changed')
    stage = json.loads(regular(native / 'lane-stage-complete.json', 4096))
    if stage != {'status': 'pass_scoped_native', 'release_acceptance': False}:
        refuse('native_post_lane_incomplete')
    aggregate_raw = regular(native / 'exact-root-filesystem39.stdout', 131072)
    if aggregate_raw.count(b'\n') != 1:
        refuse('native_post_aggregate_lines_refused')
    aggregate = json.loads(aggregate_raw)
    selection_path = Path('scripts/security/installer-auto-native-selection-r10.json')
    selection_raw = regular(selection_path, 32768)
    if digest(selection_raw) != source[str(selection_path)]:
        refuse('native_post_selection_source_changed')
    selected = json.loads(selection_raw)
    tests = selected.get('tests')
    expected_outcomes = ([{'index': index, 'name': name, 'status': 'passed'}
                          for index, name in enumerate(tests)]
                         if isinstance(tests, list) and len(tests) == 39
                         and all(type(name) is str for name in tests)
                         and len(set(tests)) == 39 else None)
    if (aggregate.get('schema') != 1 or aggregate.get('status') != 'pass_filesystem_only'
            or type(aggregate.get('test_count')) is not int
            or aggregate['test_count'] != 39
            or type(aggregate.get('passed')) is not int
            or aggregate['passed'] != 39
            or aggregate.get('head') != record['head']
            or aggregate.get('binary_sha256') != record['binary_sha256']
            or aggregate.get('release_acceptance') is not False
            or aggregate.get('native_stage_chain_sha256') != digest(final_raw)
            or aggregate.get('native_stage_chain_count') != 7
            or aggregate.get('native_current_fixed_sha256') !=
            next((node['sha256'] for node in final['final_fixed_roles']
                  if node['role'] == 'base-unit'), None)
            or expected_outcomes is None
            or aggregate.get('selector_outcomes') != expected_outcomes
            or aggregate.get('selector_outcomes') != final.get('selector_outcomes')):
        refuse('native_post_aggregate_binding_refused')
    before, after = seed.get('inventory_before'), final.get('inventory_after')
    if (not isinstance(before, dict) or not isinstance(after, dict)
            or not isinstance(final.get('stages'), list)
            or len(final['stages']) != 7
            or len(after) != len(before) + 7
            or native_stage_inventory() != after):
        refuse('native_post_inventory_refused')
    for path, identity_pair in before.items():
        if after.get(path) != identity_pair:
            refuse('native_post_prior_stage_replaced')
    prior = native_role_projection(postarm.get('fixed_roles'), physical=True)
    inspected_paths = set()
    order = [(index, ordinal, mode) for index in (35, 36, 38)
             for ordinal, mode in enumerate(NATIVE_STAGE_MODES[index])]
    for item, (index, ordinal, mode) in zip(final['stages'], order, strict=True):
        if (not isinstance(item, dict) or set(item) !=
                {'index', 'ordinal', 'path', 'mode', 'inspection_sha256'}
                or type(item['index']) is not int or type(item['ordinal']) is not int
                or type(item['path']) is not str or type(item['mode']) is not str
                or (item['index'], item['ordinal'], item['mode']) !=
                (index, ordinal, mode)
                or item['path'] in inspected_paths
                or type(item['inspection_sha256']) is not str
                or re.fullmatch(r'[0-9a-f]{64}', item['inspection_sha256']) is None):
            refuse('native_post_stage_order_refused')
        inspected_paths.add(item['path'])
        outer = str(Path(item['path']).parent.parent)
        if outer not in after or outer in before:
            refuse('native_post_stage_locator_refused')
        located = native_stage_locator(outer, after[outer],
                                       installed['native_runtime_account']['gid'])
        if str(located) != item['path']:
            refuse('native_post_stage_path_changed')
        outer_info = Path(outer).lstat()
        expected_outer = ((0, 0o700) if mode == 'full-wide-tun' else
                          (installed['native_runtime_account']['gid'], 0o750))
        if (outer_info.st_gid, stat.S_IMODE(outer_info.st_mode)) != expected_outer:
            refuse('native_post_stage_owner_changed')
        current = index == 38 and ordinal == 1
        inspection = native_inspector(installed['installed_binary'], located,
                                      current=current)
        original, prior_next = native_stage_inspection_shape(
            inspection, located, mode, index, final_current=current)
        native_private_unit_stopped(inspection['terminal']['private_unit'])
        if (native_immutable_inspection_sha(inspection) != item['inspection_sha256']
                or original != prior):
            refuse('native_post_stage_history_changed')
        prior = prior_next
        if current:
            if (native_role_projection(final['final_fixed_roles'], physical=True) != prior
                    or native_role_projection(final['final_current_fixed'], physical=True)
                    != prior
                    or final['final_published_paths'] != inspection['published_paths']):
                refuse('native_post_final_publication_changed')
    if (inspected_paths != {str(native_stage_locator(path, after[path],
            installed['native_runtime_account']['gid'])) for path in set(after) - set(before)}
            or native_final_pid1(final['final_fixed_roles']) != final.get('final_pid1')):
        refuse('native_post_final_live_state_changed')
    return final


def native_initial_seed_shape(nodes, runtime_account):
    """Bind the retained pre-arm receipt to the exact provisioned role bytes."""
    try:
        projected = native_role_projection(nodes)
    except (KeyError, TypeError, ValueError):
        return False
    expected = {
        ('base-unit', '/etc/systemd/system/aegis-client.service',
         runtime_account['unit_sha256']),
        ('environment', '/etc/default/aegis-client',
         runtime_account['environment_sha256']),
    }
    present = {(role, path, sha) for role, path, kind, sha, *_ in projected
               if role in ('base-unit', 'environment') and kind == 'regular'}
    missing = [entry for entry in projected if entry[0] == 'dropins']
    return (len(projected) == 3 and present == expected and len(missing) == 1
            and missing[0][1] == '/etc/systemd/system/aegis-client.service.d'
            and missing[0][2] == 'missing-directory'
            and all(entry[4] == 0 and entry[5] == 0 and entry[6] == 0o644
                    for entry in projected if entry[0] != 'dropins'))


def native_postarm_seed_shape(nodes, original_nodes, runtime_account):
    projected = native_role_projection(nodes, physical=True)
    original = native_role_projection(original_nodes, physical=True)
    original_fixed = [item for item in original if item[0] != 'dropins']
    post_fixed = [item for item in projected if item[0] != 'dropins']
    guard_dir = '/etc/systemd/system/aegis-client.service.d'
    guard_leaf = guard_dir + '/30-device-egress-guard.conf'
    guard = [item for item in projected if item[0] == 'dropins']
    return (len(projected) == 4 and post_fixed == original_fixed
            and len(guard) == 2
            and any(item[1] == guard_dir and item[2] == 'directory'
                    and item[4:7] == (0, 0, 0o700) for item in guard)
            and any(item[1] == guard_leaf and item[2] == 'regular'
                    and item[3] == digest(native_guard_dropin_expected())
                    and item[4:7] == (0, 0, 0o644)
                    for item in guard)
            and next(item[3] for item in post_fixed if item[0] == 'environment')
            == runtime_account['environment_sha256'])


def server_closure():
    """Bind the literal directory/exact-file union, including build assets."""
    if (len(set(SERVER_CLOSURE_ROOTS)) != len(SERVER_CLOSURE_ROOTS)
            or len(set(SERVER_CLOSURE_FILES)) != len(SERVER_CLOSURE_FILES)
            or any(name == root or name.startswith(root + '/')
                   for root in SERVER_CLOSURE_ROOTS for name in SERVER_CLOSURE_FILES)):
        refuse('server_source_duplicate_scope')
    listing = subprocess.run(['git', 'ls-files', '--stage', '-z', '--',
                              *SERVER_CLOSURE_ROOTS, *SERVER_CLOSURE_FILES], check=True, capture_output=True,
                             timeout=15).stdout
    entries = []
    seen = set()
    for item in listing.split(b'\0'):
        if not item:
            continue
        fields = item.split(b'\t', 1)
        if len(fields) != 2:
            refuse('server_source_index_invalid')
        header, raw_path = fields
        parts = header.split(b' ')
        if len(parts) != 3 or parts[2] != b'0' or parts[0] not in (b'100644', b'100755'):
            refuse('server_source_index_mode_refused')
        path = raw_path.decode('utf-8', errors='strict')
        if (path in seen or Path(path).is_absolute() or '..' in Path(path).parts
                or (path not in SERVER_CLOSURE_FILES
                    and not any(path.startswith(root + '/') for root in SERVER_CLOSURE_ROOTS))):
            refuse('server_source_index_path_refused')
        seen.add(path)
        entries.append([path, parts[0].decode('ascii'), digest(regular(Path(path), 4 * 1024 * 1024))])
    if not set(SERVER_CLOSURE_FILES) <= seen:
        refuse('server_source_exact_file_missing')
    if len(entries) < 100:
        refuse('server_source_closure_incomplete')
    entries.sort()
    material = json.dumps(entries, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    return {'sha256': digest(material), 'file_count': len(entries), 'files': entries}


def clean_server_inputs():
    status = subprocess.run(['git', 'status', '--porcelain', '-z',
                             '--untracked-files=all', '--ignored=matching', '--',
                             *SERVER_CLOSURE_ROOTS, *SERVER_CLOSURE_FILES], check=True, capture_output=True,
                            timeout=15).stdout
    # Finder metadata is neither a Cargo input nor a Rust include asset. The
    # CI checkout has none; allow only these exact local audit-only names.
    entries = [entry for entry in status.split(b'\0') if entry]
    finder = {b'!! ' + root.encode() + b'/.DS_Store'
              for root in SERVER_CLOSURE_ROOTS}
    if any(entry not in finder for entry in entries):
        refuse('server_closure_untracked_or_dirty_inputs')


def server_build_environment(env):
    """Refuse implicit Cargo configuration and ancestor rustup overrides."""
    if not env.get('HOME') or any(not Path(env[key]).is_absolute() for key in
                                  ('HOME', 'CARGO_HOME', 'RUSTUP_HOME') if key in env):
        refuse('server_build_explicit_home_required')
    if any(key in env for key in ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS',
                                 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'RUSTUP_TOOLCHAIN')):
        refuse('server_build_environment_override_refused')
    root = Path.cwd().absolute()
    directories = [*root.parents, root]
    cargo_dirs = [directory / '.cargo' for directory in directories]
    home = Path(env['HOME']) if env.get('HOME') else None
    if home is not None:
        cargo_dirs.append(home / '.cargo')
    if env.get('CARGO_HOME'):
        cargo_dirs.append(Path(env['CARGO_HOME']))
    for directory in cargo_dirs:
        if directory.is_symlink() or any((directory / name).exists() or (directory / name).is_symlink()
                                         for name in ('config', 'config.toml')):
            refuse('server_build_cargo_config_refused')
    for directory in directories:
        for name in ('rust-toolchain', 'rust-toolchain.toml'):
            path = directory / name
            if directory == root and name == 'rust-toolchain.toml':
                continue
            if path.exists() or path.is_symlink():
                refuse('server_build_ancestor_toolchain_refused')
    rustup = Path(env['RUSTUP_HOME']) if env.get('RUSTUP_HOME') else home / '.rustup' if home else None
    if rustup is not None:
        settings = rustup / 'settings.toml'
        if settings.exists() or settings.is_symlink():
            document = tomllib.loads(regular(settings, 4 * 1024 * 1024).decode('utf-8'))
            overrides = document.get('overrides', {})
            if not isinstance(overrides, dict) or any(
                    not Path(name).is_absolute() or '..' in Path(name).parts
                    or root.resolve().is_relative_to(Path(name).resolve()) for name in overrides):
                refuse('server_build_rustup_override_refused')
    return {'schema': 1, 'cargo_config': 'absent', 'rustup_override': 'absent',
            'toolchain_file_sha256': digest(regular(root / 'rust-toolchain.toml', 4 * 1024 * 1024))}


CARGO_DIAGNOSTIC_LABELS = frozenset((
    'cargo-metadata', 'cargo-build', 'cargo-client-build', 'cargo-server-build'))
CARGO_FAILURE_REASONS = frozenset((
    'setup_failed', 'owned_exception', 'interrupted', 'custody_lost',
    'group_identity_changed', 'observation_invalid', 'output_limit', 'deadline',
    'descendants_unclosed', 'output_close_failed', 'cleanup_observation_failed',
    'cleanup_interrupted', 'group_unclosed', 'output_sync_failed', 'nonzero_exit'))


def sync_cargo_outputs(directory, out, err, limit):
    """Durably retain bounded Cargo output after the owned child is settled."""
    hashes = {}
    total = 0
    for label, path in (('stdout', out), ('stderr', err)):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_size > limit or total + info.st_size > limit):
                refuse('owned_cargo_output_refused')
            total += info.st_size
            os.fsync(fd)
            hasher = hashlib.sha256()
            hasher_size = 0
            while True:
                block = os.read(fd, 1024 * 1024)
                if not block:
                    break
                if hasher_size + len(block) > info.st_size:
                    refuse('owned_cargo_output_changed')
                hasher.update(block)
                hasher_size += len(block)
            if hasher_size != info.st_size or os.fstat(fd).st_size != info.st_size:
                refuse('owned_cargo_output_changed')
            hashes[label + '_sha256'] = hasher.hexdigest()
        finally:
            os.close(fd)
    dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(dirfd)
    finally:
        os.close(dirfd)
    return hashes


def cargo_failure_receipt(directory, label, reason, returncode, closed, reaped,
                          custody_lost, interrupted, hashes):
    """Store only closed-code process state and output digests, never Cargo text."""
    if label not in CARGO_DIAGNOSTIC_LABELS or reason not in CARGO_FAILURE_REASONS:
        refuse('owned_cargo_diagnostic_code_refused')
    payload = {
        'schema': 'aegis_auto_native_cargo_failure_v1',
        'label': label,
        'reason': reason,
        'returncode': returncode if returncode is not None else -255,
        'returncode_observed': returncode is not None,
        'closed': closed,
        'reaped': reaped,
        'custody_lost': custody_lost,
        'interrupted': interrupted,
        'stdout_sha256': hashes.get('stdout_sha256'),
        'stderr_sha256': hashes.get('stderr_sha256'),
        'release_acceptance': False,
    }
    path = directory / (label + '.failure.json')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        encoded = (json.dumps(payload, sort_keys=True, separators=(',', ':')) + '\n').encode()
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)
    dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(dirfd)
    finally:
        os.close(dirfd)


def refusal_token(error):
    """Closed refusal code only: never str() of other exceptions (paths)."""
    text = str(error) if isinstance(error, RuntimeError) else ''
    return text if re.fullmatch(r'[a-zA-Z0-9_]{1,80}', text) else type(error).__name__


def sync_stage_arm_outputs(directory, out, err):
    """Best effort after group closure: any refused owned step (a FullTun
    stage-arm, a native selector) is followed within seconds by a host-forced
    Stop that keeps only fsynced guest bytes (r13 stage-arm, r15 #36 test
    logs). Never raises; never changes the owned result."""
    for path in (out, err, directory):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            continue
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)


def owned(argv, directory, label, seconds, limit, env):
    """Own leader PID until group closure, including every exception path."""
    out, err = directory / (label + '.stdout'), directory / (label + '.stderr')
    fds = []
    proc = None
    reaped = False
    custody_lost = False
    closed = False
    failure = None
    failure_code = None
    returncode = None
    interrupted = False
    prior_handlers = {}

    def interrupted_signal(signum, frame):
        nonlocal interrupted, failure_code
        # Defer interruption into the owned control loop; a second signal
        # cannot escape its finally and abandon an unreaped child.
        interrupted = True
        if failure_code is None:
            failure_code = 'interrupted'

    def observe():
        nonlocal custody_lost, failure_code
        try:
            result = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            custody_lost = True
            if failure_code is None:
                failure_code = 'custody_lost'
            raise
        if result is not None and result.si_pid != proc.pid:
            custody_lost = True
            if failure_code is None:
                failure_code = 'custody_lost'
            refuse('owned_process_identity_changed')
        return result

    def group_identity():
        nonlocal failure_code
        # Only while direct child remains un-reaped and waitid establishes
        # custody; no signalling a previously reaped/reusable PID or PGID.
        if reaped or custody_lost:
            if failure_code is None:
                failure_code = 'custody_lost'
            refuse('owned_process_custody_lost')
        if os.getpgid(proc.pid) != proc.pid or os.getsid(proc.pid) != proc.pid:
            if failure_code is None:
                failure_code = 'group_identity_changed'
            refuse('owned_process_group_identity_changed')

    def members():
        nonlocal failure_code
        found = []
        for entry in Path('/proc').iterdir():
            if not entry.name.isdecimal() or int(entry.name) == proc.pid:
                continue
            try:
                text = (entry / 'stat').read_text()
            except FileNotFoundError:
                continue
            fields = text[text.rindex(')') + 2:].split()
            if len(fields) < 4:
                if failure_code is None:
                    failure_code = 'observation_invalid'
                refuse('owned_process_observation_invalid')
            if int(fields[2]) == proc.pid and int(fields[3]) == proc.pid:
                found.append(int(entry.name))
        return found

    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            prior_handlers[signum] = signal.signal(signum, interrupted_signal)
        for path in (out, err):
            fds.append(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=fds[0], stderr=fds[1],
                                env=env, start_new_session=True)
        # Encompassing finally applies immediately after successful Popen.
        cutoff = time.monotonic() + seconds
        while True:
            if interrupted:
                refuse('owned_interrupted')
            if observe() is not None:
                break
            group_identity()
            if sum(path.stat().st_size for path in (out, err)) > limit:
                failure_code = 'output_limit'
                refuse('output_limit')
            if time.monotonic() >= cutoff:
                failure_code = 'deadline'
                refuse('deadline')
            time.sleep(0.01)
        if sum(path.stat().st_size for path in (out, err)) > limit:
            failure_code = 'output_limit'
            refuse('output_limit')
        if members():
            failure_code = 'descendants_unclosed'
            refuse('owned_descendants_unclosed')
    except BaseException as error:
        failure = error
        if failure_code is None:
            failure_code = 'setup_failed' if proc is None else 'owned_exception'
    finally:
        for fd in fds:
            try:
                os.close(fd)
            except BaseException:
                if failure is None:
                    failure = RuntimeError('owned_output_close_failed')
                    if failure_code is None:
                        failure_code = 'output_close_failed'
        if interrupted and failure is None:
            failure = RuntimeError('owned_interrupted')
            if failure_code is None:
                failure_code = 'interrupted'
        if proc is not None:
            cleanup_end = time.monotonic() + 10
            signalled = False
            while time.monotonic() < cleanup_end and not reaped and not custody_lost:
                try:
                    terminal = observe()
                    group_identity()
                    # Active /proc/output observation faults must not prevent
                    # signalling a still-owned, unreaped group. Establish child
                    # and PGID custody first, then kill BEFORE optional reads.
                    if failure is not None and not signalled:
                        os.killpg(proc.pid, signal.SIGKILL)
                        signalled = True
                    try:
                        descendants = members()
                    except BaseException:
                        if failure is None:
                            failure = RuntimeError('owned_cleanup_observation_failed')
                            if failure_code is None:
                                failure_code = 'cleanup_observation_failed'
                        if not signalled:
                            os.killpg(proc.pid, signal.SIGKILL)
                            signalled = True
                        terminal = observe()
                        # Group closure remains unproved, therefore cannot
                        # PASS; nevertheless reap the killed owned leader.
                        if terminal is not None:
                            waited, status = os.waitpid(proc.pid, os.WNOHANG)
                            if waited == proc.pid:
                                reaped = True
                                returncode = os.waitstatus_to_exitcode(status)
                                proc.returncode = returncode
                                break
                            if waited != 0:
                                custody_lost = True
                                break
                        raise
                    if failure is not None or terminal is None or descendants:
                        if not signalled:
                            # Retained leader proves PID/SID cannot be reused.
                            os.killpg(proc.pid, signal.SIGKILL)
                            signalled = True
                        terminal = observe()
                        descendants = members()
                    if terminal is not None and not descendants:
                        # Reap exactly once AFTER group closure evidence. Never
                        # inspect/signal by this PID once waitpid releases it.
                        waited, status = os.waitpid(proc.pid, os.WNOHANG)
                        if waited == proc.pid:
                            reaped = True
                            returncode = os.waitstatus_to_exitcode(status)
                            proc.returncode = returncode
                            closed = True
                            break
                        if waited != 0:
                            custody_lost = True
                            break
                except ChildProcessError:
                    custody_lost = True
                    break
                except BaseException:
                    # An interrupt or observation fault cannot bypass cleanup
                    # or become PASS. Retry only cleanup under its ORIGINAL
                    # finite deadline; never reset test/custody budgets.
                    if failure is None:
                        failure = RuntimeError('owned_cleanup_observation_failed')
                        if failure_code is None:
                            failure_code = 'cleanup_observation_failed'
                try:
                    time.sleep(0.01)
                except BaseException:
                    if failure is None:
                        failure = RuntimeError('owned_cleanup_interrupted')
                        if failure_code is None:
                            failure_code = 'cleanup_interrupted'
            if not closed:
                failure = RuntimeError('owned_process_unclosed')
                if failure_code is None:
                    failure_code = 'group_unclosed'
        for signum, previous in prior_handlers.items():
            signal.signal(signum, previous)
    if interrupted and failure is None:
        failure = RuntimeError('owned_interrupted')
        if failure_code is None:
            failure_code = 'interrupted'
    sync_stage_arm_outputs(directory, out, err)
    if label in CARGO_DIAGNOSTIC_LABELS:
        hashes = {}
        if closed and reaped and not custody_lost:
            try:
                hashes = sync_cargo_outputs(directory, out, err, limit)
            except BaseException:
                if failure is None:
                    failure = RuntimeError('owned_cargo_output_sync_failed')
                if failure_code is None:
                    failure_code = 'output_sync_failed'
        if failure is not None or not closed or not reaped or custody_lost or returncode != 0:
            reason = failure_code or ('nonzero_exit' if closed and reaped
                                      and not custody_lost else 'group_unclosed')
            try:
                cargo_failure_receipt(directory, label, reason, returncode, closed, reaped,
                                      custody_lost, interrupted, hashes)
            except BaseException:
                raise RuntimeError('owned_cargo_failure_receipt_failed') from None
    if failure is not None:
        raise failure
    if not closed or not reaped or custody_lost or returncode != 0:
        refuse('command_failed_or_unclosed')
    return out, err


FAILURE_DURABILITY_SCHEMA = 'aegis_auto_native_failure_durability_v1'
FAILURE_DURABILITY_ENTRIES = 1024


def durable_failure_evidence(root, directory):
    """Failed native run only, after the aggregate receipt is saved.

    The host force-stops the guest right after a signed failure request, and
    only fsynced guest bytes survive (r15 lost the #36 typed error and the
    guardian's redirect counters). Fsync the run's own top-level files and
    directories, then flush journald and the page cache through owned(),
    each bounded. Closed codes only, no stdout; catches Exception only so an
    outer bound or interrupt still propagates.
    """
    record = {'schema': FAILURE_DURABILITY_SCHEMA, 'files_synced': 0,
              'sync_errors': 0, 'journal_sync': 'not_run',
              'filesystem_sync': 'not_run', 'release_acceptance': False}
    for base in (Path(root), Path(directory)):
        try:
            names = sorted(os.listdir(base))[:FAILURE_DURABILITY_ENTRIES]
        except Exception:
            record['sync_errors'] += 1
            continue
        for name in names:
            try:
                fd = os.open(base / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            except Exception:
                record['sync_errors'] += 1
                continue
            try:
                if stat.S_ISREG(os.fstat(fd).st_mode):
                    os.fsync(fd)
                    record['files_synced'] += 1
            except Exception:
                record['sync_errors'] += 1
            finally:
                os.close(fd)
        try:
            fd = os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except Exception:
            record['sync_errors'] += 1
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}
    for key, argv, label in (
            ('journal_sync', ['/usr/bin/journalctl', '--sync'], 'failure-durability-journal-sync'),
            ('filesystem_sync', ['/usr/bin/sync'], 'failure-durability-sync')):
        try:
            owned(argv, Path(root), label, 10, 65536, env)
            record[key] = 'ok'
        except Exception as error:
            record[key] = refusal_token(error)
    try:
        save(Path(root) / 'failure-durability.json', record)
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except Exception:
        pass
    return record


def prerequisites():
    if sys.platform != 'linux' or os.geteuid() != 0:
        refuse('root_linux_required')
    status = Path('/proc/self/status').read_text()
    caps = next((line.split()[1] for line in status.splitlines() if line.startswith('CapEff:')), None)
    if caps is None or not int(caps, 16) & (1 << 12):
        refuse('cap_net_admin_missing')
    if not Path('/run/systemd/system').is_dir() or not Path('/proc/net/if_inet6').exists():
        refuse('systemd_or_ipv6_missing')
    try:
        tun = Path('/dev/net/tun').stat()
    except FileNotFoundError:
        refuse('real_tun_node_missing')
    if not stat.S_ISCHR(tun.st_mode) or (os.major(tun.st_rdev), os.minor(tun.st_rdev)) != (10, 200):
        refuse('real_tun_node_missing')
    try:
        fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            fcntl.ioctl(fd, 0x800454cf, bytearray(4), True)  # TUNGETFEATURES
        finally:
            os.close(fd)
    except OSError:
        refuse('real_tun_driver_unavailable')
    required = ('ip', 'iptables', 'ip6tables', 'nft', 'curl', 'getent', 'python3', 'systemctl', 'systemd-run', 'timeout', 'openssl')
    if any(shutil.which(name) is None for name in required):
        refuse('host_command_missing')
    tmp = Path('/tmp').stat()
    if tmp.st_uid != 0 or not stat.S_ISDIR(tmp.st_mode) or not tmp.st_mode & stat.S_ISVTX:
        refuse('trusted_tmp_ancestor_missing')
    # This preflight reads only host state. Actual frozen Rust component tests
    # exercise ownership, O_TMPFILE/linkat/renameat2/procfs on their real mounts.


def _openssl_identity(arguments, cwd, output_limit=16384):
    command = ['/usr/bin/openssl', *arguments]
    result = subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=30, check=False)
    if result.returncode or len(result.stdout) > output_limit or len(result.stderr) > output_limit:
        refuse('capture_relay_identity_generation_failed')
    return result.stdout


def _private_file(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())


_ED25519_V1_PREFIX = bytes.fromhex('302e020100300506032b65700422')
_ED25519_V2_PREFIX = bytes.fromhex('3051020101300506032b65700422')
_ED25519_SPKI_PREFIX = bytes.fromhex('302a300506032b6570032100')


def _single_pem_der(value, label, maximum):
    if type(value) is not bytes or not 0 < len(value) <= maximum:
        refuse('capture_device_qa_key_encoding_invalid')
    lines = value.splitlines(keepends=True)
    if (len(lines) < 3 or lines[0] != b'-----BEGIN ' + label + b'-----\n'
            or lines[-1] != b'-----END ' + label + b'-----\n'
            or any(not line.endswith(b'\n') or not 1 <= len(line) - 1 <= 64
                   or re.fullmatch(rb'[A-Za-z0-9+/=]+', line[:-1]) is None
                   for line in lines[1:-1])):
        refuse('capture_device_qa_key_encoding_invalid')
    encoded = b''.join(line[:-1] for line in lines[1:-1])
    try:
        der = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        refuse('capture_device_qa_key_encoding_invalid')
    if base64.b64encode(der) != encoded:
        refuse('capture_device_qa_key_encoding_invalid')
    return der


def _device_qa_key_bytes(original):
    der = _single_pem_der(original, b'PRIVATE KEY', 4096)
    embedded = None
    if len(der) == 83 and der.startswith(_ED25519_V2_PREFIX) and der[48:51] == b'\x81\x21\x00':
        private = der[14:48]
        embedded = der[51:83]
    elif len(der) == 48 and der.startswith(_ED25519_V1_PREFIX):
        private = der[14:48]
    else:
        refuse('capture_device_qa_key_shape_invalid')
    if len(private) != 34 or private[:2] != b'\x04\x20':
        refuse('capture_device_qa_key_shape_invalid')
    canonical_der = _ED25519_V1_PREFIX + private
    if len(canonical_der) != 48:
        refuse('capture_device_qa_key_shape_invalid')
    encoded = base64.b64encode(canonical_der)
    pem = (b'-----BEGIN PRIVATE KEY-----\n' +
           b'\n'.join(encoded[i:i + 64] for i in range(0, len(encoded), 64)) +
           b'\n-----END PRIVATE KEY-----\n')
    return pem, embedded


def _verify_device_qa_key(original, qa_path, cert_path):
    canonical, embedded = _device_qa_key_bytes(original)
    if regular(qa_path, 4096) != canonical:
        refuse('capture_device_qa_key_changed')
    qa_public = _openssl_identity(['pkey', '-in', str(qa_path), '-pubout'],
                                  qa_path.parent)
    cert_public = _openssl_identity(['x509', '-in', str(cert_path),
                                     '-pubkey', '-noout'], qa_path.parent)
    qa_der = _single_pem_der(qa_public, b'PUBLIC KEY', 256)
    cert_der = _single_pem_der(cert_public, b'PUBLIC KEY', 256)
    if (len(qa_der) != 44 or not qa_der.startswith(_ED25519_SPKI_PREFIX)
            or qa_der != cert_der or
            (embedded is not None and embedded != qa_der[-32:])):
        refuse('capture_device_qa_key_public_mismatch')


def _relay_identity_ssl_preflight(identity, device):
    try:
        outer = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        outer.load_cert_chain(str(identity / 'outer-server.pem'),
                              str(identity / 'outer-server.key'))
        outer.load_verify_locations(cafile=str(identity / 'outer-ca.pem'))
        inner = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        inner.load_cert_chain(str(identity / 'inner-server.pem'),
                              str(identity / 'inner-server.key'))
        inner.load_verify_locations(cafile=str(identity / 'inner-ca.pem'))
        qa = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        qa.load_cert_chain(str(device / 'device.pem'),
                           str(device / 'device-qa.key'))
    except OSError:
        refuse('capture_relay_identity_ssl_preflight_failed')


_NATIVE_BOOTSTRAP_NAMES = (
    'aegis_initrd_policy.py', 'aegis_initrd_classic.py',
    'aegis_initrd_classic_editions.json',
    'aegis_auto_foreign_policy.py', 'aegis_auto_ufw_pins.json')
# Exactly the separately reviewed classic boot profile of the running kernel
# architecture. Another architecture's profile, or an unknown one, refuses.
_NATIVE_CLASSIC_BOOT_PROFILES = {
    'aarch64': 'initramfs-tools-0.142ubuntu25.8-arm64-local-v1',
    'x86_64': 'initramfs-tools-0.142ubuntu25.8-amd64-local-v1',
}


def _native_bootstrap_command(argv, seconds):
    """Bound verifier output while reading it, and settle its process group."""
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
        env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C', 'LC_ALL': 'C'})
    streams = {process.stdout.fileno(): (bytearray(), 65536),
               process.stderr.fileno(): (bytearray(), 4096)}
    output = streams[process.stdout.fileno()][0]
    error = streams[process.stderr.fileno()][0]
    deadline = time.monotonic() + seconds
    try:
        while streams:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                refuse('native_bootstrap_verifier_timeout')
            ready, _, _ = select.select(list(streams), [], [], remaining)
            for fd in ready:
                data, limit = streams[fd]
                chunk = os.read(fd, min(4096, limit + 1 - len(data)))
                if not chunk:
                    del streams[fd]
                else:
                    data.extend(chunk)
                    if len(data) > limit:
                        refuse('native_bootstrap_verifier_output_bound')
        code = process.wait(timeout=max(0.001, deadline - time.monotonic()))
        return subprocess.CompletedProcess(argv, code, bytes(output), bytes(error))
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()


class _NativeBootstrapHelpers:
    """Read-only reuse of the exact four helpers of an attested classic boot.

    This context is private to generic provisioning. A matching helper alone
    never grants reuse: the entire bootstrap roster and real boot must pass
    before any helper or unit is created. The four reuse calls run first, so
    directory generations remain unchanged throughout their authorization.
    """

    def __init__(self, library, source_pins):
        self.library = library
        self.source_pins = source_pins
        self.directories = []
        self.files = {}
        self.active = False

    @staticmethod
    def _generation(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                info.st_gid, info.st_nlink, info.st_size,
                info.st_mtime_ns, info.st_ctime_ns)

    def _directory(self, path, parent_fd=None):
        fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                     os.O_CLOEXEC, dir_fd=parent_fd)
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
                info.st_gid != 0 or info.st_mode & 0o022):
            os.close(fd)
            refuse('native_bootstrap_directory_untrusted')
        self.directories.append((fd, self._generation(info)))
        return fd

    def _parent(self, path):
        if not path.is_absolute() or '..' in path.parts:
            refuse('native_bootstrap_absolute_path_required')
        fd = self._directory('/')
        for part in path.parent.parts[1:]:
            fd = self._directory(part, fd)
        return fd

    def _file(self, path, maximum, mode=None):
        parent = self._parent(path)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     os.O_CLOEXEC, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                    info.st_gid != 0 or info.st_nlink != 1 or
                    not 0 < info.st_size <= maximum or info.st_mode & 0o022 or
                    mode is not None and stat.S_IMODE(info.st_mode) != mode):
                refuse('native_bootstrap_file_untrusted')
            hasher = hashlib.sha256()
            count = 0
            while chunk := os.read(fd, min(65536, maximum + 1 - count)):
                count += len(chunk)
                if count > maximum:
                    refuse('native_bootstrap_file_bound')
                hasher.update(chunk)
            if count != info.st_size or self._generation(os.fstat(fd)) != self._generation(info):
                refuse('native_bootstrap_file_changed')
            self.files[path] = (fd, parent, self._generation(info), hasher.hexdigest())
            return hasher.hexdigest()
        except BaseException:
            os.close(fd)
            raise

    def _roster(self, maximum=len(_NATIVE_BOOTSTRAP_NAMES)):
        # Refuse an extra member without accumulating an unbounded directory.
        with os.scandir(self.library_fd) as entries:
            names = set()
            for entry in entries:
                if len(names) == maximum:
                    refuse('native_bootstrap_roster_refused')
                names.add(entry.name)
        return names

    def verify(self, final_roster=None):
        # Only these two directories acquire our own new regular files. Their
        # root ownership/mode/inode remain fixed; all other held generations
        # stay exact. Every reused file is fully rehashed before execution.
        growing = set()
        if final_roster is not None:
            growing = {self.library_generation[:2], self.helper_root_generation[:2]}
        for fd, generation in self.directories:
            current = self._generation(os.fstat(fd))
            if (current[:6] != generation[:6] if generation[:2] in growing
                    else current != generation):
                refuse('native_bootstrap_directory_changed')
        for path, (fd, parent, generation, _) in self.files.items():
            if (self._generation(os.fstat(fd)) != generation or
                    self._generation(os.stat(path.name, dir_fd=parent,
                        follow_symlinks=False)) != generation):
                refuse('native_bootstrap_file_changed')
        # Confirm each held parent is still reachable through its original
        # root-owned name; an FD alone would miss an ancestor replacement.
        for path in (self.library, *self.files):
            fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                for part in path.parts[1:-1]:
                    child = os.open(part, os.O_RDONLY | os.O_DIRECTORY |
                                    os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    os.close(fd)
                    fd = child
                current = self._generation(os.stat(path.name, dir_fd=fd,
                    follow_symlinks=False))
                expected = (self.library_generation if path == self.library
                            else self.files[path][2])
                if (current[:6] != expected[:6] if expected[:2] in growing
                        else current != expected):
                    refuse('native_bootstrap_path_changed')
            finally:
                os.close(fd)
        expected_names = (set(_NATIVE_BOOTSTRAP_NAMES) if final_roster is None
                          else set(final_roster))
        if self._roster(len(expected_names)) != expected_names:
            refuse('native_bootstrap_roster_refused')
        if final_roster is not None:
            for path, (fd, parent, generation, expected_sha) in self.files.items():
                os.lseek(fd, 0, os.SEEK_SET)
                hasher = hashlib.sha256()
                remaining = generation[6]
                while remaining:
                    chunk = os.read(fd, min(65536, remaining))
                    if not chunk:
                        refuse('native_bootstrap_file_changed')
                    remaining -= len(chunk)
                    hasher.update(chunk)
                if (os.read(fd, 1) or hasher.hexdigest() != expected_sha or
                        self._generation(os.fstat(fd)) != generation or
                        self._generation(os.stat(path.name, dir_fd=parent,
                            follow_symlinks=False)) != generation):
                    refuse('native_bootstrap_file_changed')

    def __enter__(self):
        try:
            try:
                parent = self._parent(self.library)
                self.helper_root_generation = self._generation(os.fstat(parent))
                self.library_fd = self._directory(self.library.name, parent)
            except FileNotFoundError:
                return self
            self.library_generation = self._generation(os.fstat(self.library_fd))
            names = self._roster()
            if not names:
                return self
            if names != set(_NATIVE_BOOTSTRAP_NAMES):
                refuse('native_bootstrap_roster_refused')
            for name in _NATIVE_BOOTSTRAP_NAMES:
                source = 'scripts/lib/' + name
                expected = self.source_pins[source]
                if (digest(regular(Path(source), 1 << 20)) != expected or
                        self._file(self.library / name, 1 << 20, 0o500) != expected):
                    refuse('native_bootstrap_source_mismatch')
            kernel = os.uname().release
            if re.fullmatch(r'[A-Za-z0-9_.+-]{1,128}', kernel) is None:
                refuse('native_bootstrap_kernel_refused')
            boot_profile = _NATIVE_CLASSIC_BOOT_PROFILES.get(os.uname().machine)
            if boot_profile is None:
                refuse('native_bootstrap_architecture_refused')
            image = Path('/boot/initrd.img-' + kernel)
            image_sha = self._file(image, 256 << 20)
            self.verify()
            size = self.files[image][2][6]
            seconds = 60 + (size + (1 << 20) - 1) // (1 << 20)
            checked = _native_bootstrap_command(['/usr/bin/python3', '-I', '-B',
                str(self.library / 'aegis_initrd_policy.py'), 'verify', '--boot',
                '--backend', 'classic'], seconds)
            if checked.returncode or not checked.stdout:
                refuse('native_bootstrap_boot_verifier_failed')
            proof = json.loads(checked.stdout)
            if (type(proof) is not dict or
                    proof.get('image_profile_verified') is not True or
                    proof.get('boot_identity_verified') is not True or
                    proof.get('boot_profile') != boot_profile or
                    proof.get('initramfs_network') != 'absent_verified' or
                    proof.get('network_manager') != 'absent' or
                    proof.get('installed_acceptance') is not False or
                    proof.get('boot_acceptance') is not False or
                    proof.get('kernel') != kernel or
                    proof.get('initrd_sha256') != image_sha or
                    re.fullmatch('[a-f0-9]{64}', str(proof.get('build_nonce', ''))) is None):
                refuse('native_bootstrap_boot_proof_refused')
            self.verify()
            self.active = True
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def reuse(self, source_path, installed_path, mode, source_pins):
        if (not self.active or mode != 0o500 or
                source_pins is not self.source_pins or
                installed_path.parent != self.library or
                installed_path.name not in _NATIVE_BOOTSTRAP_NAMES or
                source_path != 'scripts/lib/' + installed_path.name):
            refuse('native_bootstrap_reuse_refused')
        self.verify()
        if self.files[installed_path][3] != source_pins[source_path]:
            refuse('native_bootstrap_source_mismatch')

    def __exit__(self, *_):
        for fd, *_ in self.files.values():
            os.close(fd)
        for fd, _ in reversed(self.directories):
            os.close(fd)
        self.files.clear()
        self.directories.clear()
        self.active = False


def _install_exact_source(source_path, installed_path, mode, source_pins, bootstrap=None):
    """Create a fixed protected installed file only on a disposable host."""
    if bootstrap is not None:
        bootstrap.reuse(source_path, installed_path, mode, source_pins)
        return
    parent = installed_path.parent
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        refuse('native_helper_parent_untrusted')
    if installed_path.exists() or installed_path.is_symlink():
        refuse('native_helper_foreign_install_refused')
    data = regular(Path(source_path), 1 << 20)
    if digest(data) != source_pins[source_path]:
        refuse('native_helper_source_changed')
    fd = os.open(installed_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 mode)
    with os.fdopen(fd, 'wb') as output:
        os.fchmod(output.fileno(), mode)
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    if digest(regular(installed_path, 1 << 20)) != source_pins[source_path]:
        refuse('native_helper_installed_bytes_changed')


def install_passive_generic_guardian(installed_worker, source_pins):
    """Install real pinned helpers for generic native AUTO without arming deny."""
    helper_root = Path('/usr/local/lib/aegis/helpers')
    library = helper_root / 'lib'
    with _NativeBootstrapHelpers(library, source_pins) as bootstrap:
        if bootstrap.active:
            for name in _NATIVE_BOOTSTRAP_NAMES:
                _install_exact_source('scripts/lib/' + name, library / name,
                                      0o500, source_pins, bootstrap=bootstrap)
        final_roster = set(_NATIVE_BOOTSTRAP_NAMES) if bootstrap.active else set()
        for name in ('aegis_auto_guardian', 'aegis_auto_guard_policy',
                     'aegis_auto_foreign_policy', 'aegis_auto_foreign_monitor',
                     'aegis_auto_ufw_pins', 'aegis_initrd_policy', 'aegis_initrd_classic',
                     'aegis_auto_native_witness', 'aegis_auto_sink',
                     'aegis_auto_trace_rollback', 'aegis_auto_capture',
                     'aegis_auto_endpoint', 'aegis_auto_witness_topology',
                     'aegis_auto_capture_topology', 'aegis_auto_launch',
                     'aegis_auto_guardian_watchdog'):
            suffix = '.json' if name == 'aegis_auto_ufw_pins' else '.py'
            final_roster.add(name + suffix)
            source_path = 'scripts/lib/' + name + suffix
            if bootstrap.active and name + suffix in _NATIVE_BOOTSTRAP_NAMES:
                continue
            _install_exact_source(source_path, library / (name + suffix), 0o500,
                                  source_pins)
        _install_exact_source('scripts/aegis-device-egress-guard.sh',
                              helper_root / 'aegis-device-egress-guard.sh', 0o755,
                              source_pins)
        _install_exact_source('scripts/lib/aegis-device-guard-ruleset-settle.sh',
                              library / 'aegis-device-guard-ruleset-settle.sh', 0o755, source_pins)
        final_roster.add('aegis-device-guard-ruleset-settle.sh')
        _install_exact_source('scripts/lib/root-state.sh',
                              library / 'root-state.sh', 0o644, source_pins)
        for name in ('aegis-auto-guardian', 'aegis-auto-guardian-watchdog',
                     'aegis-foreign-policy-monitor',
                     'aegis-auto-witness-topology', 'aegis-auto-capture-topology',
                     'aegis-auto-trace-rollback-actor',
                     'aegis-auto-trace-rollback'):
            source_path = 'packaging/systemd/' + name + '.service'
            _install_exact_source(source_path,
                                  Path('/etc/systemd/system') / (name + '.service'),
                                  0o644, source_pins)
        _install_exact_source('packaging/systemd/aegis-auto-trace-rollback.timer',
                              Path('/etc/systemd/system/aegis-auto-trace-rollback.timer'),
                              0o644, source_pins)
        # The guardian's provision receipt also hashes the terminal migration
        # sources (TERMINAL_INSTALLED_SOURCES); install them as install.sh does.
        for name in ('aegis_auto_terminal_register.py', 'aegis_auto_terminal_witness.py',
                     'aegis_auto_terminal_boot_store.py', 'aegis_auto_boot_transition.py'):
            final_roster.add(name)
            _install_exact_source('scripts/lib/' + name, library / name, 0o500, source_pins)
        final_roster.add('aegis-auto-terminal-hook')
        _install_exact_source('packaging/systemd/system-shutdown/aegis-auto-terminal-hook',
                              library / 'aegis-auto-terminal-hook', 0o500, source_pins)
        for name in ('aegis-auto-terminal-a@', 'aegis-auto-terminal-b@',
                     'aegis-auto-terminal-observer', 'aegis-auto-terminal-transition'):
            _install_exact_source('packaging/systemd/' + name + '.service',
                                  Path('/etc/systemd/system') / (name + '.service'),
                                  0o644, source_pins)
        final_roster.add('root-state.sh')
        if bootstrap.active:
            bootstrap.verify(final_roster=final_roster)
    provision = subprocess.run(
        ['/usr/bin/python3', '-I', '-B',
         str(library / 'aegis_auto_guardian.py'), 'provision',
         str(installed_worker)], stdin=subprocess.DEVNULL,
        capture_output=True, timeout=15, check=False,
        env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C', 'LC_ALL': 'C'})
    if provision.returncode or not 0 < len(provision.stdout) <= 16384 or len(provision.stderr) > 4096:
        refuse('native_generic_guardian_provision_failed')
    guardian_receipt = json.loads(provision.stdout)
    if guardian_receipt.get('schema') != 'aegis_auto_guardian_install_v1' or guardian_receipt.get('guard_unit_sha256') is not None:
        refuse('native_generic_guardian_receipt_refused')
    receipt_path = Path('/var/lib/aegis-install/client/auto-guardian-install.json')
    _private_file(receipt_path, provision.stdout.rstrip(b'\n') + b'\n')
    for argv in (['/usr/bin/systemctl', 'daemon-reload'],
                 ['/usr/bin/systemctl', 'start', 'aegis-auto-guardian-watchdog.service'],
                 ['/usr/bin/systemctl', 'start', 'aegis-auto-guardian.service']):
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=15, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C',
                                     'LC_ALL': 'C'})
        if result.returncode or len(result.stdout) > 4096 or len(result.stderr) > 4096:
            refuse('native_generic_guardian_pid1_start_failed')
    for name, script, socket_path in (
            ('aegis-auto-guardian-watchdog.service',
             library / 'aegis_auto_guardian_watchdog.py',
             Path('/run/aegis-auto-guardian-watchdog/authority.sock')),
            ('aegis-auto-guardian.service', library / 'aegis_auto_guardian.py',
             Path('/run/aegis-auto-guard/authority.sock'))):
        deadline = time.monotonic() + 5
        while True:
            shown = subprocess.run(['/usr/bin/systemctl', 'show', name,
                                    '-p', 'ActiveState', '-p', 'MainPID',
                                    '-p', 'ControlGroup', '--no-pager'],
                                   stdin=subprocess.DEVNULL, capture_output=True,
                                   timeout=3, check=False,
                                   env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C',
                                        'LC_ALL': 'C'})
            if shown.returncode == 0 and len(shown.stdout) <= 4096:
                fields = dict(line.split('=', 1) for line in
                              shown.stdout.decode('ascii').splitlines() if '=' in line)
                if (fields.get('ActiveState') == 'active'
                        and fields.get('MainPID', '').isdecimal()
                        and int(fields['MainPID']) > 1
                        and fields.get('ControlGroup') == '/system.slice/' + name
                        and socket_path.exists()):
                    pid = int(fields['MainPID'])
                    actual = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')[:5]
                    sock = socket_path.lstat()
                    if (actual == [b'/usr/bin/python3', b'-I', b'-B',
                                   str(script).encode(), b'serve']
                            and stat.S_ISSOCK(sock.st_mode) and sock.st_uid == 0
                            and stat.S_IMODE(sock.st_mode) == 0o600):
                        break
            if time.monotonic() >= deadline:
                refuse('native_generic_guardian_pid1_readback_failed')
            time.sleep(0.1)
    return {'install_receipt_path': str(receipt_path),
            'install_receipt_sha256': digest(regular(receipt_path, 16384))}


def _capture_relay_identity(relay_dir, server, client):
    """Issue one disposable, statically pinned device inner-TLS relay."""
    identity = relay_dir / 'identity'
    identity.mkdir(mode=0o700)
    os.chmod(identity, 0o700)
    _openssl_identity(['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                       '-keyout', 'outer-ca.key', '-out', 'outer-ca.pem',
                       '-days', '1', '-subj', '/CN=aegis-auto-outer-ca',
                       '-addext', 'basicConstraints=critical,CA:TRUE',
                       '-addext', 'keyUsage=critical,keyCertSign,cRLSign'], identity)
    _openssl_identity(['req', '-new', '-newkey', 'rsa:2048', '-nodes',
                       '-keyout', 'outer-server.key', '-out', 'outer-server.csr',
                       '-subj', '/CN=relay.aegis.test'], identity)
    _private_file(identity / 'outer-server.ext',
                  b'basicConstraints=critical,CA:FALSE\n'
                  b'keyUsage=critical,digitalSignature\n'
                  b'extendedKeyUsage=serverAuth\n'
                  b'subjectAltName=DNS:relay.aegis.test\n')
    _openssl_identity(['x509', '-req', '-in', 'outer-server.csr',
                       '-CA', 'outer-ca.pem', '-CAkey', 'outer-ca.key',
                       '-CAcreateserial', '-out', 'outer-server.pem', '-days', '1',
                       '-extfile', 'outer-server.ext'], identity)
    for path in identity.iterdir():
        if path.is_file():
            os.chmod(path, 0o600)
    for name in ('outer-ca.key', 'outer-ca.srl',
                 'outer-server.csr', 'outer-server.ext'):
        path = identity / name
        if path.exists():
            path.unlink()
    _openssl_identity(['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                       '-keyout', 'inner-ca.key', '-out', 'inner-ca.pem',
                       '-days', '1', '-subj', '/CN=aegis-auto-inner-ca',
                       '-addext', 'basicConstraints=critical,CA:TRUE',
                       '-addext', 'keyUsage=critical,keyCertSign,cRLSign'], identity)
    _openssl_identity(['req', '-new', '-newkey', 'rsa:2048', '-nodes',
                       '-keyout', 'inner-server.key', '-out', 'inner-server.csr',
                       '-subj', '/CN=origin.aegis.test'], identity)
    _private_file(identity / 'inner-server.ext',
                  b'basicConstraints=critical,CA:FALSE\n'
                  b'keyUsage=critical,digitalSignature\n'
                  b'extendedKeyUsage=serverAuth\n'
                  b'subjectAltName=DNS:origin.aegis.test\n')
    _openssl_identity(['x509', '-req', '-in', 'inner-server.csr',
                       '-CA', 'inner-ca.pem', '-CAkey', 'inner-ca.key',
                       '-CAcreateserial', '-out', 'inner-server.pem', '-days', '1',
                       '-extfile', 'inner-server.ext'], identity)
    device = identity / 'device'
    device.mkdir(mode=0o700)
    os.chmod(device, 0o700)
    registry = identity / 'registry.json'
    invitation = identity / 'invitation'
    response = identity / 'device-response.pem'
    def device_cli(argv):
        result = subprocess.run(argv, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=30, check=False)
        if result.returncode or len(result.stdout) > 16384 or len(result.stderr) > 16384:
            refuse('capture_device_identity_generation_failed')
    device_cli([str(client), 'device', 'prepare', '--device-id',
                'qa-capture-device', '--identity-dir', str(device),
                '--device-ca', str(identity / 'inner-ca.pem')])
    device_cli([str(server), 'device', '--registry', str(registry), 'init'])
    device_cli([str(server), 'device', '--registry', str(registry), 'invite',
                '--device-id', 'qa-capture-device', '--token-out', str(invitation),
                '--ttl-secs', '3600'])
    device_cli([str(server), 'device', '--registry', str(registry), 'issue',
                '--csr', str(device / 'device.csr'), '--invitation-file', str(invitation),
                '--ca-cert', str(identity / 'inner-ca.pem'),
                '--ca-key', str(identity / 'inner-ca.key'),
                '--certificate-out', str(response), '--lifetime-secs', '3600'])
    device_cli([str(client), 'device', 'complete', '--identity-dir', str(device),
                '--certificate', str(response),
                '--device-ca', str(identity / 'inner-ca.pem')])
    device_pem = regular(device / 'device.pem', 1 << 20).decode('ascii')
    blocks = re.findall(r'-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----',
                        device_pem)
    if len(blocks) != 1:
        refuse('capture_device_certificate_invalid')
    device_der_sha256 = digest(ssl.PEM_cert_to_DER_cert(blocks[0]))
    issued_key = regular(device / 'device.key', 4096)
    qa_key = device / 'device-qa.key'
    _private_file(qa_key, _device_qa_key_bytes(issued_key)[0])
    _verify_device_qa_key(issued_key, qa_key, device / 'device.pem')
    _relay_identity_ssl_preflight(identity, device)
    _openssl_identity(['verify', '-CAfile', 'inner-ca.pem', 'inner-server.pem'], identity)
    _openssl_identity(['verify', '-CAfile', 'inner-ca.pem',
                       'device/device.pem'], identity)
    for path in (identity / 'inner-ca.key', identity / 'inner-ca.srl',
                 identity / 'inner-server.csr', identity / 'inner-server.ext',
                 invitation, response, registry):
        if path.exists():
            path.unlink()
    for path in (identity / 'inner-ca.pem', identity / 'inner-server.pem',
                 identity / 'inner-server.key', device / 'device.pem',
                 device / 'device.key', qa_key):
        os.chmod(path, 0o600)
    socks_token = secrets.token_hex(32)
    config = relay_dir / 'server.toml'
    def q(value):
        return json.dumps(str(value))
    body = (
        f'listen = "10.231.80.2:443"\n'
        f'cert = {q(identity / "outer-server.pem")}\n'
        f'key = {q(identity / "outer-server.key")}\n'
        'auth_token = ""\n'
        'fallback = "close"\n'
        '[target_policy]\nprofile = "full_vpn_egress"\n'
        'allow_local_network = true\n'
        '[transport]\nquic_required = false\n'
        '[transport.inner_tls]\n'
        f'cert = {q(identity / "inner-server.pem")}\n'
        f'key = {q(identity / "inner-server.key")}\n'
        f'client_ca = {q(identity / "inner-ca.pem")}\n'
        f'allowed_client_sha256 = [{q(device_der_sha256)}]\n'
        '[limits]\nshutdown_grace_ms = 5000\n'
    ).encode()
    _private_file(config, body)
    fixture_config = relay_dir / 'client-fixture.toml'
    fixture_body = (
        'mode = "relay"\n'
        '[relay]\n'
        'server = "10.231.80.2:443"\n'
        'server_name = "relay.aegis.test"\n'
        'auth_token = ""\n'
        f'ca_cert = {q(identity / "outer-ca.pem")}\n'
        'tls_backend = "rustls"\n'
        'transport_priority = ["grpc_stream"]\n'
        'udp_transport_priority = ["grpc_datagram"]\n'
        '[relay.inner_tls]\n'
        'server_name = "origin.aegis.test"\n'
        f'server_ca = {q(identity / "inner-ca.pem")}\n'
        f'cert = {q(device / "device.pem")}\n'
        f'key = {q(device / "device.key")}\n'
        "[ingress]\nprimary = 'socks5'\n"
        "[socks]\nlisten = '127.0.0.1:0'\n"
        f'auth_token = {q(socks_token)}\n'
        '[direct]\npersist_state = false\n'
    ).encode()
    _private_file(fixture_config, fixture_body)
    _openssl_identity(['verify', '-CAfile', 'outer-ca.pem', 'outer-server.pem'], identity)
    checked = subprocess.run([str(server), '--config', str(config), 'config-check'],
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, timeout=30, check=False)
    if checked.returncode or len(checked.stdout) > 16384 or len(checked.stderr) > 16384:
        refuse('source_built_relay_config_refused')
    paths = {name: str((device if name in ('device.pem', 'device.key',
                                           'device-qa.key') else identity) / name)
             for name in ('outer-ca.pem', 'outer-server.pem', 'outer-server.key',
                          'inner-ca.pem', 'inner-server.pem', 'inner-server.key',
                          'device.pem', 'device.key', 'device-qa.key')}
    return {'schema': 'aegis_auto_capture_relay_identity_v1',
            'server_config': str(config), 'server_config_sha256': digest(body),
            'client_fixture_config': str(fixture_config),
            'client_fixture_config_sha256': digest(fixture_body),
            'files': {name: {'path': path, 'sha256': digest(regular(Path(path), 1 << 20))}
                      for name, path in paths.items()},
            'auth_profile': 'device_inner_tls',
            'device_der_sha256': device_der_sha256,
            'outer_server_name': 'relay.aegis.test',
            'listen_ipv4': '10.231.80.2', 'listen_port': 443,
            'sink_ipv6': 'fd77:ae91:1::2', 'sink_ipv4': '10.231.82.2',
            'sink_port': 18080}


def native_runtime_account_helper(source_pins):
    """Use the exact product admission and bounded NSS query, not a QA variant."""
    source_name = 'scripts/lib/aegis_installer_auto_v2.py'
    path = Path(source_name)
    raw = regular(path, 1 << 20)
    if digest(raw) != source_pins[source_name]:
        refuse('native_dedicated_account_source_changed')
    module = types.ModuleType('aegis_native_runtime_account')
    module.__file__ = str(path.absolute())
    exec(compile(raw, module.__file__, 'exec'), module.__dict__)
    return module


def install_native_dedicated_runtime(root, installed, fixture_config, source_pins):
    """Provision the real source-bound local service identity on a clean guest."""
    if os.geteuid() != 0:
        refuse('native_dedicated_root_required')
    nsswitch = Path('/etc/nsswitch.conf')
    info = nsswitch.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or info.st_nlink != 1 or info.st_mode & 0o022):
        refuse('native_dedicated_nss_source_refused')
    nss_bytes = regular(nsswitch, 1 << 20)
    helper = native_runtime_account_helper(source_pins)
    helper.local_account_nss(nss_bytes)
    if helper.runtime_nss_record() != {'status': 'absent'}:
        refuse('native_dedicated_foreign_account_refused')
    helper.runtime_account_preflight(Path('/var/lib/aegis-client'))
    state = Path('/var/lib/aegis-client')
    if state.exists() or state.is_symlink():
        refuse('native_dedicated_foreign_state_refused')
    created = subprocess.run(
        ['/usr/sbin/useradd', '--system', '--user-group', '--no-create-home',
         '--home-dir', str(state), '--shell', '/usr/sbin/nologin', 'aegis-svc'],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False,
        env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C', 'LC_ALL': 'C'})
    if created.returncode or len(created.stdout) > 4096 or len(created.stderr) > 4096:
        refuse('native_dedicated_account_creation_failed')
    account = helper.runtime_nss_record()
    helper.local_runtime_account(account, state)
    if regular(nsswitch, 1 << 20) != nss_bytes:
        refuse('native_dedicated_nss_generation_changed')
    state.mkdir(mode=0o750)
    os.chown(state, 0, account['gid'])
    os.chmod(state, 0o750)
    env_path = Path('/etc/default/aegis-client')
    unit_path = Path('/etc/systemd/system/aegis-client.service')
    if env_path.exists() or env_path.is_symlink() or unit_path.exists() or unit_path.is_symlink():
        refuse('native_dedicated_foreign_unit_refused')
    _install_exact_source('packaging/env/aegis-client.env.example', env_path,
                          0o644, source_pins)
    template_name = 'packaging/systemd/aegis-client.service'
    template = regular(Path(template_name), 1 << 20)
    if digest(template) != source_pins[template_name]:
        refuse('native_dedicated_unit_template_changed')
    text = template.decode('utf-8')
    replacements = {
        '__AEGIS_CLIENT_ENV_FILE__': (str(env_path), 1),
        '__AEGIS_CLIENT_STATE_DIR__': (str(state), 2),
        '__AEGIS_CLIENT_BIN__': (str(installed), 1),
        '__AEGIS_CLIENT_CONFIG__': (str(fixture_config), 1),
        '__AEGIS_CLIENT_RUNTIME_EVENTS_JSONL__': (str(state / 'runtime-events.jsonl'), 1),
    }
    for marker, (value, count) in replacements.items():
        if text.count(marker) != count or not value.startswith('/') or any(c.isspace() for c in value):
            refuse('native_dedicated_unit_render_refused')
        text = text.replace(marker, value)
    if re.search(r'__AEGIS_[A-Z_]+__', text):
        refuse('native_dedicated_unit_marker_remaining')
    _private_file(unit_path, text.encode())
    os.chmod(unit_path, 0o644)
    return {'schema': 1, 'user': 'aegis-svc', 'uid': account['uid'],
            'gid': account['gid'], 'nsswitch_sha256': digest(nss_bytes),
            'unit_sha256': digest(text.encode()),
            'environment_sha256': source_pins['packaging/env/aegis-client.env.example']}


def install_source_built_client(directory, record, source):
    """Install distinct root-owned client and relay files from exact build ELFs."""
    opt = Path('/opt')
    opt_info = opt.lstat()
    if (os.geteuid() != 0 or not stat.S_ISDIR(opt_info.st_mode)
            or opt_info.st_uid != 0 or opt_info.st_mode & 0o022):
        refuse('root_install_root_required')
    root = Path(tempfile.mkdtemp(prefix='aegis-auto-native-qa-', dir=opt))
    os.chmod(root, 0o755)
    candidate = root / 'bundle' / 'bin' / 'aegis-client'
    installed = root / 'installed' / 'aegis-client'
    relay = root / 'relay' / 'aegis-server'
    coordinator = root / 'coordinator' / 'aegis-client-test'
    for parent in (root / 'bundle', root / 'bundle' / 'bin', root / 'installed',
                   root / 'relay', root / 'coordinator'):
        expected_mode = 0o755 if parent == root / 'installed' else 0o700
        parent.mkdir(mode=expected_mode)
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            before = os.fstat(fd)
            if not stat.S_ISDIR(before.st_mode) or before.st_uid != 0:
                refuse('installed_parent_creation_refused')
            # mkdir is filtered by the process umask. The installed Main must
            # be traversable by the admitted dedicated service user.
            os.fchmod(fd, expected_mode)
            after = os.fstat(fd)
            current = parent.lstat()
            if (not stat.S_ISDIR(current.st_mode) or current.st_uid != 0
                    or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
                    or (after.st_dev, after.st_ino) != (current.st_dev, current.st_ino)
                    or stat.S_IMODE(after.st_mode) != expected_mode
                    or stat.S_IMODE(current.st_mode) != expected_mode):
                refuse('installed_parent_mode_refused')
        finally:
            os.close(fd)
    for build_key, sha_key, targets in (
            ('client_binary', 'client_binary_sha256', (candidate, installed)),
            ('server_binary', 'server_binary_sha256', (relay,)),
            ('binary', 'binary_sha256', (coordinator,))):
        build = Path(record[build_key])
        if not build.is_absolute() or not build.is_relative_to(directory / 'cargo-target'):
            refuse('source_build_path_refused')
        value = regular(build, 512 * 1024 * 1024)
        if not value.startswith(b'\x7fELF') or digest(value) != record[sha_key]:
            refuse('source_build_generation_changed')
        for path in targets:
            installed_mode = 0o555 if path == installed else 0o500
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         installed_mode)
            with os.fdopen(fd, 'wb') as output:
                os.fchmod(output.fileno(), installed_mode)
                output.write(value)
                output.flush()
                os.fsync(output.fileno())
            if digest(regular(path, 512 * 1024 * 1024)) != record[sha_key]:
                refuse('installed_build_generation_changed')
        del value
    # The production BindRuntimeService compiler captures both original
    # templates from the admitted public payload. Install the exact pinned
    # source bytes rather than letting a missing template masquerade as a
    # runtime-identity failure.
    public_templates = (
        'packaging/systemd/aegis-client.service',
        'packaging/env/aegis-client.env.example',
    )
    for path in public_templates:
        _install_exact_source(path, root / 'bundle' / path, 0o644, source)
    # Source-layout provenance has no public release manifest. This is the
    # actual installed source-built ELF, not a signed bundle or release claim.
    relay_identity = _capture_relay_identity(root / 'relay', relay, installed)
    runtime_account = install_native_dedicated_runtime(
        root, installed, relay_identity['client_fixture_config'], source)
    fixed_parent = Path('/var/lib/aegis-install/client')
    fixed_parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fixed_info = fixed_parent.lstat()
    if (not stat.S_ISDIR(fixed_info.st_mode) or fixed_info.st_uid != 0
            or fixed_info.st_mode & 0o022):
        refuse('capture_relay_receipt_parent_untrusted')
    # The staged production guard entry reopens these owner facts under its
    # InstallLock. This receipt identifies installed bytes; it never grants a
    # v2 device state or substitutes for host assessment.
    stage_owner = {
        'schema': 'aegis_auto_stage_owner_v1',
        'installed_binary': str(installed),
        'installed_binary_sha256': record['client_binary_sha256'],
        'base_unit_sha256': runtime_account['unit_sha256'],
        'environment_sha256': runtime_account['environment_sha256'],
        'config_path': relay_identity['client_fixture_config'],
        'config_sha256': relay_identity['client_fixture_config_sha256'],
        'state_dir': '/var/lib/aegis-client',
        'runtime_events_path': '/var/lib/aegis-client/runtime-events.jsonl',
        'user': runtime_account['user'],
        'uid': runtime_account['uid'],
        'gid': runtime_account['gid'],
        'source_template_sha256': source['packaging/systemd/aegis-client.service'],
        'source_env_sha256': source['packaging/env/aegis-client.env.example'],
    }
    stage_owner_path = fixed_parent / 'auto-stage-owner.json'
    _private_file(stage_owner_path,
                  (json.dumps(stage_owner, sort_keys=True, separators=(',', ':')) + '\n').encode())
    relay_install = {
        'schema': 'aegis_auto_capture_relay_install_v1',
        'head': record['head'],
        'server_source_closure_sha256': record['server_source_closure']['sha256'],
        'unit': 'aegis-auto-capture-relay-' + secrets.token_hex(16) + '.service',
        'server_binary_path': str(relay),
        'server_binary_sha256': record['server_binary_sha256'],
        'config_path': relay_identity['server_config'],
        'config_sha256': relay_identity['server_config_sha256'],
        'cert_path': relay_identity['files']['outer-server.pem']['path'],
        'cert_sha256': relay_identity['files']['outer-server.pem']['sha256'],
        'key_path': relay_identity['files']['outer-server.key']['path'],
        'key_sha256': relay_identity['files']['outer-server.key']['sha256'],
        'outer_ca_path': relay_identity['files']['outer-ca.pem']['path'],
        'outer_ca_sha256': relay_identity['files']['outer-ca.pem']['sha256'],
        'inner_cert_path': relay_identity['files']['inner-server.pem']['path'],
        'inner_cert_sha256': relay_identity['files']['inner-server.pem']['sha256'],
        'inner_key_path': relay_identity['files']['inner-server.key']['path'],
        'inner_key_sha256': relay_identity['files']['inner-server.key']['sha256'],
        'client_ca_path': relay_identity['files']['inner-ca.pem']['path'],
        'client_ca_sha256': relay_identity['files']['inner-ca.pem']['sha256'],
        'device_cert_path': relay_identity['files']['device.pem']['path'],
        'device_cert_sha256': relay_identity['files']['device.pem']['sha256'],
        'device_key_path': relay_identity['files']['device.key']['path'],
        'device_key_sha256': relay_identity['files']['device.key']['sha256'],
        'device_qa_key_path': relay_identity['files']['device-qa.key']['path'],
        'device_qa_key_sha256': relay_identity['files']['device-qa.key']['sha256'],
        'auth_profile': relay_identity['auth_profile'],
        'listen_ipv4': relay_identity['listen_ipv4'],
        'listen_port': relay_identity['listen_port'],
    }
    relay_install_path = fixed_parent / 'auto-capture-relay-install.json'
    _private_file(relay_install_path,
                  (json.dumps(relay_install, sort_keys=True, separators=(',', ':')) + '\n').encode())
    passive_guardian = install_passive_generic_guardian(coordinator, source)
    receipt = {'schema': 1, 'head': record['head'], 'source_pins': source,
        'binary_sha256': record['binary_sha256'],
        'client_binary_sha256': record['client_binary_sha256'],
        'server_binary_sha256': record['server_binary_sha256'],
        'public_payload_root': str(root / 'bundle'), 'candidate_binary': str(candidate),
        'installed_binary': str(installed), 'installed_relay_binary': str(relay),
        'installed_coordinator_binary': str(coordinator),
        'relay_identity': relay_identity,
        'public_templates': {path: source[path] for path in public_templates},
        'native_runtime_account': runtime_account,
        'stage_owner_receipt_sha256': digest(regular(stage_owner_path, 65536)),
        'relay_unit': relay_install['unit'],
        'relay_install_receipt_sha256': digest(regular(relay_install_path, 16384)),
        'passive_guardian': passive_guardian,
        'release_acceptance': False}
    save(root / 'provision-receipt.json', receipt)
    save(directory / 'provision-receipt.json', receipt)
    return receipt


def admitted_installed_client(directory, record, source):
    receipt = json.loads(regular(directory / 'provision-receipt.json', 65536))
    post_path = directory / 'native-stage-final-policy.json'
    post_policy = post_path.exists() or post_path.is_symlink()
    if (receipt.get('schema') != 1 or receipt.get('head') != record['head']
            or receipt.get('source_pins') != source
            or receipt.get('binary_sha256') != record['binary_sha256']
            or receipt.get('client_binary_sha256') != record['client_binary_sha256']
            or receipt.get('server_binary_sha256') != record['server_binary_sha256']
            or receipt.get('release_acceptance') is not False):
        refuse('installed_client_source_binding_changed')
    public_templates = (
        'packaging/systemd/aegis-client.service',
        'packaging/env/aegis-client.env.example',
    )
    if receipt.get('public_templates') != {path: source[path] for path in public_templates}:
        refuse('installed_client_template_receipt_changed')
    candidate = Path(receipt['candidate_binary'])
    installed = Path(receipt['installed_binary'])
    relay = Path(receipt['installed_relay_binary'])
    coordinator = Path(receipt['installed_coordinator_binary'])
    public = Path(receipt['public_payload_root'])
    install_root = public.parent
    if (not public.is_absolute() or install_root.parent != Path('/opt')
            or not install_root.name.startswith('aegis-auto-native-qa-')
            or candidate != public / 'bin' / 'aegis-client'
            or installed != install_root / 'installed' / 'aegis-client'
            or relay != install_root / 'relay' / 'aegis-server'
            or coordinator != install_root / 'coordinator' / 'aegis-client-test'
            or candidate == installed):
        refuse('installed_client_layout_changed')
    for parent in (Path('/opt'), install_root, public, public / 'bin',
                   install_root / 'installed', install_root / 'relay',
                   install_root / 'coordinator'):
        info = parent.lstat()
        expected_mode = 0o755 if parent in (install_root, install_root / 'installed') else (
            None if parent == Path('/opt') else 0o700)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022
                or expected_mode is not None
                and stat.S_IMODE(info.st_mode) != expected_mode):
            refuse('installed_client_parent_refused')
    for path in public_templates:
        installed_template = public / path
        for parent in (installed_template.parent, installed_template.parent.parent):
            info = parent.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                    or stat.S_IMODE(info.st_mode) != 0o700):
                refuse('installed_client_template_parent_changed')
        info = installed_template.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o644
                or digest(regular(installed_template, 1 << 20)) != source[path]):
            refuse('installed_client_template_changed')
    identities = []
    for path, expected in ((candidate, record['client_binary_sha256']),
                           (installed, record['client_binary_sha256']),
                           (relay, record['server_binary_sha256']),
                           (coordinator, record['binary_sha256'])):
        info = path.lstat()
        expected_mode = 0o555 if path == installed else 0o500
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != expected_mode):
            refuse('installed_client_file_refused')
        if digest(regular(path, 512 * 1024 * 1024)) != expected:
            refuse('installed_client_bytes_changed')
        identities.append((info.st_dev, info.st_ino))
    if len(set(identities)) != 4:
        refuse('installed_payload_inode_alias')
    runtime_account = receipt.get('native_runtime_account')
    if (not isinstance(runtime_account, dict) or runtime_account.get('schema') != 1
            or runtime_account.get('user') != 'aegis-svc'):
        refuse('native_dedicated_account_receipt_changed')
    account_helper = native_runtime_account_helper(source)
    account = account_helper.runtime_nss_record()
    account_helper.local_runtime_account(account, Path('/var/lib/aegis-client'))
    if (account['uid'] != runtime_account.get('uid')
            or account['gid'] != runtime_account.get('gid')
            or digest(regular(Path('/etc/nsswitch.conf'), 1 << 20)) !=
            runtime_account.get('nsswitch_sha256')):
        refuse('native_dedicated_account_generation_changed')
    for path, sha, mode in (
            (Path('/etc/systemd/system/aegis-client.service'),
             runtime_account.get('unit_sha256'), 0o644),
            (Path('/etc/default/aegis-client'),
             runtime_account.get('environment_sha256'), 0o644)):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != mode
                or (not post_policy or path.name != 'aegis-client.service')
                and digest(regular(path, 1 << 20)) != sha):
            refuse('native_dedicated_unit_generation_changed')
    identity = receipt.get('relay_identity')
    if not isinstance(identity, dict) or identity.get('schema') != 'aegis_auto_capture_relay_identity_v1':
        refuse('capture_relay_identity_receipt_missing')
    relay_dir = install_root / 'relay'
    identity_dir = relay_dir / 'identity'
    for parent in (identity_dir,):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            refuse('capture_relay_identity_parent_changed')
    expected_names = {'outer-ca.pem', 'outer-server.pem', 'outer-server.key',
                      'inner-ca.pem', 'inner-server.pem', 'inner-server.key',
                      'device.pem', 'device.key', 'device-qa.key'}
    device_dir = identity_dir / 'device'
    device_info = device_dir.lstat()
    if (not stat.S_ISDIR(device_info.st_mode) or device_info.st_uid != 0
            or stat.S_IMODE(device_info.st_mode) != 0o700):
        refuse('capture_device_identity_parent_changed')
    if (identity.get('server_config') != str(relay_dir / 'server.toml')
            or set(identity.get('files', {})) != expected_names
            or identity.get('listen_ipv4') != '10.231.80.2'
            or identity.get('listen_port') != 443
            or identity.get('sink_ipv6') != 'fd77:ae91:1::2'
            or identity.get('sink_ipv4') != '10.231.82.2'
            or identity.get('sink_port') != 18080
            or identity.get('auth_profile') != 'device_inner_tls'
            or not isinstance(identity.get('device_der_sha256'), str)
            or re.fullmatch(r'[0-9a-f]{64}', identity['device_der_sha256']) is None
            or identity.get('client_fixture_config') != str(relay_dir / 'client-fixture.toml')):
        refuse('capture_relay_identity_layout_changed')
    for name, details in identity['files'].items():
        path = (device_dir if name in ('device.pem', 'device.key',
                                       'device-qa.key') else identity_dir) / name
        info = path.lstat()
        if (details.get('path') != str(path) or not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600
                or digest(regular(path, 1 << 20)) != details.get('sha256')):
            refuse('capture_relay_identity_bytes_changed')
    _verify_device_qa_key(regular(device_dir / 'device.key', 4096),
                          device_dir / 'device-qa.key', device_dir / 'device.pem')
    config = relay_dir / 'server.toml'
    info = config.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or digest(regular(config, 1 << 20)) != identity.get('server_config_sha256')):
        refuse('capture_relay_config_changed')
    fixture_config = relay_dir / 'client-fixture.toml'
    info = fixture_config.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or digest(regular(fixture_config, 1 << 20)) != identity.get('client_fixture_config_sha256')):
        refuse('capture_client_fixture_changed')
    try:
        server_settings = tomllib.loads(regular(config, 1 << 20).decode('utf-8'))
        client_settings = tomllib.loads(regular(fixture_config, 1 << 20).decode('utf-8'))
        device_pem = regular(device_dir / 'device.pem', 1 << 20).decode('ascii')
        blocks = re.findall(r'-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----',
                            device_pem)
        der = ssl.PEM_cert_to_DER_cert(blocks[0]) if len(blocks) == 1 else b''
    except (UnicodeError, ValueError, OSError):
        refuse('capture_relay_identity_readback_invalid')
    inner = server_settings.get('transport', {}).get('inner_tls')
    relay = client_settings.get('relay')
    client_inner = relay.get('inner_tls') if type(relay) is dict else None
    if (digest(der) != identity['device_der_sha256']
            or server_settings.get('auth_token') != ''
            or server_settings.get('legacy_auth_tokens', []) != []
            or type(inner) is not dict
            or inner.get('cert') != str(identity_dir / 'inner-server.pem')
            or inner.get('key') != str(identity_dir / 'inner-server.key')
            or inner.get('client_ca') != str(identity_dir / 'inner-ca.pem')
            or inner.get('allowed_client_sha256') != [identity['device_der_sha256']]
            or inner.get('device_registry') is not None
            or type(relay) is not dict or relay.get('auth_token') != ''
            or type(client_inner) is not dict
            or client_inner.get('server_name') != 'origin.aegis.test'
            or client_inner.get('server_ca') != str(identity_dir / 'inner-ca.pem')
            or client_inner.get('cert') != str(device_dir / 'device.pem')
            or client_inner.get('key') != str(device_dir / 'device.key')):
        refuse('capture_relay_inner_tls_identity_changed')
    relay_install_path = Path('/var/lib/aegis-install/client/auto-capture-relay-install.json')
    info = relay_install_path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or digest(regular(relay_install_path, 16384)) !=
            receipt.get('relay_install_receipt_sha256')):
        refuse('capture_relay_install_receipt_changed')
    installed_relay = json.loads(regular(relay_install_path, 16384))
    if (installed_relay.get('unit') != receipt.get('relay_unit')
            or installed_relay.get('auth_profile') != 'device_inner_tls'
            or 'auth_token_sha256' in installed_relay
            or any(installed_relay.get(path_key) != identity['files'][name]['path']
                   or installed_relay.get(sha_key) != identity['files'][name]['sha256']
                   for name, path_key, sha_key in (
                       ('inner-server.pem', 'inner_cert_path', 'inner_cert_sha256'),
                       ('inner-server.key', 'inner_key_path', 'inner_key_sha256'),
                       ('inner-ca.pem', 'client_ca_path', 'client_ca_sha256'),
                       ('device.pem', 'device_cert_path', 'device_cert_sha256'),
                       ('device.key', 'device_key_path', 'device_key_sha256'),
                       ('device-qa.key', 'device_qa_key_path', 'device_qa_key_sha256')))):
        refuse('capture_relay_unit_identity_changed')
    guardian_receipt = receipt.get('passive_guardian')
    if (not isinstance(guardian_receipt, dict)
            or guardian_receipt.get('install_receipt_path') !=
            '/var/lib/aegis-install/client/auto-guardian-install.json'):
        refuse('passive_guardian_receipt_missing')
    guardian_path = Path(guardian_receipt['install_receipt_path'])
    guardian_info = guardian_path.lstat()
    if (not stat.S_ISREG(guardian_info.st_mode) or guardian_info.st_uid != 0
            or guardian_info.st_nlink != 1
            or stat.S_IMODE(guardian_info.st_mode) != 0o600):
        refuse('guardian_install_receipt_file_changed')
    guardian_raw = regular(guardian_path, 16384)
    guardian_current = json.loads(guardian_raw)
    if digest(guardian_raw) != guardian_receipt.get('install_receipt_sha256'):
        # The production first-arm archives the exact passive receipt, then
        # changes only the guard unit pin. Admit that one durable transition
        # only with its protected stage receipt and current installed unit.
        archived = list(guardian_path.parent.glob('auto-guardian-install-passive-*.json'))
        if len(archived) != 1 or re.fullmatch(
                r'auto-guardian-install-passive-[0-9a-f]{24}\.json',
                archived[0].name) is None:
            refuse('guardian_passive_archive_ambiguous')
        old_info = archived[0].lstat()
        if (not stat.S_ISREG(old_info.st_mode) or old_info.st_uid != 0
                or old_info.st_nlink != 1
                or stat.S_IMODE(old_info.st_mode) != 0o600):
            refuse('guardian_passive_archive_file_changed')
        old_raw = regular(archived[0], 16384)
        if digest(old_raw) != guardian_receipt['install_receipt_sha256']:
            refuse('guardian_passive_archive_changed')
        old = json.loads(old_raw)
        guard_unit = Path('/etc/systemd/system/aegis-device-egress-guard.service')
        guard_info = guard_unit.lstat()
        if (old.get('guard_unit_sha256') is not None
                or not stat.S_ISREG(guard_info.st_mode)
                or guard_info.st_uid != 0 or guard_info.st_nlink != 1
                or stat.S_IMODE(guard_info.st_mode) != 0o644
                or guardian_current != dict(old, guard_unit_sha256=
                                           digest(regular(guard_unit, 65536)))):
            refuse('guardian_upgrade_generation_changed')
        stage_path = guardian_path.parent / 'auto-device-guard-stage.json'
        stage_info = stage_path.lstat()
        if (not stat.S_ISREG(stage_info.st_mode) or stage_info.st_uid != 0
                or stage_info.st_nlink != 1
                or stat.S_IMODE(stage_info.st_mode) != 0o600):
            refuse('guardian_stage_receipt_file_changed')
        stage = json.loads(regular(stage_path, 65536))
        if (stage.get('schema') != 'aegis_auto_device_guard_stage_v1'
                or stage.get('guardian_install_sha256') != digest(guardian_raw)
                or stage.get('owner_receipt_sha256') != receipt['stage_owner_receipt_sha256']
                or stage.get('installed_client_sha256') != record['client_binary_sha256']
                or stage.get('boot_id') !=
                Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                or stage.get('netns_inode') != os.stat('/proc/self/ns/net').st_ino):
            refuse('guardian_stage_upgrade_binding_changed')
    if guardian_current.get('worker_sha256') != record['binary_sha256']:
        refuse('passive_guardian_coordinator_identity_changed')
    stage_owner_path = Path('/var/lib/aegis-install/client/auto-stage-owner.json')
    stage_owner_info = stage_owner_path.lstat()
    if (not stat.S_ISREG(stage_owner_info.st_mode) or stage_owner_info.st_uid != 0
            or stage_owner_info.st_nlink != 1
            or stat.S_IMODE(stage_owner_info.st_mode) != 0o600):
        refuse('stage_owner_receipt_file_refused')
    stage_owner_raw = regular(stage_owner_path, 65536)
    if (digest(stage_owner_raw) != receipt.get('stage_owner_receipt_sha256')
            or json.loads(stage_owner_raw) != {
                'schema': 'aegis_auto_stage_owner_v1',
                'installed_binary': str(installed),
                'installed_binary_sha256': record['client_binary_sha256'],
                'base_unit_sha256': runtime_account['unit_sha256'],
                'environment_sha256': runtime_account['environment_sha256'],
                'config_path': identity['client_fixture_config'],
                'config_sha256': identity['client_fixture_config_sha256'],
                'state_dir': '/var/lib/aegis-client',
                'runtime_events_path': '/var/lib/aegis-client/runtime-events.jsonl',
                'user': runtime_account['user'],
                'uid': runtime_account['uid'],
                'gid': runtime_account['gid'],
                'source_template_sha256': source['packaging/systemd/aegis-client.service'],
                'source_env_sha256': source['packaging/env/aegis-client.env.example'],
            }):
        refuse('stage_owner_receipt_generation_changed')
    if json.loads(regular(install_root / 'provision-receipt.json', 65536)) != receipt:
        refuse('protected_install_receipt_changed')
    if post_policy:
        native_post_policy_replay(directory, record, source, receipt)
    return receipt


def start_source_built_relay(receipt):
    """Start the installed production server in the held capture relay netns."""
    relay_install = json.loads(regular(Path('/var/lib/aegis-install/client/auto-capture-relay-install.json'), 16384))
    unit = relay_install.get('unit')
    if not isinstance(unit, str) or re.fullmatch(r'aegis-auto-capture-relay-[0-9a-f]{32}\.service', unit) is None:
        refuse('capture_relay_unit_name_refused')
    if (unit != receipt.get('relay_unit')
            or relay_install.get('server_binary_path') != receipt['installed_relay_binary']
            or relay_install.get('config_path') != receipt['relay_identity']['server_config']):
        refuse('capture_relay_unit_source_binding_changed')
    for prerequisite in ('aegis-device-egress-guard.service',
                         'aegis-auto-capture-topology.service'):
        state = subprocess.run(['/usr/bin/systemctl', 'is-active', prerequisite],
                               stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=5, check=False)
        if state.returncode or state.stdout.strip() != b'active':
            refuse('capture_relay_prerequisite_inactive')
    namespace = Path('/run/netns/aegisac-relay')
    ns_info = namespace.lstat()
    if not stat.S_ISREG(ns_info.st_mode) or ns_info.st_uid != 0:
        refuse('capture_relay_namespace_untrusted')
    namespace_ino = namespace.stat().st_ino
    prior = subprocess.run(['/usr/bin/systemctl', 'show', unit,
                            '-p', 'LoadState', '-p', 'ActiveState', '-p', 'MainPID',
                            '--no-pager'], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=3, check=False,
                           env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C', 'LC_ALL': 'C'})
    if prior.returncode or len(prior.stdout) > 4096:
        refuse('capture_relay_prior_unit_readback_failed')
    prior_fields = dict(line.split('=', 1) for line in
                        prior.stdout.decode('ascii').splitlines() if '=' in line)
    if prior_fields != {'LoadState': 'not-found', 'ActiveState': 'inactive',
                        'MainPID': '0'}:
        refuse('capture_relay_prior_unit_exists')
    command = ['/usr/bin/systemd-run', '--unit=' + unit,
               '--property=Type=exec',
               '--property=NetworkNamespacePath=' + str(namespace),
               '--property=User=root',
               '--property=Group=root',
               '--property=NoNewPrivileges=yes',
               '--property=UMask=0077',
               '--property=Restart=no',
               '--property=CollectMode=inactive',
               '--', relay_install['server_binary_path'], '--config',
               relay_install['config_path']]
    try:
        started = subprocess.run(command, stdin=subprocess.DEVNULL,
                                 capture_output=True, timeout=15, check=False,
                                 env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C', 'LC_ALL': 'C'})
        if started.returncode or len(started.stdout) > 4096 or len(started.stderr) > 4096:
            refuse('capture_relay_pid1_start_failed')
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            readback = subprocess.run(
                ['/usr/bin/systemctl', 'show', unit, '-p', 'ActiveState', '-p', 'MainPID',
                 '-p', 'ControlGroup', '-p', 'NetworkNamespacePath', '--no-pager'],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=3,
                check=False, env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C', 'LC_ALL': 'C'})
            if readback.returncode == 0 and len(readback.stdout) <= 4096:
                fields = dict(line.split('=', 1) for line in
                              readback.stdout.decode('ascii').splitlines() if '=' in line)
                if (set(fields) == {'ActiveState', 'MainPID', 'ControlGroup', 'NetworkNamespacePath'}
                        and fields['ActiveState'] == 'active'
                        and fields['MainPID'].isdecimal() and int(fields['MainPID']) > 1
                        and fields['ControlGroup'] == '/system.slice/' + unit
                        and fields['NetworkNamespacePath'] == str(namespace)):
                    pid = int(fields['MainPID'])
                    try:
                        matched = (os.stat(f'/proc/{pid}/ns/net').st_ino == namespace_ino
                                   and Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')[:3] ==
                                   [relay_install['server_binary_path'].encode(), b'--config',
                                    relay_install['config_path'].encode()]
                                   and os.readlink(f'/proc/{pid}/exe') == relay_install['server_binary_path'])
                    except OSError:
                        matched = False
                    if matched:
                        pidfd = os.pidfd_open(pid, 0)
                        return {'unit': unit, 'main_pid': pid, 'pidfd': pidfd,
                                'netns_ino': namespace_ino,
                                'cgroup': fields['ControlGroup']}
            time.sleep(0.2)
        refuse('capture_relay_pid1_readback_failed')
    except BaseException as original:
        # A failed admission must not leave this attempt's server running.
        inverse = subprocess.run(['/usr/bin/systemctl', 'stop', unit],
                                 stdin=subprocess.DEVNULL, capture_output=True,
                                 timeout=15, check=False,
                                 env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C',
                                      'LC_ALL': 'C'})
        if inverse.returncode:
            raise RuntimeError('capture_relay_failed_start_inverse_failed') from original
        inverse_state = subprocess.run(
            ['/usr/bin/systemctl', 'show', unit, '-p', 'LoadState',
             '-p', 'ActiveState', '-p', 'MainPID', '--no-pager'],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=3,
            check=False, env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C',
                              'LC_ALL': 'C'})
        if inverse_state.returncode or len(inverse_state.stdout) > 4096:
            raise RuntimeError('capture_relay_failed_start_inverse_unverified') from original
        inverse_fields = dict(line.split('=', 1) for line in
                              inverse_state.stdout.decode('ascii').splitlines() if '=' in line)
        if (inverse_fields.get('LoadState') not in ('loaded', 'not-found')
                or inverse_fields.get('ActiveState') not in ('inactive', 'failed')
                or inverse_fields.get('MainPID') != '0'):
            raise RuntimeError('capture_relay_failed_start_inverse_unverified') from original
        raise


def stop_source_built_relay(relay):
    """Stop only this attempt's PID1 unit and observe its held process exit."""
    try:
        stopped = subprocess.run(['/usr/bin/systemctl', 'stop', relay['unit']],
                                 stdin=subprocess.DEVNULL, capture_output=True,
                                 timeout=15, check=False,
                                 env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C',
                                      'LC_ALL': 'C'})
        if stopped.returncode or len(stopped.stdout) > 4096 or len(stopped.stderr) > 4096:
            refuse('capture_relay_pid1_stop_failed')
        poller = select.poll()
        poller.register(relay['pidfd'], select.POLLIN)
        if not poller.poll(10000):
            refuse('capture_relay_main_process_not_exited')
        readback = subprocess.run(['/usr/bin/systemctl', 'show', relay['unit'],
                                   '-p', 'ActiveState', '-p', 'MainPID', '-p', 'LoadState',
                                   '--no-pager'], stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=3, check=False,
                                  env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C',
                                       'LC_ALL': 'C'})
        if readback.returncode or len(readback.stdout) > 4096:
            refuse('capture_relay_pid1_inverse_readback_failed')
        fields = dict(line.split('=', 1) for line in
                      readback.stdout.decode('ascii').splitlines() if '=' in line)
        if (set(fields) != {'ActiveState', 'MainPID', 'LoadState'}
                or fields['ActiveState'] not in ('inactive', 'failed')
                or fields['MainPID'] != '0'
                or fields['LoadState'] not in ('loaded', 'not-found')):
            refuse('capture_relay_pid1_inverse_refused')
        events = Path('/sys/fs/cgroup/system.slice') / relay['unit'] / 'cgroup.events'
        if events.exists() and 'populated 0' not in events.read_text(encoding='ascii').splitlines():
            refuse('capture_relay_cgroup_not_empty')
    finally:
        os.close(relay['pidfd'])


def start_source_built_capture_topology(source):
    """Start the installed fixed actor after guard arm and hold its PID identity."""
    name = 'aegis-auto-capture-topology.service'
    module_name = 'aegis_auto_capture_topology'
    module_path = Path('/usr/local/lib/aegis/helpers/lib') / (module_name + '.py')
    unit_path = Path('/etc/systemd/system') / name
    for path, expected, mode in (
            (module_path, source['scripts/lib/' + module_name + '.py'], 0o500),
            (unit_path, source['packaging/systemd/' + name], 0o644)):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != mode
                or digest(regular(path, 1 << 20)) != expected):
            refuse('capture_topology_installed_source_changed')
    prior = subprocess.run(['/usr/bin/systemctl', 'show', name, '-p', 'ActiveState',
                            '-p', 'MainPID', '--no-pager'], stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=5, check=False)
    prior_fields = dict(line.split('=', 1) for line in prior.stdout.decode('ascii').splitlines()
                        if '=' in line) if not prior.returncode and len(prior.stdout) <= 4096 else {}
    if prior_fields != {'ActiveState': 'inactive', 'MainPID': '0'}:
        refuse('capture_topology_prior_state_refused')
    cleanup_armed = False
    try:
        # PID1 may accept the start even if the systemctl caller times out.
        cleanup_armed = True
        attempt = subprocess.run(['/usr/bin/systemctl', 'start', name],
                                 stdin=subprocess.DEVNULL, capture_output=True,
                                 timeout=35, check=False)
        if attempt.returncode or len(attempt.stdout) > 4096 or len(attempt.stderr) > 4096:
            refuse('capture_topology_pid1_start_failed')
        shown = subprocess.run(['/usr/bin/systemctl', 'show', name,
                                '-p', 'ActiveState', '-p', 'MainPID',
                                '-p', 'ControlGroup', '-p', 'InvocationID',
                                '-p', 'WatchdogUSec', '--no-pager'],
                               stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=5, check=False)
        if shown.returncode or len(shown.stdout) > 4096:
            refuse('capture_topology_pid1_readback_failed')
        fields = dict(line.split('=', 1) for line in shown.stdout.decode('ascii').splitlines()
                      if '=' in line)
        if (set(fields) != {'ActiveState', 'MainPID', 'ControlGroup',
                            'InvocationID', 'WatchdogUSec'}
                or fields['ActiveState'] != 'active'
                or not fields['MainPID'].isdecimal() or int(fields['MainPID']) <= 1
                or fields['ControlGroup'] != '/system.slice/' + name
                or re.fullmatch(r'[0-9a-f]{32}', fields['InvocationID']) is None
                or fields['WatchdogUSec'] not in ('10s', '10000000us')):
            refuse('capture_topology_pid1_identity_refused')
        pid = int(fields['MainPID'])
        if (Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')[:5] !=
                [b'/usr/bin/python3', b'-I', b'-B', str(module_path).encode(), b'serve']
                or Path(f'/proc/{pid}/cgroup').read_text() !=
                '0::/system.slice/' + name + '\n'
                or os.stat(f'/proc/{pid}/ns/net').st_ino !=
                os.stat('/proc/self/ns/net').st_ino):
            refuse('capture_topology_actor_identity_refused')
        module = types.ModuleType(module_name)
        module.__file__ = str(module_path)
        sys.modules[module_name] = module
        exec(compile(regular(module_path, 1 << 20), str(module_path), 'exec'),
             module.__dict__)
        deadline = time.monotonic() + 15
        while True:
            try:
                fixture = module.get_fixture()
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() >= deadline:
                    refuse('capture_topology_fixture_not_ready')
                time.sleep(0.1)
        if (fixture.get('actor_pid') != pid or fixture.get('unit') != name
                or fixture.get('source_sha256') != source['scripts/lib/' + module_name + '.py']
                or fixture.get('unit_sha256') != source['packaging/systemd/' + name]
                or fixture.get('namespaces', {}).get('aegisac-relay') !=
                os.stat('/run/netns/aegisac-relay').st_ino):
            refuse('capture_topology_live_fixture_refused')
        pidfd = os.pidfd_open(pid, 0)
        try:
            fdinfo = Path(f'/proc/self/fdinfo/{pidfd}').read_text(encoding='ascii')
            held = select.poll()
            held.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
            after = subprocess.run(['/usr/bin/systemctl', 'show', name,
                                    '-p', 'ActiveState', '-p', 'MainPID',
                                    '-p', 'InvocationID', '--no-pager'],
                                   stdin=subprocess.DEVNULL, capture_output=True,
                                   timeout=5, check=False)
            after_fields = dict(line.split('=', 1) for line in
                                after.stdout.decode('ascii').splitlines()
                                if '=' in line) if not after.returncode else {}
            if (not any(line == f'Pid:\t{pid}' for line in fdinfo.splitlines())
                    or held.poll(0)
                    or after_fields != {'ActiveState': 'active',
                                        'MainPID': str(pid),
                                        'InvocationID': fields['InvocationID']}
                    or Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')[:5] !=
                    [b'/usr/bin/python3', b'-I', b'-B', str(module_path).encode(), b'serve']
                    or Path(f'/proc/{pid}/cgroup').read_text() !=
                    '0::/system.slice/' + name + '\n'
                    or os.stat(f'/proc/{pid}/ns/net').st_ino !=
                    os.stat('/proc/self/ns/net').st_ino):
                refuse('capture_topology_held_actor_changed')
            return {'unit': name, 'main_pid': pid, 'pidfd': pidfd,
                    'invocation_id': fields['InvocationID'],
                    'relay_netns_ino': fixture['namespaces']['aegisac-relay']}
        except BaseException:
            os.close(pidfd)
            raise
    except BaseException as original:
        if cleanup_armed:
            stopped = subprocess.run(['/usr/bin/systemctl', 'stop', name],
                                     stdin=subprocess.DEVNULL, capture_output=True,
                                     timeout=15, check=False)
            if stopped.returncode:
                raise RuntimeError('capture_topology_failed_start_inverse_failed') from original
            inverse = subprocess.run(['/usr/bin/systemctl', 'show', name,
                                      '-p', 'ActiveState', '-p', 'MainPID', '--no-pager'],
                                     stdin=subprocess.DEVNULL, capture_output=True,
                                     timeout=5, check=False)
            inverse_fields = dict(line.split('=', 1) for line in
                                  inverse.stdout.decode('ascii').splitlines()
                                  if '=' in line) if not inverse.returncode else {}
            if (inverse_fields.get('ActiveState') not in ('inactive', 'failed')
                    or inverse_fields.get('MainPID') != '0'
                    or any(Path('/run/netns', item).exists() for item in
                           ('aegisac-relay', 'aegisac-sink', 'aegisac-probe'))
                    or any(Path('/sys/class/net', item).exists() for item in
                           ('aegisacr0', 'aegisacp0'))):
                raise RuntimeError('capture_topology_failed_start_inverse_unverified') from original
        raise


def stop_source_built_capture_topology(topology):
    """Verify PID1 cleanup of only this actor after the relay has stopped."""
    try:
        stopped = subprocess.run(['/usr/bin/systemctl', 'stop', topology['unit']],
                                 stdin=subprocess.DEVNULL, capture_output=True,
                                 timeout=15, check=False)
        if stopped.returncode or len(stopped.stdout) > 4096 or len(stopped.stderr) > 4096:
            refuse('capture_topology_pid1_stop_failed')
        watcher = select.poll()
        watcher.register(topology['pidfd'], select.POLLIN)
        if not watcher.poll(10000):
            refuse('capture_topology_actor_not_exited')
        shown = subprocess.run(['/usr/bin/systemctl', 'show', topology['unit'],
                                '-p', 'ActiveState', '-p', 'MainPID', '--no-pager'],
                               stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=5, check=False)
        fields = dict(line.split('=', 1) for line in shown.stdout.decode('ascii').splitlines()
                      if '=' in line) if not shown.returncode else {}
        if (fields.get('ActiveState') not in ('inactive', 'failed')
                or fields.get('MainPID') != '0'):
            refuse('capture_topology_pid1_inverse_refused')
        events = Path('/sys/fs/cgroup/system.slice') / topology['unit'] / 'cgroup.events'
        if events.exists() and 'populated 0' not in events.read_text(encoding='ascii').splitlines():
            refuse('capture_topology_cgroup_not_empty')
        if any(Path('/run/netns', name).exists() for name in
               ('aegisac-relay', 'aegisac-sink', 'aegisac-probe')):
            refuse('capture_topology_namespace_not_removed')
        if any(Path('/sys/class/net', name).exists() for name in
               ('aegisacr0', 'aegisacp0')):
            refuse('capture_topology_link_not_removed')
    finally:
        os.close(topology['pidfd'])


def committed_installer_members(head, source):
    """Admit only regular, filtered files from the exact Git commit."""
    # release_artifacts.rs is the one pinned A10 package-contract file outside
    # the installer subtrees: byte-checked against its pin, never executed.
    paths = ('install.sh', 'config.example.toml', 'Cargo.toml', 'Cargo.lock',
             'aegis-client', 'aegis-server', 'aegis-core', 'aegis-web-carrier',
             'aegis-boot-policy', 'scripts', 'packaging', 'tools/geneva',
             'tools/measure/src/release_artifacts.rs')
    if not re.fullmatch(r'[a-f0-9]{40}', head):
        refuse('trusted_installer_commit_refused')
    # Replace refs never alter the trusted tree or its blobs.
    git = ['git', '--no-replace-objects', '-c',
           'safe.directory=' + str(Path.cwd().resolve())]
    listed = subprocess.run([*git, 'ls-tree', '-rz', head, '--', *paths],
                            stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=30, check=False)
    if listed.returncode or listed.stderr or len(listed.stdout) > 1 << 20:
        refuse('trusted_installer_git_tree_refused')
    expected = {}
    for row in listed.stdout.split(b'\0'):
        if not row:
            continue
        try:
            metadata, raw_name = row.split(b'\t', 1)
            mode, kind, oid = metadata.split(b' ')
            name = raw_name.decode('utf-8')
        except (ValueError, UnicodeDecodeError):
            refuse('trusted_installer_tree_entry_refused')
        parts = name.split('/')
        if (kind != b'blob' or mode not in (b'100644', b'100755')
                or not re.fullmatch(r'[a-f0-9]{40}', oid.decode('ascii'))
                or any(not part or part in ('.', '..', 'artifacts', 'target')
                       or part.startswith('.scratch-') for part in parts)
                or name in expected):
            refuse('trusted_installer_tree_entry_refused')
        expected[name] = (int(mode[-3:], 8), oid.decode('ascii'))
    if not set(source).issubset(expected) or 'config.example.toml' not in expected:
        refuse('trusted_installer_source_roster_refused')
    expected_dirs = {str(parent) for name in expected for parent in Path(name).parents
                     if str(parent) != '.'}
    # Read exactly the listed blobs. git archive first loads the whole HEAD
    # tree into an in-memory index and reports every blob that the filtered
    # HEAD-only guest source pack omits (artifacts/, target/) on stderr.
    # cat-file applies no attributes, filters or conversions; stderr stays
    # strict and every body is rehashed against its ls-tree object ID.
    names = sorted(expected)
    batch = subprocess.run([*git, 'cat-file', '--batch'],
                           input=''.join(expected[name][1] + '\n'
                                         for name in names).encode('ascii'),
                           capture_output=True, timeout=60, check=False)
    if batch.returncode or batch.stderr or len(batch.stdout) > 96 << 20:
        refuse('trusted_installer_archive_refused')
    view = batch.stdout
    offset = 0
    members = {}
    for name in names:
        oid = expected[name][1]
        end = view.find(b'\n', offset, offset + 128)
        if end < 0:
            refuse('trusted_installer_archive_parse_refused')
        header = view[offset:end].split(b' ')
        if (len(header) != 3 or header[0] != oid.encode('ascii')
                or header[1] != b'blob'
                or not re.fullmatch(rb'0|[1-9][0-9]{0,8}', header[2])
                or int(header[2]) > 16 << 20):
            refuse('trusted_installer_archive_member_refused')
        start = end + 1
        size = int(header[2])
        raw = view[start:start + size]
        offset = start + size + 1
        if len(raw) != size or view[offset - 1:offset] != b'\n':
            refuse('trusted_installer_archive_parse_refused')
        if (hashlib.sha1(b'blob ' + header[2] + b'\0' + raw).hexdigest() != oid
                or name in source and digest(raw) != source[name]):
            refuse('trusted_installer_archive_source_refused')
        members[name] = raw
    if offset != len(view) or set(members) != set(expected):
        refuse('trusted_installer_archive_roster_refused')
    return expected, expected_dirs, members


def trusted_installer_source(install_root, head, source, verify_only):
    """Read exact committed installer inputs from a root-owned execution tree."""
    for parent in (Path('/'), Path('/opt'), install_root):
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022):
            refuse('trusted_installer_parent_refused')
    tree = install_root / 'trusted-source'
    if tree.exists() or tree.is_symlink():
        if not verify_only:
            refuse('trusted_installer_source_already_present')
    elif verify_only:
        refuse('trusted_installer_source_missing')
    expected, expected_dirs, members = committed_installer_members(head, source)
    if not verify_only:
        tree.mkdir(mode=0o755)
        for name, raw in members.items():
            path = tree / name
            path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as output:
                output.write(raw)
            os.chmod(path, expected[name][0])
    actual_files = set()
    actual_dirs = set()
    for path in tree.rglob('*'):
        relative = str(path.relative_to(tree))
        if path.is_dir() and not path.is_symlink():
            actual_dirs.add(relative)
        else:
            actual_files.add(relative)
    if actual_files != set(members) or actual_dirs != expected_dirs:
        refuse('trusted_installer_source_roster_changed')
    for name, raw in members.items():
        path = tree / name
        for parent in (tree, *[tree / part for part in Path(name).parents
                               if str(part) != '.']):
            info = parent.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022):
                refuse('trusted_installer_source_parent_changed')
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != expected[name][0]
                or regular(path, 16 << 20) != raw):
            refuse('trusted_installer_source_changed')
    return tree / 'install.sh'


def stage_source_built_fulltun_guard(installed, directory, env, source, cutoff,
                                      head, verify_only=False):
    """Run one real v2 first-arm and recheck its live denial before FullTun."""
    def bounded(seconds):
        remaining = cutoff - time.monotonic()
        if remaining <= 0:
            refuse('suite_deadline_before_fulltun_stage')
        return min(seconds, remaining)
    client = Path(installed['installed_binary'])
    server = Path(installed['installed_relay_binary'])
    install_root = client.parent.parent
    inputs = install_root / 'fulltun-v2-inputs'
    if (install_root.parent != Path('/opt')
            or (inputs.exists() != verify_only) or inputs.is_symlink()
            or digest(regular(client, 512 * 1024 * 1024)) != installed['client_binary_sha256']
            or digest(regular(server, 512 * 1024 * 1024)) != installed['server_binary_sha256']):
        refuse('fulltun_issuer_owner_refused')
    relay_ip = installed['relay_identity']['listen_ipv4']
    if relay_ip != '10.231.80.2':
        refuse('fulltun_issuer_relay_ip_changed')
    issuer_name = 'scripts/qa/auto-native/create-fulltun-v2-inputs.sh'
    issuer = Path(issuer_name).resolve()
    if digest(regular(issuer, 1 << 20)) != source[issuer_name]:
        refuse('fulltun_issuer_source_changed')
    if not verify_only:
        owned(['/bin/bash', str(issuer), '--client', str(client), '--server', str(server),
               '--out', str(inputs), '--relay-ip', relay_ip,
               '--device-id', 'qa-fulltun-device'], directory, 'fulltun-v2-issue',
              bounded(120), 1 << 20, env)
    issued_path = inputs / 'receipt.json'
    issued_info = issued_path.lstat()
    if (not stat.S_ISREG(issued_info.st_mode) or issued_info.st_uid != 0
            or issued_info.st_nlink != 1 or stat.S_IMODE(issued_info.st_mode) != 0o600):
        refuse('fulltun_issuer_receipt_file_refused')
    issued = json.loads(regular(issued_path, 65536))
    bundle = inputs / 'bundle'
    identity = inputs / 'identity'
    certificate = inputs / 'operator' / 'device-response.pem'
    members = {'bundle.json', 'outer-ca.pem', 'inner-ca.pem', 'device-ca.pem'}
    if (issued.get('schema') != 'aegis_auto_native_fulltun_v2_inputs_v1'
            or issued.get('device_id') != 'qa-fulltun-device'
            or issued.get('bundle_dir') != str(bundle)
            or issued.get('identity_dir') != str(identity)
            or issued.get('certificate') != str(certificate)
            or issued.get('client_sha256') != installed['client_binary_sha256']
            or issued.get('server_sha256') != installed['server_binary_sha256']
            or issued.get('wrong_device_refused') is not True
            or issued.get('source_issuer_cli') is not True
            or set(issued.get('public_members_sha256', {})) != members
            or any(digest(regular(bundle / name, 1 << 20)) !=
                   issued['public_members_sha256'][name] for name in members)
            or digest(regular(identity / 'device.pem', 1 << 20)) !=
            issued.get('device_certificate_sha256')):
        refuse('fulltun_issued_input_generation_changed')
    owner = Path('/var/lib/aegis-install/client/auto-stage-owner.json')
    if digest(regular(owner, 65536)) != installed['stage_owner_receipt_sha256']:
        refuse('fulltun_stage_owner_generation_changed')
    installer = trusted_installer_source(install_root, head, source, verify_only)
    if not verify_only:
        owned(['/bin/bash', str(installer), 'client', '--profile', 'full-wide-tun',
               '--bundle', str(bundle), '--device-id', 'qa-fulltun-device',
               '--device-certificate', str(certificate), '--identity-dir', str(identity),
               '--upgrade', '--stage-auto-device-guard', '--stage-auto-owner-receipt',
               str(owner)], directory, 'fulltun-v2-stage-arm', bounded(300), 4 << 20, env)
    stage_path = Path('/var/lib/aegis-install/client/auto-device-guard-stage.json')
    stage_info = stage_path.lstat()
    if (not stat.S_ISREG(stage_info.st_mode) or stage_info.st_uid != 0
            or stage_info.st_nlink != 1 or stat.S_IMODE(stage_info.st_mode) != 0o600):
        refuse('fulltun_stage_receipt_file_refused')
    stage_raw = regular(stage_path, 65536)
    stage = json.loads(stage_raw)
    guard_state = Path('/var/lib/aegis-install/client/device-guard.conf')
    assessment = Path('/var/lib/aegis-install/client/device-assessment.conf')
    guardian_receipt = Path('/var/lib/aegis-install/client/auto-guardian-install.json')
    guard_unit_path = Path('/etc/systemd/system/aegis-device-egress-guard.service')
    if (stage.get('schema') != 'aegis_auto_device_guard_stage_v1'
            or stage.get('boot_id') != Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            or stage.get('netns_inode') != os.stat('/proc/self/ns/net').st_ino
            or stage.get('bundle_path') != str(bundle)
            or stage.get('bundle_sha256') != digest(regular(bundle / 'bundle.json', 1 << 20))
            or stage.get('ready_identity_certificate_sha256') != issued['device_certificate_sha256']
            or stage.get('installed_client_path') != str(client)
            or stage.get('installed_client_sha256') != installed['client_binary_sha256']
            or stage.get('owner_receipt_path') != str(owner)
            or stage.get('owner_receipt_sha256') != installed['stage_owner_receipt_sha256']
            or stage.get('assessment_path') != str(assessment)
            or stage.get('assessment_sha256') != digest(regular(assessment, 65536))
            or stage.get('armed_state_path') != str(guard_state)
            or stage.get('armed_state_sha256') != digest(regular(guard_state, 65536))
            or stage.get('guardian_install_sha256') != digest(regular(guardian_receipt, 16384))
            or stage.get('runtime_activated') is not False
            or stage.get('capture_applied') is not False
            or stage.get('internet_probes_passed') is not False
            or stage.get('release_acceptance') is not False):
        refuse('fulltun_stage_receipt_generation_changed')
    guardian_install = json.loads(regular(guardian_receipt, 16384))
    if (guardian_install.get('guard_unit_sha256') != digest(regular(guard_unit_path, 65536))
            or guardian_install.get('witness_sha256') !=
            source['scripts/lib/aegis_auto_native_witness.py']
            or guardian_install.get('guard_policy_source_sha256') !=
            source['scripts/lib/aegis_auto_guard_policy.py']
            or not re.fullmatch(r'[a-f0-9]{64}', stage.get('nft_policy_sha256', ''))):
        refuse('fulltun_stage_guard_source_refused')
    guard_helper = Path('/usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh')
    if digest(regular(guard_helper, 1 << 20)) != source['scripts/aegis-device-egress-guard.sh']:
        refuse('fulltun_stage_helper_source_changed')
    # The monitor is already live. An anonymous manager-status or guard flock
    # here would be an unknown writer to it and revoke this protected stage.
    # The installed guardian provides a lock-free, strict deny readback.
    module_root = Path('/usr/local/lib/aegis/helpers/lib')
    def protected(path, maximum, mode):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != mode):
            refuse('fulltun_stage_protected_file_changed')
        return regular(path, maximum)
    def installed_module(name):
        path = module_root / (name + '.py')
        source_name = 'scripts/lib/' + name + '.py'
        raw = protected(path, 1 << 20, 0o500)
        if digest(raw) != source[source_name]:
            refuse('fulltun_stage_policy_module_source_changed')
        module = types.ModuleType(name)
        module.__file__ = str(path)
        sys.modules[name] = module
        exec(compile(raw, str(path), 'exec'), module.__dict__)
        return module
    witness = installed_module('aegis_auto_native_witness')
    guard_policy = installed_module('aegis_auto_guard_policy')
    guardian = module_root / 'aegis_auto_guardian.py'
    if digest(protected(guardian, 1 << 20, 0o500)) != source['scripts/lib/aegis_auto_guardian.py']:
        refuse('fulltun_stage_guardian_source_changed')
    def guardian_readback(label):
        out, _ = owned(['/usr/bin/python3', '-I', '-B', str(guardian),
                        'read-guard-policy'], directory, label, bounded(15),
                       4096, {'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C', 'LC_ALL': 'C'})
        value = json.loads(regular(out, 4096))
        if (type(value) is not dict or set(value) != {'state_sha256',
                'policy_sha256', 'manager_binding_sha256'} or
                any(type(value[key]) is not str or not re.fullmatch(r'[a-f0-9]{64}', value[key])
                    for key in ('state_sha256', 'policy_sha256')) or
                (value['manager_binding_sha256'] is not None and
                 (type(value['manager_binding_sha256']) is not str or
                  not re.fullmatch(r'[a-f0-9]{64}', value['manager_binding_sha256'])))):
            refuse('fulltun_stage_guardian_readback_changed')
        return value
    lock_path = Path(str(guard_state) + '.lock')
    lock_info = lock_path.lstat()
    if (not stat.S_ISREG(lock_info.st_mode) or lock_info.st_uid != 0
            or lock_info.st_nlink != 1 or stat.S_IMODE(lock_info.st_mode) != 0o600):
        refuse('fulltun_stage_guard_lock_changed')
    readback_suffix = '-recheck' if verify_only else ''
    before_guardian = guardian_readback('fulltun-v2-guardian-readback-before' + readback_suffix)
    state_bytes = protected(guard_state, 1 << 15, 0o600)
    manager_path = Path(str(guard_state) + '.manager-binding')
    if manager_path.is_symlink():
        refuse('fulltun_stage_manager_binding_replaced')
    manager_binding = (protected(manager_path, 4096, 0o600)
                       if manager_path.exists() else None)
    client_path = Path(str(guard_state) + '.client-binding')
    if client_path.exists() or client_path.is_symlink():
        refuse('fulltun_stage_client_grant_present')
    # Handles and a raw nft digest in the stage receipt cannot prove rule
    # expressions or nft's text-only cgroupv2 level.
    first = witness.read_policy_raw(Path('/usr/sbin/nft'))
    nft_text = witness.read_policy_raw(Path('/usr/sbin/nft'), text=True)
    second = witness.read_policy_raw(Path('/usr/sbin/nft'))
    projection, _, _ = witness.policy_projection(first)
    confirmed, _, _ = witness.policy_projection(second)
    if (guard_policy.verify_expected_policy(
            state_bytes, first, nft_text, None, manager_binding,
            boot_id=stage['boot_id']) != digest(projection)):
        refuse('fulltun_stage_guard_semantics_changed')
    projection = guard_policy.canonical_manager_projection(projection, manager_binding)
    confirmed = guard_policy.canonical_manager_projection(confirmed, manager_binding)
    if projection != confirmed:
        refuse('fulltun_stage_guard_semantics_changed')
    policy_path = Path('/var/lib/aegis-install/client/auto-guardian-policy.json')
    policy = json.loads(protected(policy_path, 16384, 0o600))
    current_lock = lock_path.lstat()
    if (not stat.S_ISREG(current_lock.st_mode) or current_lock.st_uid != 0
            or current_lock.st_nlink != 1 or stat.S_IMODE(current_lock.st_mode) != 0o600
            or (current_lock.st_dev, current_lock.st_ino) !=
            (lock_info.st_dev, lock_info.st_ino)):
        refuse('fulltun_stage_guard_lock_replaced')
    if (policy.get('schema') != 'aegis_auto_guardian_policy_v1'
            or policy.get('boot_id') != stage['boot_id']
            or policy.get('netns_ino') != stage['netns_inode']
            or policy.get('guard_dev') != current_lock.st_dev
            or policy.get('guard_ino') != current_lock.st_ino
            or policy.get('state_sha256') != digest(state_bytes)
            or policy.get('policy_sha256') != digest(projection)
            or digest(state_bytes) != stage['armed_state_sha256']):
        refuse('fulltun_stage_guardian_policy_seal_changed')
    after_guardian = guardian_readback('fulltun-v2-guardian-readback-after' + readback_suffix)
    if (before_guardian != after_guardian or
            after_guardian['state_sha256'] != digest(state_bytes) or
            after_guardian['policy_sha256'] != digest(projection) or
            after_guardian['manager_binding_sha256'] !=
            (digest(manager_binding) if manager_binding is not None else None) or
            protected(guard_state, 1 << 15, 0o600) != state_bytes or
            manager_path.is_symlink() or
            (protected(manager_path, 4096, 0o600) if manager_path.exists() else None)
            != manager_binding or client_path.exists() or client_path.is_symlink()):
        refuse('fulltun_stage_guardian_readback_changed')
    semantic_policy_sha256 = digest(projection)
    handles = sorted(item['rule']['handle'] for item in json.loads(first)['nftables']
                     if isinstance(item.get('rule'), dict))
    if not handles or handles != stage.get('nft_rule_handles'):
        refuse('fulltun_stage_kernel_handles_changed')
    def shown(name):
        value = subprocess.run(['/usr/bin/systemctl', 'show', name, '-p', 'ActiveState',
                                '-p', 'SubState',
                                '-p', 'MainPID', '-p', 'ControlPID', '-p', 'FragmentPath',
                                '-p', 'InvocationID', '-p', 'ControlGroup', '--no-pager'],
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
                               check=False, env={'PATH': '/usr/sbin:/usr/bin', 'LANG': 'C'})
        if value.returncode or len(value.stdout) > 4096:
            refuse('fulltun_stage_pid1_readback_failed')
        return dict(line.split('=', 1) for line in value.stdout.decode('ascii').splitlines()
                    if '=' in line)
    for field, name, state_name in (
            ('guard_unit', 'aegis-device-egress-guard.service', 'active'),
            ('manager_unit', '', 'active'),
            ('guardian_unit', 'aegis-auto-guardian.service', 'active'),
            ('client_unit', 'aegis-client.service', 'inactive')):
        if field == 'manager_unit':
            # Assessment owns the manager choice; a unit file path in a
            # receipt does not become an executable D-Bus unit argument.
            metadata = regular(assessment, 65536).decode('ascii')
            choices = [line.split('=', 1)[1] for line in metadata.splitlines()
                       if line.startswith('manager=')]
            if len(choices) != 1 or choices[0] not in ('NetworkManager.service',
                                                       'systemd-networkd.service'):
                refuse('fulltun_stage_manager_identity_refused')
            name = choices[0]
        actual = shown(name)
        recorded = stage.get(field)
        if (not isinstance(recorded, dict) or actual.get('ActiveState') != state_name
                or actual.get('SubState') != recorded.get('SubState')
                or actual.get('MainPID') != recorded.get('MainPID')
                or actual.get('ControlPID') != recorded.get('ControlPID')
                or actual.get('FragmentPath') != recorded.get('FragmentPath')
                or actual.get('InvocationID') != recorded.get('InvocationID')
                or actual.get('ControlGroup') != recorded.get('ControlGroup')):
            refuse('fulltun_stage_pid1_identity_changed')
        if field in ('manager_unit', 'guardian_unit') and int(actual['MainPID']) <= 1:
            refuse('fulltun_stage_pid1_main_absent')
        if field == 'client_unit' and actual['MainPID'] != '0':
            refuse('fulltun_stage_client_unexpectedly_running')
    guardian_pid = int(shown('aegis-auto-guardian.service')['MainPID'])
    guardian_argv = Path(f'/proc/{guardian_pid}/cmdline').read_bytes().split(b'\0')[:5]
    if (guardian_argv != [b'/usr/bin/python3', b'-I', b'-B',
                          b'/usr/local/lib/aegis/helpers/lib/aegis_auto_guardian.py',
                          b'serve']
            or '/system.slice/aegis-auto-guardian.service' not in
            Path(f'/proc/{guardian_pid}/cgroup').read_text()):
        refuse('fulltun_stage_guardian_process_identity_changed')
    watchdog = shown('aegis-auto-guardian-watchdog.service')
    if (watchdog.get('ActiveState') != 'active'
            or int(watchdog.get('MainPID', '0')) <= 1
            or watchdog.get('ControlGroup') !=
            '/system.slice/aegis-auto-guardian-watchdog.service'):
        refuse('fulltun_stage_watchdog_pid1_absent')
    watchdog_pid = int(watchdog['MainPID'])
    watchdog_argv = Path(f'/proc/{watchdog_pid}/cmdline').read_bytes().split(b'\0')[:5]
    if watchdog_argv != [b'/usr/bin/python3', b'-I', b'-B',
                         b'/usr/local/lib/aegis/helpers/lib/aegis_auto_guardian_watchdog.py',
                         b'serve']:
        refuse('fulltun_stage_watchdog_process_identity_changed')
    monitor_source = module_root / 'aegis_auto_foreign_monitor.py'
    monitor_unit = Path('/etc/systemd/system/aegis-foreign-policy-monitor.service')
    if (digest(protected(monitor_source, 1 << 20, 0o500)) !=
            source['scripts/lib/aegis_auto_foreign_monitor.py'] or
            digest(protected(monitor_unit, 65536, 0o644)) !=
            source['packaging/systemd/aegis-foreign-policy-monitor.service']):
        refuse('fulltun_stage_monitor_source_changed')
    monitor = shown('aegis-foreign-policy-monitor.service')
    if (monitor.get('ActiveState') != 'active' or
            monitor.get('SubState') != 'running' or
            monitor.get('ControlPID') != '0' or
            monitor.get('FragmentPath') != str(monitor_unit) or
            monitor.get('ControlGroup') !=
            '/system.slice/aegis-foreign-policy-monitor.service' or
            not monitor.get('MainPID', '').isdecimal() or
            int(monitor['MainPID']) <= 1):
        refuse('fulltun_stage_monitor_pid1_absent')
    monitor_pid = int(monitor['MainPID'])
    if (Path(f'/proc/{monitor_pid}/cmdline').read_bytes() !=
            b'/usr/bin/python3\0-I\0-B\0' + str(monitor_source).encode() + b'\0' or
            Path(f'/proc/{monitor_pid}/cgroup').read_text() !=
            '0::/system.slice/aegis-foreign-policy-monitor.service\n'):
        refuse('fulltun_stage_monitor_process_identity_changed')
    drift = Path('/var/lib/aegis-install/client/foreign-policy-drift.json')
    if drift.exists() or drift.is_symlink():
        refuse('fulltun_stage_monitor_sticky_drift')
    if Path(str(guard_state) + '.client-binding').exists():
        refuse('fulltun_stage_client_grant_present')
    return {'schema': 'aegis_auto_native_fulltun_stage_readback_v1',
            'issued_inputs_sha256': digest(regular(issued_path, 65536)),
            'stage_receipt_sha256': digest(stage_raw),
            'guard_state_sha256': stage['armed_state_sha256'],
            'nft_rule_handles': handles,
            'semantic_policy_sha256': semantic_policy_sha256,
            'manager_status_real': True,
            'runtime_activated': False,
            'internet_probes_passed': False,
            'release_acceptance': False}


def parse_compiled_list(raw):
    values = []
    for line in raw.decode('utf-8').splitlines():
        if not line or re.fullmatch(r'[0-9]+ tests?, [0-9]+ benchmarks?', line):
            continue
        if not line.endswith(': test'):
            refuse('native_list_format_refused')
        name = line[:-6]
        if not re.fullmatch(r'[A-Za-z0-9_:]+', name):
            refuse('native_list_name_refused')
        values.append(name)
    if not values or len(set(values)) != len(values):
        refuse('native_list_empty_or_duplicate')
    return values


def admit_compiled_lists(all_raw, ignored_raw, selection):
    listed = parse_compiled_list(all_raw)
    ignored = parse_compiled_list(ignored_raw)
    tests = selection['tests']
    expected_ignored = selection['include_ignored']
    if len(tests) != 39 or len(set(tests)) != 39 or any(listed.count(name) != 1 for name in tests):
        refuse('exact_native_test_list_mismatch')
    if len(set(expected_ignored)) != len(expected_ignored) or not set(expected_ignored).issubset(tests):
        refuse('ignored_selection_shape_refused')
    if set(ignored).intersection(tests) != set(expected_ignored):
        refuse('exact_ignored_selection_mismatch')
    worker = selection['internal_worker']
    parent = selection['bounded_fifo_parent']
    if listed.count(worker) != 1 or ignored.count(worker) != 1 or worker in tests or worker in expected_ignored:
        refuse('internal_fifo_worker_boundary_refused')
    if listed.count(parent) != 1 or parent not in tests or parent in ignored:
        refuse('bounded_fifo_parent_boundary_refused')


def failure_location(directory, index, active_test):
    """Content-free textual panic location; never a diagnosis of its cause."""
    result = {'log_sha256': {}}
    if type(index) is not int or not 0 <= index < 39 or not isinstance(active_test, str):
        return result
    if re.fullmatch(r'[A-Za-z0-9_:]{1,240}', active_test) is None:
        return result
    admitted = {}
    for stream in ('stderr', 'stdout'):
        try:
            raw = regular(directory / ('test-' + str(index) + '.' + stream), 8 * 1024 * 1024)
        except FileNotFoundError:
            continue
        except Exception:
            # A present nonregular/aliased/oversized/changing log cannot be
            # bypassed by taking a more convenient stream instead.
            return result
        admitted[stream] = raw
        result['log_sha256'][stream] = digest(raw)
    pattern = re.compile(rb"^thread '([^'\r\n]{1,240})'(?: \([0-9]{1,20}\))? panicked at ([A-Za-z0-9_./-]{1,300}):([0-9]{1,10}):([0-9]{1,10}):\r?$", re.MULTILINE)
    allowed = {name.encode('ascii') for name in SOURCES if name.endswith('.rs')}
    matches = []
    for stream in ('stderr', 'stdout'):
        # Iterate on admitted bytes without allocating an unbounded line list.
        for match in pattern.finditer(admitted.get(stream, b'')):
            if match[1] != active_test.encode('ascii'):
                continue
            if match[2] not in allowed:
                return result
            line_number, column = int(match[3]), int(match[4])
            if not 1 <= line_number <= 2147483647 or not 1 <= column <= 2147483647:
                return result
            matches.append({'path': match[2].decode('ascii'), 'line': line_number,
                            'column': column, 'log_stream': stream})
            if len(matches) > 1:
                return result
    if len(matches) == 1:
        result['source_location'] = matches[0]
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=('preflight', 'build', 'provision', 'run'))
    parser.add_argument('--directory')
    parser.add_argument('--selection', default='scripts/security/installer-auto-native-selection-r10.json')
    args = parser.parse_args()
    disposable_boundary()
    if args.mode == 'preflight':
        prerequisites()
        print(json.dumps({'status': 'prerequisites_present', 'native_tests_run': 0}))
        return
    directory = Path(args.directory).absolute()
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        refuse('private_directory_required')
    selection_raw = regular(Path(args.selection), 32768)
    if digest(selection_raw) != SELECTION_SHA256:
        refuse('exact_selection_generation_required')
    selection = json.loads(selection_raw)
    tests = selection['tests']
    if selection.get('schema') != 'aegis_installer_auto_native_selection_r10_v1' or selection.get('expected_count') != 39 or len(tests) != 39 or len(set(tests)) != 39:
        refuse('exact_selection_required')
    if selection['cohort_schema'] != 'aegis_auto_native_r10_source_binding_v1' or selection['cohort_receipt_sha256'] != COHORT_RECEIPT_SHA256:
        refuse('cohort_binding_required')
    expected_cohort = {'aegis-client/src/' + name + '.rs' for name in MODULES} | set(EXTRAS)
    if len(expected_cohort) != 272 or len(SOURCES) != 274 or set(selection['source_pins']) != expected_cohort:
        refuse('whole_cohort_binding_required')
    source = {name: digest(regular(Path(name), 4 * 1024 * 1024)) for name in SOURCES}
    if any(source[name] != value for name, value in selection['source_pins'].items()):
        refuse('frozen_r10_cohort_source_changed')
    closure = server_closure()
    if closure['sha256'] != selection.get('server_source_closure_sha256'):
        refuse('frozen_server_source_closure_changed')
    closure_identity = {key: closure[key] for key in ('sha256', 'file_count')}
    env = {k: os.environ[k] for k in ('PATH', 'HOME', 'CARGO_HOME', 'RUSTUP_HOME') if k in os.environ}
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    if args.mode == 'build':
        if os.geteuid() == 0:
            refuse('build_as_nonroot_required')
        # Exact committed clean checkout, not private proposal artifacts.
        for flags in (['diff', '--quiet'], ['diff', '--cached', '--quiet']):
            owned(['git', *flags], directory, 'clean-' + str(len(flags)), 15, 1024 * 1024, env)
        clean_server_inputs()
        server_environment = server_build_environment(env)
        for index, name in enumerate(SOURCES):
            out, _ = owned(['git', 'show', 'HEAD:' + name], directory, 'source-' + str(index), 15, 8 * 1024 * 1024, env)
            if digest(regular(out, 4 * 1024 * 1024)) != source[name]:
                refuse('committed_source_mismatch')
        out, _ = owned(['git', 'rev-parse', 'HEAD'], directory, 'head', 15, 1024, env)
        head = regular(out, 1024).decode().strip()
        save(directory / 'server-source-closure.json', {
            'schema': 1, 'head': head, **closure})
        out, _ = owned(['rustc', '-vV'], directory, 'rustc', 15, 32768, env)
        compiler_raw = regular(out, 32768)
        compiler_sha = digest(compiler_raw)
        hosts = [line.split(': ', 1)[1] for line in compiler_raw.decode().splitlines() if line.startswith('host: ')]
        if hosts not in (['x86_64-unknown-linux-gnu'], ['aarch64-unknown-linux-gnu']):
            refuse('native_linux_compiler_required')
        out, _ = owned(['cargo', '-V'], directory, 'cargo-version', 15, 32768, env)
        cargo_identity_sha = digest(regular(out, 32768))
        out, _ = owned(['cargo', 'metadata', '--locked', '--all-features', '--format-version=1', '--filter-platform', hosts[0]], directory, 'cargo-metadata', 300, 32 * 1024 * 1024, env)
        metadata_sha = digest(regular(out, 32 * 1024 * 1024))
        env['CARGO_TARGET_DIR'] = str(directory / 'cargo-target')
        env.update(CARGO_PROFILE_TEST_DEBUG='0', CARGO_PROFILE_DEV_DEBUG='0', CARGO_INCREMENTAL='0')
        test_command = ['cargo', 'test', '--locked', '-p', 'aegis-client', '--bin',
                        'aegis-client', '--all-features', '--target', hosts[0],
                        '--no-run', '--message-format=json']
        out, _ = owned(test_command, directory, 'cargo-build', 1800, 64 * 1024 * 1024, env)
        found = []
        artifact_profiles = []
        for line in regular(out, 64 * 1024 * 1024).splitlines():
            record = json.loads(line)
            if record.get('reason') == 'compiler-artifact' and record.get('target', {}).get('name') == 'aegis-client' and record.get('target', {}).get('kind') == ['bin'] and record.get('profile', {}).get('test') is True and record.get('executable'):
                found.append(record['executable'])
                artifact_profiles.append(record['profile'])
        if len(found) != 1:
            refuse('exact_compiler_test_artifact_required')
        artifact_profile = artifact_profiles[0]
        if type(artifact_profile.get('debuginfo')) is not int or artifact_profile['debuginfo'] != 0 or artifact_profile.get('opt_level') != '0':
            refuse('exact_test_profile_debug0_opt0_required')
        binary = Path(found[0]).absolute()
        if not binary.is_relative_to(directory / 'cargo-target'):
            refuse('artifact_escaped_build_root')
        binary_sha = digest(regular(binary, 512 * 1024 * 1024,
                                    directory / 'compiled-test-elf-admission.json'))
        client_command = ['cargo', 'build', '--locked', '-p', 'aegis-client', '--bin',
                          'aegis-client', '--all-features', '--target', hosts[0],
                          '--message-format=json']
        client_out, _ = owned(client_command, directory, 'cargo-client-build', 600, 64 * 1024 * 1024, env)
        client_found = []
        for line in regular(client_out, 64 * 1024 * 1024).splitlines():
            artifact = json.loads(line)
            if (artifact.get('reason') == 'compiler-artifact'
                    and artifact.get('target', {}).get('name') == 'aegis-client'
                    and artifact.get('target', {}).get('kind') == ['bin']
                    and artifact.get('profile', {}).get('test') is False
                    and artifact.get('executable')):
                client_found.append(artifact['executable'])
        if len(client_found) != 1:
            refuse('exact_compiler_client_artifact_required')
        client_binary = Path(client_found[0]).absolute()
        if not client_binary.is_relative_to(directory / 'cargo-target') or client_binary == binary:
            refuse('client_artifact_path_refused')
        compiled_client_binary = client_binary
        client_binary, client_binary_sha = admit_compiler_executable(
            client_binary, directory, 'client')
        timestamp_out, _ = owned(['git', 'show', '-s', '--format=%cI', 'HEAD'],
                                 directory, 'head-timestamp', 15, 1024, env)
        timestamp = regular(timestamp_out, 1024).decode('ascii').strip()
        if not re.fullmatch(r'[0-9TZ:+-]{20,40}', timestamp):
            refuse('commit_timestamp_invalid')
        env.update(AEGIS_BUILD_GIT_SHA=head, AEGIS_BUILD_TIMESTAMP=timestamp,
                   AEGIS_BUILD_TARGET=hosts[0], AEGIS_BUILD_FEATURES='no-default-features',
                   AEGIS_CARGO_LOCK_SHA256=source['Cargo.lock'])
        server_command = ['cargo', 'build', '--locked', '-p', 'aegis-server', '--bin',
                          'aegis-server', '--no-default-features', '--target', hosts[0],
                          '--message-format=json']
        server_out, _ = owned(server_command, directory, 'cargo-server-build',
                              900, 64 * 1024 * 1024, env)
        server_found = []
        for line in regular(server_out, 64 * 1024 * 1024).splitlines():
            artifact = json.loads(line)
            if (artifact.get('reason') == 'compiler-artifact'
                    and artifact.get('target', {}).get('name') == 'aegis-server'
                    and artifact.get('target', {}).get('kind') == ['bin']
                    and artifact.get('profile', {}).get('test') is False
                    and artifact.get('executable')):
                server_found.append(artifact['executable'])
        if len(server_found) != 1:
            refuse('exact_compiler_server_artifact_required')
        server_binary = Path(server_found[0]).absolute()
        if (not server_binary.is_relative_to(directory / 'cargo-target')
                or server_binary in (binary, compiled_client_binary)):
            refuse('server_artifact_path_refused')
        server_binary, server_binary_sha = admit_compiler_executable(
            server_binary, directory, 'server')
        for index, flags in enumerate((['diff', '--quiet'], ['diff', '--cached', '--quiet'])):
            owned(['git', *flags], directory, 'post-clean-' + str(index), 15, 1024 * 1024, env)
        clean_server_inputs()
        if server_build_environment(env) != server_environment:
            refuse('server_build_environment_changed')
        if source != {name: digest(regular(Path(name), 4 * 1024 * 1024)) for name in SOURCES}:
            refuse('source_changed_during_build')
        if server_closure() != closure:
            refuse('server_source_changed_during_build')
        save(directory / 'build-record.json', {'schema': 1, 'head': head, 'source_pins': source,
            'server_source_closure': closure_identity, 'server_build_environment': server_environment,
            'selection_sha256': digest(regular(Path(args.selection), 32768)),
            'binary': str(binary), 'binary_sha256': binary_sha,
            'client_binary': str(client_binary), 'client_binary_sha256': client_binary_sha,
            'server_binary': str(server_binary), 'server_binary_sha256': server_binary_sha,
            'test_build_command': test_command, 'client_build_command': client_command,
            'server_build_command': server_command,
            'compiler_identity_sha256': compiler_sha, 'cargo_identity_sha256': cargo_identity_sha,
            'cargo_metadata_sha256': metadata_sha, 'native_target': hosts[0],
            'explicit_cargo_target': hosts[0], 'cargo_features': 'all-features',
            'server_features': 'no-default-features', 'locked': True,
            'compiler_artifact_profile': artifact_profile,
            'requested_build_profile': {'test_debug': '0', 'dev_debug': '0', 'incremental': '0'}})
        print(json.dumps({'status': 'test_artifact_built', 'source_files': len(source), 'head': head}))
        return
    prerequisites()
    record = json.loads(regular(directory / 'build-record.json', 65536))
    if record.get('explicit_cargo_target') not in ('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu') or record.get('explicit_cargo_target') != record.get('native_target'):
        refuse('explicit_native_target_binding_required')
    target = record['native_target']
    if (record.get('test_build_command') != ['cargo', 'test', '--locked', '-p',
            'aegis-client', '--bin', 'aegis-client', '--all-features', '--target',
            target, '--no-run', '--message-format=json']
            or record.get('client_build_command') != ['cargo', 'build', '--locked', '-p',
            'aegis-client', '--bin', 'aegis-client', '--all-features', '--target',
            target, '--message-format=json']
            or record.get('server_build_command') != ['cargo', 'build', '--locked', '-p',
            'aegis-server', '--bin', 'aegis-server', '--no-default-features', '--target',
            target, '--message-format=json']):
        refuse('explicit_native_build_commands_changed')
    if (record.get('schema') != 1 or record['source_pins'] != source
            or record.get('server_source_closure') != closure_identity
            or record['selection_sha256'] != digest(regular(Path(args.selection), 32768))):
        refuse('build_source_binding_changed')
    if record.get('server_build_environment') != {
            'schema': 1, 'cargo_config': 'absent', 'rustup_override': 'absent',
            'toolchain_file_sha256': digest(regular(Path('rust-toolchain.toml'), 4 * 1024 * 1024))}:
        refuse('build_server_environment_binding_changed')
    if args.mode == 'provision':
        receipt = install_source_built_client(directory, record, source)
        print(json.dumps({'status': 'installed_source_built_payloads', 'head': record['head'],
            'client_binary_sha256': receipt['client_binary_sha256'],
            'server_binary_sha256': receipt['server_binary_sha256'],
            'release_acceptance': False}))
        return
    binary = Path(record['binary'])
    if not binary.is_absolute() or not binary.is_relative_to(directory / 'cargo-target'):
        refuse('artifact_path_refused')
    data = regular(binary, 512 * 1024 * 1024)
    if digest(data) != record['binary_sha256'] or not data.startswith(b'\x7fELF'):
        refuse('native_artifact_binding_refused')
    root = Path(tempfile.mkdtemp(prefix='aegis-auto-fs-owned-', dir='/tmp'))
    os.chmod(root, 0o700)
    installed = admitted_installed_client(directory, record, source)
    sealed = Path(installed['installed_coordinator_binary'])
    del data
    if digest(regular(sealed, 512 * 1024 * 1024)) != record['binary_sha256']:
        refuse('sealed_artifact_binding_refused')
    retain_anchor = root / 'retained-stages'
    retain_anchor.mkdir(mode=0o700)
    anchor_info = retain_anchor.lstat()
    if (not stat.S_ISDIR(anchor_info.st_mode) or anchor_info.st_uid != 0
            or anchor_info.st_gid != 0
            or stat.S_IMODE(anchor_info.st_mode) != 0o700):
        refuse('native_retain_anchor_refused')
    initial_stages = native_stage_inventory()
    fixed_seed = native_fixed_seed(installed['native_runtime_account'])
    seed = {'schema': 'aegis_auto_native_stage_seed_v1',
            'head': record['head'], 'source_pins': source,
            'binary_sha256': record['binary_sha256'],
            'client_binary_sha256': record['client_binary_sha256'],
            'server_binary_sha256': record['server_binary_sha256'],
            'provision_sha256': digest(regular(directory / 'provision-receipt.json', 65536)),
            'run_root': str(root), 'retention_anchor': str(retain_anchor),
            'original_fixed_roles': fixed_seed,
            'inventory_before': initial_stages}
    save(directory / 'native-stage-seed.json', seed)
    env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'TMPDIR': str(root), 'PYTHONDONTWRITEBYTECODE': '1'}
    out, _ = owned([str(sealed), '--list', '--format', 'terse'], root, 'test-list', 30, 2 * 1024 * 1024, env)
    all_list_raw = regular(out, 2 * 1024 * 1024)
    ignored_out, _ = owned([str(sealed), '--list', '--ignored', '--format', 'terse'], root, 'ignored-test-list', 30, 2 * 1024 * 1024, env)
    ignored_list_raw = regular(ignored_out, 2 * 1024 * 1024)
    admit_compiled_lists(all_list_raw, ignored_list_raw, selection)
    env.update(AEGIS_AUTO_TEST_PUBLIC_PAYLOAD_ROOT=installed['public_payload_root'],
        AEGIS_AUTO_TEST_CANDIDATE_BINARY=installed['candidate_binary'],
        AEGIS_AUTO_TEST_INSTALLED_BINARY=installed['installed_binary'],
        AEGIS_AUTO_TEST_RELAY_FIXTURE_CONFIG=installed['relay_identity']['client_fixture_config'],
        AEGIS_AUTO_TEST_RETAIN_STAGE_ROOT=str(retain_anchor))
    # Only after both ACTUAL compiled Rust lists and source/selection bindings
    # are admitted can any selected test case be spawned. Internal ignored
    # FIFO worker is never directly invoked by this controller.
    passed = 0
    result = {'schema': 1, 'status': 'running', 'head': record['head'], 'binary_sha256': record['binary_sha256'], 'test_count': len(tests), 'passed': 0, 'release_acceptance': False}
    # Diagnostic only. A failed native selector can retain a live private unit
    # or a recovery-required stage, so later selectors are not safe to launch.
    result['selector_outcomes'] = [
        {'index': index, 'name': name, 'status': 'not_executed'}
        for index, name in enumerate(tests)
    ]
    result['relay_unit'] = installed['relay_unit']
    qa_relay = None
    relay = None
    topology = None
    attempted_index = None
    halt_reason = 'prerequisite_refusal'
    cutoff = time.monotonic() + 700
    known_stages = dict(initial_stages)
    stage_chain = []
    stage_candidates = {}
    prior_roles = None
    try:
        qa_relay = QARelayReceiptLease(installed['relay_install_receipt_sha256'])
        result['qa_relay_receipt_sha256'] = qa_relay.sha256
        # The real relay namespace requires an armed guard. Issue and admit the
        # production v2 inputs once before any selected method or relay start.
        result['active_test_index'] = 35
        result['active_test_name'] = 'fulltun_device_guard_stage'
        first_arm = stage_source_built_fulltun_guard(
            installed, root, env, source, cutoff, record['head'])
        result['fulltun_stage'] = first_arm
        postarm_roles = native_fixed_seed(installed['native_runtime_account'], guarded=True)
        if native_stage_inventory() != initial_stages:
            refuse('native_stage_inventory_changed_during_arm')
        save(directory / 'native-stage-postarm-seed.json', {
            'schema': 'aegis_auto_native_stage_postarm_seed_v1',
            'original_seed_sha256': digest(regular(directory / 'native-stage-seed.json', 65536)),
            'fulltun_stage': first_arm, 'fixed_roles': postarm_roles,
            'inventory_before_methods': native_stage_inventory(),
        })
        prior_roles = native_role_projection(postarm_roles, physical=True)
        topology = start_source_built_capture_topology(source)
        result['capture_topology_main_pid'] = topology['main_pid']
        result['capture_topology_netns_ino'] = topology['relay_netns_ino']
        relay = start_source_built_relay(installed)
        result['relay_unit'] = relay['unit']
        result['relay_pid1_main_pid'] = relay['main_pid']
        result['relay_netns_ino'] = relay['netns_ino']
        for index, name in enumerate(tests):
            if index == 35:
                if name != ('profile_auto_transaction::backend::actual_backend_integration_tests::'
                            'actual_backend_all_three_modes_formatter_finalize_and_exact_reentry'):
                    refuse('fulltun_stage_selector_boundary_changed')
                result['active_test_index'] = index
                result['active_test_name'] = 'fulltun_device_guard_stage_recheck'
                rechecked = stage_source_built_fulltun_guard(
                    installed, root, env, source, cutoff, record['head'], verify_only=True)
                if rechecked != first_arm:
                    refuse('fulltun_stage_live_readback_changed')
                result['fulltun_stage_rechecked'] = True
            result['active_test_index'] = index
            result['active_test_name'] = name
            remaining = cutoff - time.monotonic()
            if remaining <= 0:
                halt_reason = 'suite_deadline'
                refuse('suite_deadline')
            argv = [str(sealed), name, '--exact', '--test-threads=1', '--nocapture']
            if name in selection['include_ignored']:
                argv.append('--include-ignored')
            qa_relay.verify()
            qa_relay.before_methods += 1
            before_inventory = native_stage_inventory()
            if before_inventory != known_stages:
                refuse('native_stage_inventory_changed_before_method')
            attempted_index = index
            result['selector_outcomes'][index]['status'] = 'attempted'
            try:
                # Per-method liveness bound inside the unchanged 700 s suite cutoff.
                # 60 s (13 Oct) predates the terminal migration: on the .134 KVM
                # lane (r23e) method 35 completed every socks-only step and was
                # still progressing through wide-redirect-safe at 60 s.
                out, _ = owned(argv, root, 'test-' + str(index), min(NATIVE_METHOD_SECONDS, remaining),
                               8 * 1024 * 1024, env)
            finally:
                try:
                    observed = native_stage_inventory()
                    save(root / ('native-stage-inventory-' + str(index) + '.json'), {
                        'schema': 'aegis_auto_native_stage_inventory_v1',
                        'index': index, 'before': before_inventory, 'after': observed})
                finally:
                    qa_relay.verify()
                    qa_relay.after_methods += 1
            text = regular(out, 8 * 1024 * 1024).decode(errors='replace')
            if 'test result: ok. 1 passed; 0 failed; 0 ignored;' not in text:
                refuse('exact_native_result_mismatch')
            if any(observed.get(path) != identity for path, identity in known_stages.items()):
                refuse('native_stage_prior_locator_changed')
            added = sorted(set(observed) - set(known_stages))
            if len(added) != NATIVE_STAGE_COUNTS.get(index, 0):
                refuse('native_stage_method_count_changed')
            stage_candidates[index] = [str(native_stage_locator(
                path, observed[path], installed['native_runtime_account']['gid']))
                for path in added]
            if time.monotonic() >= cutoff:
                refuse('suite_deadline_after_stage_inventory')
            known_stages = observed
            result['selector_outcomes'][index]['status'] = 'passed'
            attempted_index = None
            passed += 1
        # The seven read-only inspections run after all original methods. A
        # single parser refusal cannot mask the remaining six diagnostics.
        result['active_test_index'] = 38
        result['active_test_name'] = 'postcohort_stage_inspection'
        inspected = {35: [], 36: [], 38: []}
        inspection_errors = []
        for index in (35, 36, 38):
            for slot, stage_path in enumerate(stage_candidates[index]):
                error_code = None
                inspector_diagnostic = {}
                try:
                    remaining = cutoff - time.monotonic()
                    if remaining <= 0:
                        refuse('suite_deadline_before_stage_inspection')
                    projection = native_inspector(installed['installed_binary'],
                        stage_path, seconds=min(15, remaining),
                        diagnostic=inspector_diagnostic)
                    mode = (projection.get('stage', {}).get('mode')
                            if isinstance(projection, dict) else None)
                    if mode not in NATIVE_STAGE_MODES[index]:
                        refuse('native_stage_method_mode_changed')
                    outer = Path(stage_path).parent.parent.lstat()
                    expected_outer = ((0, 0o700) if mode == 'full-wide-tun' else
                                      (installed['native_runtime_account']['gid'], 0o750))
                    if (outer.st_gid, stat.S_IMODE(outer.st_mode)) != expected_outer:
                        refuse('native_stage_mode_owner_changed')
                    original, final = native_stage_inspection_shape(
                        projection, Path(stage_path), mode, index)
                    native_private_unit_stopped(projection['terminal']['private_unit'])
                    stage_info = Path(stage_path).lstat()
                    if (projection['stage']['device'], projection['stage']['inode']) != (
                            stage_info.st_dev, stage_info.st_ino):
                        refuse('native_stage_inspected_inode_changed')
                    inspected[index].append((stage_path, projection, original, final))
                except Exception as error:
                    error_code = (str(error) if isinstance(error, RuntimeError)
                                  and str(error) in NATIVE_INSPECTION_REFUSALS
                                  else 'native_stage_inspection_failed')
                    inspection_errors.append({'index': index, 'slot': slot,
                                              'refusal': error_code})
                save(root / f'native-stage-inspection-{index}-{slot}.json', {
                    'schema': 'aegis_auto_native_stage_inspection_attempt_v1',
                    'index': index, 'slot': slot, 'path': stage_path,
                    'status': 'refused' if error_code else 'inspected',
                    'refusal': error_code,
                    'inspector': inspector_diagnostic})
        if inspection_errors:
            result['postcohort_stage_failures'] = inspection_errors
            refuse('native_postcohort_stage_inspection_refused')
        for index in (35, 36, 38):
            ordered, prior_roles = native_order_inspections(
                inspected[index], prior_roles, index)
            for ordinal, (stage_path, projection, _, final) in enumerate(ordered):
                is_final = index == 38 and ordinal == 1
                if is_final:
                    current_diagnostic = {}
                    try:
                        projection = native_inspector(installed['installed_binary'],
                            stage_path, current=True,
                            seconds=min(15, max(0.01, cutoff - time.monotonic())),
                            diagnostic=current_diagnostic)
                    finally:
                        save(root / 'native-stage-current-ordered-inspection.json', {
                            'schema': 'aegis_auto_native_current_inspection_attempt_v1',
                            'phase': 'ordered_chain',
                            'inspector': current_diagnostic})
                    _, reread_final = native_stage_inspection_shape(
                        projection, Path(stage_path), NATIVE_STAGE_MODES[index][ordinal],
                        index, final_current=True)
                    if reread_final != final:
                        refuse('native_stage_final_current_changed')
                stage_chain.append({'index': index, 'ordinal': ordinal,
                    'path': stage_path, 'mode': NATIVE_STAGE_MODES[index][ordinal],
                    'inspection_sha256': native_immutable_inspection_sha(projection)})
        if time.monotonic() >= cutoff:
            refuse('suite_deadline_after_stage_inspection')
        result['active_test_name'] = tests[-1]
        result['active_test_index'] = 38
        result['status'] = 'pass_filesystem_only'
    except Exception as error:
        result['status'] = 'failed_or_incomplete'
        # First refusal, kept even when a later stop, lease or final-policy
        # error replaces the propagating exception.
        result['refusal_code'] = refusal_token(error)
        if attempted_index is not None:
            result['selector_outcomes'][attempted_index]['status'] = 'failed_or_unclosed'
            halt_reason = 'failed_selector_without_proved_recovery'
        for outcome in result['selector_outcomes']:
            if outcome['status'] == 'not_executed':
                outcome['status'] = 'not_executed_after_' + halt_reason
        if result.get('active_test_name') in (
                'fulltun_device_guard_stage', 'fulltun_device_guard_stage_recheck'):
            stage_logs = {}
            for label in ('fulltun-v2-issue', 'fulltun-v2-stage-arm',
                          'fulltun-v2-manager-status',
                          'fulltun-v2-manager-status-recheck',
                          'fulltun-v2-nft-readback'):
                for stream in ('stdout', 'stderr'):
                    path = root / (label + '.' + stream)
                    if path.exists() or path.is_symlink():
                        stage_logs[label + '.' + stream] = digest(regular(path, 4 << 20))
            result['fulltun_stage_failure_log_sha256'] = stage_logs
        diagnostics = failure_location(root, result.get('active_test_index'), result.get('active_test_name'))
        result['failure_log_sha256'] = diagnostics['log_sha256']
        if 'source_location' in diagnostics:
            result['failure_source_location'] = diagnostics['source_location']
        raise
    finally:
        stop_error = None
        if relay is not None:
            try:
                stop_source_built_relay(relay)
                result['relay_pid1_stopped'] = True
            except Exception as error:
                result['status'] = 'failed_or_incomplete'
                result['relay_pid1_stopped'] = False
                stop_error = error
        if topology is not None:
            try:
                stop_source_built_capture_topology(topology)
                result['capture_topology_pid1_stopped'] = True
            except Exception as error:
                result['status'] = 'failed_or_incomplete'
                result['capture_topology_pid1_stopped'] = False
                if stop_error is None:
                    stop_error = error
        lease_error = None
        if qa_relay is not None:
            try:
                qa_relay.verify()
                if (result['status'] == 'pass_filesystem_only' and passed == 39
                        and qa_relay.before_methods == qa_relay.after_methods == 39
                        and stop_error is None):
                    result['qa_relay_lease_continuous'] = True
            except Exception as error:
                result['status'] = 'failed_or_incomplete'
                lease_error = error
        result['passed'] = passed
        final_error = None
        try:
            if (result['status'] == 'pass_filesystem_only' and passed == 39
                    and result.get('qa_relay_lease_continuous') is True
                    and result.get('relay_pid1_stopped') is True
                    and result.get('capture_topology_pid1_stopped') is True):
                if time.monotonic() >= cutoff:
                    refuse('suite_deadline_before_final_policy')
                if (len(stage_chain) != 7 or native_stage_inventory() != known_stages
                        or len(known_stages) != len(initial_stages) + 7):
                    refuse('native_stage_final_inventory_changed')
                final_stage = stage_chain[-1]['path']
                current_diagnostic = {}
                try:
                    final_projection = native_inspector(installed['installed_binary'],
                        final_stage, current=True, diagnostic=current_diagnostic)
                finally:
                    save(root / 'native-stage-current-inspection.json', {
                        'schema': 'aegis_auto_native_current_inspection_attempt_v1',
                        'phase': 'final_policy',
                        'inspector': current_diagnostic})
                _, last_roles = native_stage_inspection_shape(
                    final_projection, Path(final_stage), 'socks-only', 38,
                    final_current=True)
                if last_roles != prior_roles:
                    refuse('native_stage_final_chain_changed')
                base = [node for node in final_projection['final_roles']
                        if node['role'] == 'base-unit']
                environment = [node for node in final_projection['final_roles']
                               if node['role'] == 'environment']
                if (len(base) != 1 or len(environment) != 1
                        or environment[0]['sha256'] !=
                        installed['native_runtime_account']['environment_sha256']):
                    refuse('native_stage_final_fixed_roles_changed')
                final_policy = {'schema': 'aegis_auto_native_final_policy_v1',
                    'head': record['head'], 'source_pins': source,
                    'binary_sha256': record['binary_sha256'],
                    'client_binary_sha256': record['client_binary_sha256'],
                    'server_binary_sha256': record['server_binary_sha256'],
                    'provision_sha256': seed['provision_sha256'],
                    'initial_seed_sha256': digest(regular(directory / 'native-stage-seed.json', 65536)),
                    'postarm_seed_sha256': digest(regular(directory / 'native-stage-postarm-seed.json', 65536)),
                    'run_root': str(root), 'retention_anchor': str(retain_anchor),
                    'stages': stage_chain, 'final_fixed_roles': final_projection['final_roles'],
                    'final_current_fixed': final_projection['current_fixed'],
                    'final_published_paths': final_projection['published_paths'],
                    'final_pid1': native_final_pid1(final_projection['final_roles']),
                    'inventory_before': initial_stages, 'inventory_after': known_stages,
                    'selector_outcomes': result['selector_outcomes'],
                    'qa_relay_receipt_sha256': result['qa_relay_receipt_sha256'],
                    'fulltun_stage': first_arm}
                final_path = directory / 'native-stage-final-policy.json'
                save(final_path, final_policy)
                result['native_stage_chain_sha256'] = digest(regular(final_path, 131072))
                result['native_stage_chain_count'] = len(stage_chain)
                result['native_current_fixed_sha256'] = base[0]['sha256']
        except Exception as error:
            result['status'] = 'failed_or_incomplete'
            final_error = error
        try:
            save(root / 'aggregate-receipt.json', result)
            print(json.dumps(result, sort_keys=True))
        finally:
            try:
                if qa_relay is not None:
                    qa_relay.close()
            finally:
                if result['status'] != 'pass_filesystem_only':
                    durable_failure_evidence(root, directory)
        if stop_error is not None:
            raise stop_error
        if lease_error is not None:
            raise lease_error
        if final_error is not None:
            raise final_error
    # Root-owned stage/logs retained in unique disposable runner filesystem;
    # no broad cleanup, deletion of stages or unrelated runner paths.


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as error:
        code = str(error) if isinstance(error, RuntimeError) and str(error).replace('_', '').isalnum() and len(str(error)) <= 80 else 'invalid_or_failed'
        print(json.dumps({'status': code, 'release_acceptance': False}), file=sys.stderr)
        raise SystemExit(1)
