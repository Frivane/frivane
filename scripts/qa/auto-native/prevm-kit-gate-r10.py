#!/usr/bin/env python3
"""Mandatory pre-VM host gate and guest probe for the local r10 native lane.

gate: prepares the exact materialized source kit in its real guest shape
(the kit's own prepare-guest-r10.py: index-pack of the HEAD-only filtered
pack, shallow, sparse, skip-worktree, detached HEAD) once per host Git, then
runs the committed stage-arm source functions and every other host-runnable
stage-arm check inside that checkout, plus the inert suites. VM creation is
admitted only by a receipt whose every check passed. Read-only for the
canonical checkout and the kit; writes only a new private receipt directory
and a new disposable work directory. Never creates, starts or stops a VM,
never needs root, never uses the network.

guest-probe: non-mutating readiness check inside the guest checkout before
the build. It calls the guest's own committed_installer_members() with the
guest Git and requires exactly one strict ls-tree and one strict cat-file
call and the roster digest the host gate recorded for the same kit.

guest-kernel-probe: root readiness check on the real guest kernel and nft
before any stage (the macOS gate cannot load nft rules). In the exact clean
guest checkout it runs the committed root suite that loads the guard
render() output and the scoped redirect only in UNNAMED network namespaces
(r15 #36: a postroute twin must survive srcnat) and the committed renderer
contract under the guest's own bash and awk. Every suite must run its exact
test count with no skip. The init-namespace ruleset and hook listing must be
byte-identical before and after, no named netns may exist, the checkout must
stay clean, and only netfilter/veth modules may be autoloaded. Logs and the
work directory are kept.

guest-elf-probe: build-user check after the lists stage and before provision
(r16 #36: the Linux-only compiler and BindRuntimeService tests cannot run on
the macOS gate). As the unprivileged build user, in the exact clean guest
checkout, it runs the admitted test ELF named by the build directory's
build-record.json (SHA-256 and admission receipt re-proved) with --exact on
the pinned pure unit tests only, --test-threads=1, under nice -n 10 in its
own session with a 120 s bound, and requires every pinned test to pass:
"N passed; 0 failed; 0 ignored", no other test run. The ELF, its records
and the checkout must be unchanged afterwards. Log and work directory are
kept; nothing is written to the build directory.

Closed codes only; never prints file contents, keys or addresses.
"""
import argparse
import base64
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import signal
import stat
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[3]
DATA = Path('/System/Volumes/Data')
FLOOR_KIB = 33877280          # 30 GiB, never crossed
START_KIB = FLOOR_KIB + 1048576
GITS = (Path('/opt/homebrew/bin/git'), Path('/usr/bin/git'))
BASH = Path('/opt/homebrew/bin/bash')   # guest is bash 5; macOS /bin/bash is 3.2
PYTHON = Path('/opt/homebrew/opt/python@3.14/bin/python3.14')
CONTROLLER = 'scripts/security/run-installer-auto-native-ci-r10.py'
QA = 'scripts/qa/auto-native/'
GATE = QA + 'prevm-kit-gate-r10.py'
HISTORICAL_VIEW = QA + 'historical-cardinality-source-view-r43.py'
HISTORICAL_NAMES = frozenset('test-product-cardinality-r%d.py' % era for era in range(37, 44))
HISTORICAL_COMMIT = '92456fae0668174d4cd961ebd9fb590b3d53ea9f'
HISTORICAL_TREE = 'bb0a4b1260c8eba792d5980da8e6ecc876f7ca8b'
HISTORICAL_ROSTER_SHA = 'b66109d536391becb68935faf1938064c4b4e587e8213a7d1bebcd37f3083093'
HISTORICAL_R43_COMMIT = '5073b64a5a2f44e3a10cc6c502e6658a34127ccf'
HISTORICAL_R43_TREE = 'ad3abe074b822f8b54f6023fb12d084e02a2fb4e'
HISTORICAL_R43_ROSTER_SHA = '9f69b792eaf32d40cd519474de9ebb835c6a9c2f0d6384889cfab3a0a57ea700'
SELECTION = 'scripts/security/installer-auto-native-selection-r10.json'
KIT_FILES = ('source-objects-r10.pack', 'source-manifest-r10.json', 'object-allowlist-r10.json')
VM_LITERAL = re.compile(r'aegis-b02-native39-[0-9]{8}-r[0-9]{1,3}')
STAGE_ARM_FLAGS = ('--profile', '--bundle', '--device-id', '--device-certificate',
                   '--identity-dir', '--upgrade', '--stage-auto-device-guard',
                   '--stage-auto-owner-receipt')
RELEASE_ONLY = re.compile(r'(bin/.*|bundle\.manifest\.json|release\.manifest\.json|SHA256SUMS)')
CHECKS = ('G2_committed_members', 'G3_git_stderr_sweep', 'G4_materialization',
          'G5_installer_closure', 'G6_stage_arm_bindings', 'G7_guest_python312',
          'G8_pins_custody', 'G9_vm_identity', 'G10_bounds', 'G11_kit_coverage')
INDEPENDENT = ('G2_committed_members', 'G3_git_stderr_sweep', 'G8_pins_custody',
               'G9_vm_identity')
R37_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r37.py', 'initrd-normal-boot-profile-r37.py', 'rebind-operator-r37.py', 'run-initrd-normal-boot-r37.py', 'test-initrd-normal-boot-guest-r37.py', 'test-initrd-normal-boot-profile-r37.py', 'test-rebind-operator-r37.py', 'test-run-initrd-normal-boot-r37.py', 'test-product-cardinality-r37.py'))
R38_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r38.py', 'initrd-normal-boot-profile-r38.py', 'rebind-operator-r38.py', 'run-initrd-normal-boot-r38.py', 'test-initrd-normal-boot-guest-r38.py', 'test-initrd-normal-boot-profile-r38.py', 'test-rebind-operator-r38.py', 'test-run-initrd-normal-boot-r38.py', 'test-product-cardinality-r38.py'))
R39_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r39.py', 'initrd-normal-boot-profile-r39.py', 'rebind-operator-r39.py', 'run-initrd-normal-boot-r39.py', 'test-initrd-normal-boot-guest-r39.py', 'test-initrd-normal-boot-profile-r39.py', 'test-rebind-operator-r39.py', 'test-run-initrd-normal-boot-r39.py', 'test-product-cardinality-r39.py'))
R40_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r40.py', 'initrd-normal-boot-profile-r40.py', 'rebind-operator-r40.py', 'run-initrd-normal-boot-r40.py', 'test-initrd-normal-boot-guest-r40.py', 'test-initrd-normal-boot-profile-r40.py', 'test-rebind-operator-r40.py', 'test-run-initrd-normal-boot-r40.py', 'test-product-cardinality-r40.py'))
R41_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r41.py', 'initrd-normal-boot-profile-r41.py', 'rebind-operator-r41.py', 'run-initrd-normal-boot-r41.py', 'test-initrd-normal-boot-guest-r41.py', 'test-initrd-normal-boot-profile-r41.py', 'test-rebind-operator-r41.py', 'test-run-initrd-normal-boot-r41.py', 'test-product-cardinality-r41.py', 'test-native-bootstrap-helpers.py'))
R42_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r42.py', 'initrd-normal-boot-profile-r42.py', 'rebind-operator-r42.py', 'run-initrd-normal-boot-r42.py', 'test-initrd-normal-boot-guest-r42.py', 'test-initrd-normal-boot-profile-r42.py', 'test-rebind-operator-r42.py', 'test-run-initrd-normal-boot-r42.py', 'test-product-cardinality-r42.py'))|frozenset(('scripts/tests/test_auto_stop_assessment_reservation.py',))
R43_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r43.py', 'initrd-normal-boot-profile-r43.py', 'rebind-operator-r43.py', 'run-initrd-normal-boot-r43.py', 'test-initrd-normal-boot-guest-r43.py', 'test-initrd-normal-boot-profile-r43.py', 'test-rebind-operator-r43.py', 'test-run-initrd-normal-boot-r43.py', 'test-product-cardinality-r43.py'))|frozenset(('scripts/tests/test_auto_stop_assessment_reservation.py',))
R44_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r44.py', 'initrd-normal-boot-profile-r44.py', 'rebind-operator-r44.py', 'run-initrd-normal-boot-r44.py', 'test-initrd-normal-boot-guest-r44.py', 'test-initrd-normal-boot-profile-r44.py', 'test-rebind-operator-r44.py', 'test-run-initrd-normal-boot-r44.py', 'test-product-cardinality-r44.py', 'cloud-init-marker-profile-r44.py', 'test-cloud-init-marker-profile-r44.py'))|frozenset(('scripts/tests/test_auto_stop_assessment_reservation.py',))
BATCH_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('run-local-batch-observer.py', 'test-local-batch-observer.py', 'prevm-kit-gate-r10.py', 'test-prevm-kit-gate-r10.py', 'test-cloud-init-marker-profile-r21.py', 'test-cloud-init-marker-profile-r44.py'))

SUITES = (
    (QA + 'test-trusted-installer-source-r10.py',),
    (QA + 'test-local-target-tmpfs-r10.py',),
    (QA + 'test_local_preadmission_r10.py',),
    (QA + 'test_local_host_stage_r10.py',),
    (QA + 'test_local_transport_r10.py',),
    (QA + 'test-real-fd-admission.py',),
    (QA + 'test-hosted-offline-evidence-r10.py',),
    (QA + 'test-fulltun-stage-readback-lease-contract.py',),
    (QA + 'test-bind-runtime-policy-contract.py',),
    (QA + 'test-stage-inspector-diagnostic-contract.py',),
    # r21: the cloud-init marker guest profile (user-guide binding, restart
    # admission and the still-active negative controls).
    (QA + 'test-cloud-init-marker-profile-r21.py',),
    (QA + 'test-cloud-init-marker-profile-r44.py',),
    (QA + 'test-refresh-source-custody-r22.py',),
    (QA + 'test-rebind-operator-r22.py',),
    (QA + 'test-rebind-operator-r23.py',),
    (QA + 'test-rebind-operator-r24.py',),
    (QA + 'test-rebind-operator-r25.py',),
    (QA + 'test-rebind-operator-r26.py',),
    (QA + 'test-rebind-operator-r27.py',),
    (QA + 'test-rebind-operator-r28.py',),
    (QA + 'test-rebind-operator-r29.py',),
    (QA + 'test-rebind-operator-r30.py',),
    (QA + 'test-rebind-operator-r31.py',),
    (QA + 'test-rebind-operator-r32.py',),
    (QA + 'test-rebind-operator-r33.py',),
    (QA + 'test-rebind-operator-r34.py',),
    (QA + 'test-rebind-operator-r35.py',),
    (QA + 'test-rebind-operator-r36.py',),
    (QA + 'test-rebind-operator-r37.py',),
    (QA + 'test-initrd-normal-boot-guest-r37.py',),
    (QA + 'test-initrd-normal-boot-profile-r37.py',),
    (QA + 'test-run-initrd-normal-boot-r37.py',),
    (QA + 'test-product-cardinality-r37.py',),
    (QA + 'test-initrd-normal-boot-guest-r38.py',),
    (QA + 'test-initrd-normal-boot-guest-r39.py',),
    (QA + 'test-initrd-normal-boot-guest-r40.py',),
    (QA + 'test-initrd-normal-boot-guest-r41.py',),
    (QA + 'test-initrd-normal-boot-guest-r42.py',),
    (QA + 'test-initrd-normal-boot-guest-r43.py',),
    (QA + 'test-initrd-normal-boot-guest-r44.py',),
    (QA + 'test-initrd-normal-boot-profile-r38.py',),
    (QA + 'test-initrd-normal-boot-profile-r39.py',),
    (QA + 'test-initrd-normal-boot-profile-r40.py',),
    (QA + 'test-initrd-normal-boot-profile-r41.py',),
    (QA + 'test-initrd-normal-boot-profile-r42.py',),
    (QA + 'test-initrd-normal-boot-profile-r43.py',),
    (QA + 'test-initrd-normal-boot-profile-r44.py',),
    (QA + 'test-rebind-operator-r38.py',),
    (QA + 'test-rebind-operator-r39.py',),
    (QA + 'test-rebind-operator-r40.py',),
    (QA + 'test-rebind-operator-r41.py',),
    (QA + 'test-rebind-operator-r42.py',),
    (QA + 'test-rebind-operator-r43.py',),
    (QA + 'test-rebind-operator-r44.py',),
    (QA + 'test-run-initrd-normal-boot-r38.py',),
    (QA + 'test-run-initrd-normal-boot-r39.py',),
    (QA + 'test-run-initrd-normal-boot-r40.py',),
    (QA + 'test-run-initrd-normal-boot-r41.py',),
    (QA + 'test-run-initrd-normal-boot-r42.py',),
    (QA + 'test-run-initrd-normal-boot-r43.py',),
    (QA + 'test-run-initrd-normal-boot-r44.py',),
    (QA + 'test-product-cardinality-r38.py',),
    (QA + 'test-product-cardinality-r39.py',),
    (QA + 'test-product-cardinality-r40.py',),
    (QA + 'test-product-cardinality-r41.py',),
    (QA + 'test-product-cardinality-r42.py',),
    (QA + 'test-product-cardinality-r43.py',),
    (QA + 'test-product-cardinality-r44.py',),
    (QA + 'test-native-bootstrap-helpers.py',),
    ('scripts/tests/test_auto_stop_assessment_reservation.py',),
    (QA + 'test-safe-native-failure-location.py', '--controller', CONTROLLER),
    (QA + 'test-renew-pins-r10.py', '--source-root', '.'),
    (QA + 'test-prevm-kit-gate-r10.py',),
    ('scripts/security/test_installer_auto_native_cargo_diagnostics_r10.py',),
    ('-m', 'unittest', 'discover', '-s', QA, '-p', 'test_*guard*.py'),
)
# Host-runnable product suites for the scoped redirect, guard policy and
# foreign-policy code behind the native selectors (r9/r14 #36 refused in
# verified_owned_tables). Their Linux-only cases skip on darwin, so this
# narrows, never replaces, the root Linux CI run of scripts/tests.
PRODUCT_SUITES = ('test_auto_foreign_scoped_phase.py', 'test_auto_foreign_policy.py',
                  'test_auto_guard_policy.py', 'test_auto_private_bind_seal.py',
                  'test_auto_foreign_monitor.py', 'test_auto_monitor_consistency.py',
                  'test_public_boot_cloud_absence.py', 'test_split_deb_upgrade_hooks.py',
                  'test_auto_clean_shutdown.py', 'test_auto_guardian_live_inspection.py',
                  'test_auto_concurrent_waits.py', 'test_auto_stopped_guard_lease.py',
                  'test_auto_monitor_capture_wait.py', 'test_auto_guard_capture_profile_default.py',
                  'test_boot_cloud_refusal_journal.py')
SUITES += tuple(('-m', 'unittest', 'discover', '-s', 'scripts/tests', '-p', name)
                for name in PRODUCT_SUITES)
BATCH_SUITES = (
    (QA + 'test-local-batch-observer.py',),
    (QA + 'test-hosted-cloud-profile.py',),
    ('scripts/security/test-package-directory-custody.py',),
    ('scripts/security/test-inventory-package-root.py',),
    ('scripts/test-sbom-source-commit-contract.py',),
    ('scripts/security/test_generate_binary_sbom.py',),
    ('scripts/test-project-license-packaging.py',),
)
SUITES += BATCH_SUITES


def suite_name(suite):
    if suite[0] != '-m':
        return Path(suite[0]).name
    return 'unittest-discover-guard' if suite[4] == QA else 'product-' + suite[6]


if len({suite_name(suite) for suite in SUITES}) != len(SUITES):
    raise RuntimeError('gate_suite_names_not_unique')
GATE_SCHEMA = 'aegis_r10_prevm_kit_gate_v1'
PROBE_SCHEMA = 'aegis_r10_guest_trusted_source_probe_v1'
KERNEL_PROBE_SCHEMA = 'aegis_r10_guest_kernel_probe_v1'
# (name, unittest argv, exact test count, bound seconds)
KERNEL_PROBE_SUITES = (
    ('scoped_nat_order', ('-m', 'unittest', 'discover', '-v', '-s', 'scripts/tests', '-p',
                          'test_device_guard_scoped_nat_order.py'), 5, 90),
    ('guard_renderer', ('-m', 'unittest', 'discover', '-v', '-s', 'scripts/tests', '-p',
                        'test_auto_guard_policy.py', '-k', 'GuardRendererContract'), 3, 60),
)
KERNEL_PROBE_FILES = ('scripts/aegis-device-egress-guard.sh',
                      'scripts/lib/aegis_auto_guard_policy.py',
                      'scripts/lib/aegis_auto_native_witness.py',
                      'scripts/tests/auto_guard_render_harness.py',
                      'scripts/tests/test_device_guard_scoped_nat_order.py',
                      'scripts/tests/test_auto_guard_policy.py')
KERNEL_PROBE_PARENT = Path('/var/tmp')
KERNEL_PROBE_WORK = re.compile(r'aegis-guest-kernel-probe-[0-9a-f]{8}-[0-9a-f]{16}')
# Autoload by the namespaced nft/veth regression only (the init namespace
# ruleset and hooks are proved unchanged separately); nothing may unload.
KERNEL_PROBE_MODULES = re.compile(
    r'(nf_[a-z0-9_]+|nft_[a-z0-9_]+|nf_tables|nfnetlink(_[a-z0-9_]+)?|veth|libcrc32c)')
KERNEL_PROBE_BINARIES = ('/usr/sbin/nft', '/usr/sbin/ip', '/usr/bin/nsenter',
                         '/usr/bin/unshare', '/usr/bin/python3', '/usr/bin/nice')
ELF_PROBE_SCHEMA = 'aegis_r10_guest_elf_probe_v1'
# Pure Linux unit tests (no filesystem writes, PID1, network or root) of the
# r16 #36 installer-hook recognizer and the typed BindRuntimeService refusal.
ELF_PROBE_TESTS = (
    'profile_auto_unit_policy::linux::tests::'
    'install_sh_guard_hook_compiles_at_each_installer_timeout',
    'profile_auto_unit_policy::linux::tests::'
    'install_sh_guard_hook_refuses_one_byte_and_cross_timeout_changes',
    'profile_auto_unit_policy::linux::tests::'
    'installer_guard_generations_are_exactly_the_shipped_install_sh_bytes',
    'profile_auto_unit_policy::linux::tests::compile_refusals_carry_closed_bind_runtime_codes',
    'profile_auto_unit_policy::linux::tests::'
    'fresh_full_tun_requires_separate_first_arm_entry_and_absent_dropins',
    'profile_auto_unit_policy::linux::tests::compiler_exact_source_templates_and_admitted_modes',
    'profile_auto_transaction::backend::worker_protocol_tests::'
    'bind_runtime_step_types_only_a_generic_refusal_with_a_closed_code',
    'profile_auto_transaction::backend::worker_protocol_tests::'
    'bind_runtime_step_keeps_every_classified_error_and_refuses_open_codes',
)
ELF_PROBE_FILES = ('install.sh', 'aegis-client/src/profile_auto_unit_policy.rs',
                   'aegis-client/src/profile_auto_backend.rs',
                   'aegis-client/src/profile_auto_unit_store.rs')
ELF_PROBE_BOUND = 120
ELF_PROBE_PARENT = Path('/var/tmp')
ELF_PROBE_WORK = re.compile(r'aegis-guest-elf-probe-[0-9a-f]{8}-[0-9a-f]{16}')
ELF_PROBE_BUILD = re.compile(r'/tmp/aegis-auto-[0-9]{1,20}-[0-9]{1,5}-build')
ELF_PROBE_LIMIT = 512 << 20


HISTORICAL_R43_SOURCE_ERA = (('scripts/qa/auto-native/rebind-operator-r43.py', '3c7ce0eda4ae44ef9c7672188045fda623903bfb', '8efeb02679342452b7478e5eef85fe935d7afac3', 'f9b444fc0b2e54fce1d364c892b94875e58f588c', 'f505238d38b9e460925c2c9c7a85755ae3f710ec39eb0b43f557c4205a06a889', 11650), ('scripts/qa/auto-native/test-product-cardinality-r43.py', '41f5474fd983940737692b4d65b921822f844998', 'a76b0963bcde9c5eda20f06892619bc67dc0324d', '6f18ee9700c7ec83be6c5eff0de7b52135320f61', 'e59764f3face233e7b89c433366a5eb14e597d76bd4d6f8d6a339b62d982fb54', 5571))


def verify_historical_r43(record):
    rows = record.get('historical_r43_source_era')
    if type(rows) is not list or len(rows) != 2:
        raise RuntimeError('historical_r43_roster_refused')
    for item, expected in zip(rows, HISTORICAL_R43_SOURCE_ERA):
        path, commit, tree, oid, digest, length = expected
        if (type(item) is not dict or set(item) !=
                {'path','source_commit','source_tree','git_blob_oid','sha256','bytes','source_b64'}
                or tuple(item[k] for k in ('path','source_commit','source_tree','git_blob_oid','sha256','bytes')) != expected
                or type(item['source_b64']) is not str or len(item['source_b64']) > 32768):
            raise RuntimeError('historical_r43_metadata_refused')
        try:
            raw = base64.b64decode(item['source_b64'], validate=True)
        except (ValueError, base64.binascii.Error):
            raise RuntimeError('historical_r43_encoding_refused') from None
        if (len(raw) != length or hashlib.sha256(raw).hexdigest() != digest
                or hashlib.sha1(('blob %d\0' % length).encode() + raw).hexdigest() != oid):
            raise RuntimeError('historical_r43_blob_refused')
    return True

def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def token(error):
    return (str(error) if isinstance(error, RuntimeError)
            and re.fullmatch(r'[a-zA-Z0-9_]{1,80}', str(error)) else type(error).__name__)


def refuse(code):
    raise RuntimeError(code)


def regular_bytes(path, limit=64 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            refuse('regular_input_required')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            raw = stream.read(limit + 1)
        if len(raw) != info.st_size:
            refuse('input_changed_during_read')
        return raw
    finally:
        os.close(fd)


def data_free_kib():
    info = os.statvfs(DATA)
    return info.f_bavail * info.f_frsize // 1024


def put(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        json.dump(value, stream, sort_keys=True, indent=1)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(Path(path).parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def git_env(git, home, checkout=None):
    env = {'PATH': f'{git.parent}:/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': str(home),
           'LC_ALL': 'C', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
           'GIT_TERMINAL_PROMPT': '0', 'PYTHONDONTWRITEBYTECODE': '1'}
    if checkout is not None:   # exactly what guest_stage() exports before the lane
        env.update({'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'safe.directory',
                    'GIT_CONFIG_VALUE_0': str(checkout)})
    return env


def roster_digest(expected, members):
    roster = hashlib.sha256()
    for name in sorted(members):
        roster.update(name.encode() + b'\0' + oct(expected[name][0]).encode()
                      + b'\0' + hashlib.sha256(members[name]).digest())
    return roster.hexdigest()


def committed_members(root, head):
    """The checkout's own committed function, its two Git calls recorded."""
    control = runpy.run_path(str(root / CONTROLLER))
    pins = {name: sha(regular_bytes(root / name, 4 << 20)) for name in control['SOURCES']}
    function = control['committed_installer_members']
    module = function.__globals__['subprocess']
    real = module.run
    prefix = ['git', '--no-replace-objects', '-c', 'safe.directory=' + str(root)]
    calls = []

    def recorded(argv, *args, **kwargs):
        started = time.monotonic()
        done = real(argv, *args, **kwargs)
        calls.append({'prefix_exact': list(argv[:4]) == prefix,
                      'subcommand': str(argv[4]) if len(argv) > 4 else '',
                      'stdout_bytes': len(done.stdout), 'stderr_bytes': len(done.stderr),
                      'returncode': done.returncode,
                      'elapsed': round(time.monotonic() - started, 3)})
        return done
    module.run = recorded
    try:
        expected, dirs, members = function(head, pins)
    finally:
        module.run = real
    if ([call['subcommand'] for call in calls] != ['ls-tree', 'cat-file']
            or not all(call['prefix_exact'] and call['returncode'] == 0
                       and call['stderr_bytes'] == 0 for call in calls)):
        refuse('trusted_member_git_calls_refused')
    return control, pins, expected, dirs, members, calls


# ----------------------------------------------------------------- child --
def child(head, vm, sim, kit_home, only):
    """Runs with cwd = one prepared checkout and a hermetic environment."""
    root = Path.cwd().resolve()
    checks = {}
    result = {'checks': checks}
    state = {}

    def check(name, function):
        if only and name != only:
            return
        if name not in INDEPENDENT and 'members' not in state:
            checks[name] = {'status': 'refused', 'code': 'skipped_after_member_refusal'}
            return
        try:
            value = function()
            checks[name] = {'status': 'pass', **(value or {})}
        except Exception as error:
            checks[name] = {'status': 'refused', 'code': token(error)}

    def g2_members():
        control, pins, expected, dirs, members, calls = committed_members(root, head)
        state.update(control=control, pins=pins, expected=expected, dirs=dirs,
                     members=members)
        result['roster_sha256'] = roster_digest(expected, members)
        result['git_calls'] = calls
        return {'members': len(members), 'directories': len(dirs)}

    def loaded():
        if 'control' not in state:
            control = runpy.run_path(str(root / CONTROLLER))
            state.update(control=control, pins={
                name: sha(regular_bytes(root / name, 4 << 20)) for name in control['SOURCES']})
        return state['control'], state['pins']

    def g3_git_sweep():
        control, pins = loaded()
        git = ['git', '-c', 'safe.directory=' + str(root)]
        roots = tuple(control['SERVER_CLOSURE_ROOTS'])
        exact = tuple(control['SERVER_CLOSURE_FILES'])
        control['server_build_environment']({k: os.environ[k] for k in
                                             ('HOME', 'CARGO_HOME', 'RUSTUP_HOME') if k in os.environ})
        commands = [['rev-parse', 'HEAD'], ['status', '--porcelain'],
                    ['diff', '--quiet'], ['diff', '--cached', '--quiet'],
                     ['ls-files', '--stage', '-z', '--', *roots, *exact],
                    ['status', '--porcelain', '-z', '--untracked-files=all',
                      '--ignored=matching', '--', *roots, *exact],
                    ['show', '-s', '--format=%cI', 'HEAD']]
        commands += [['show', 'HEAD:' + name] for name in control['SOURCES']]
        commands += [['show', 'HEAD:' + name] for name in exact if name not in control['SOURCES']]
        for index, argv in enumerate(commands):
            done = subprocess.run([*git, *argv], stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=30, check=False)
            if done.returncode or done.stderr:
                refuse('git_sweep_refused_' + str(index))
            if argv[0] == 'rev-parse' and done.stdout.decode().strip() != head:
                refuse('git_sweep_head_changed')
            if argv == ['status', '--porcelain'] and done.stdout:
                refuse('git_sweep_checkout_dirty')
            if argv[:3] == ['status', '--porcelain', '-z'] and any(
                    entry not in {b'!! ' + item.encode() + b'/.DS_Store' for item in roots}
                    for entry in done.stdout.split(b'\0') if entry):
                refuse('git_sweep_server_inputs_changed')
            if (argv[0] == 'show' and argv[1].startswith('HEAD:')
                    and sha(done.stdout) != (pins[argv[1][5:]] if argv[1][5:] in pins
                                            else sha(regular_bytes(root / argv[1][5:], 4 << 20)))):
                refuse('git_sweep_committed_source_mismatch')
        # Informational only: whole-tree archive in this shape (never gating).
        probe = subprocess.run([*git, 'archive', '--format=tar', head, '--', 'install.sh'],
                               stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=60, check=False)
        result['info_archive_probe'] = {'returncode': probe.returncode,
                                        'stderr_lines': len(probe.stderr.splitlines())}
        return {'commands': len(commands)}

    def g4_materialize():
        expected, dirs, members = state['expected'], state['dirs'], state['members']
        folded = {}
        for name in members:
            if folded.setdefault(name.casefold(), name) != name:
                refuse('case_insensitive_member_collision')
        tree = sim / 'trusted-source'
        tree.mkdir(mode=0o700)
        for name, raw in members.items():
            path = tree / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as output:
                output.write(raw)
            os.chmod(path, expected[name][0])
        files, folders = set(), set()
        for path in tree.rglob('*'):
            relative = str(path.relative_to(tree))
            (folders if path.is_dir() and not path.is_symlink() else files).add(relative)
        if files != set(members) or folders != dirs:
            refuse('materialized_roster_changed')
        for name, raw in members.items():
            info = (tree / name).lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != expected[name][0]
                    or regular_bytes(tree / name, 16 << 20) != raw):
                refuse('materialized_member_changed')
        return {'files': len(files)}

    def g5_installer_closure():
        members, sources = state['members'], state['control']['SOURCES']
        text = members['install.sh'].decode('utf-8')
        literal = set(re.findall(r'\$\{?ROOT\}?/([A-Za-z0-9_./-]+)', text))
        closure = sorted({'install.sh'} | {name for name in literal if name in members
                                           and name.endswith('.sh')}
                         | {name for name in sources if name.endswith('.sh')})
        shells = sorted(name for name in members if name.endswith('.sh'))
        outside = 0
        for name in shells:
            done = subprocess.run([str(BASH), '-n', str(root / name)], stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=30, check=False)
            if done.returncode or done.stderr:
                if name in closure:
                    refuse('installer_closure_shell_syntax_refused')
                outside += 1
        unresolved = sorted(path for path in literal
                            if path.rstrip('/') not in members
                            and path.rstrip('/') not in state['dirs']
                            and not RELEASE_ONLY.fullmatch(path))
        if unresolved:
            refuse('installer_literal_outside_trusted_roster')
        for flag in STAGE_ARM_FLAGS:
            if not re.search(r'(^|[\s|(])' + re.escape(flag) + r'\)', text, re.M):
                refuse('installer_stage_arm_flag_unparsed')
        return {'closure_shell_files': len(closure), 'literal_paths': len(literal),
                'info_trusted_shell_syntax_failures_outside_closure': outside}

    def g6_stage_arm_bindings():
        pins, sources = state['pins'], state['control']['SOURCES']
        issuer = QA + 'create-fulltun-v2-inputs.sh'
        selection = json.loads(regular_bytes(root / SELECTION))
        if (issuer not in sources or issuer not in state['members']
                or selection['source_pins'].get(issuer) != pins[issuer]
                or sha(state['members'][issuer]) != pins[issuer]):
            refuse('stage_arm_issuer_binding_refused')
        if set(sources) - set(state['members']):
            refuse('stage_arm_source_outside_trusted_roster')
        return {}

    def g7_guest_python_grammar():
        names = sorted(name for name in state['members'] if name.endswith('.py'))
        for name in names:
            raw = state['members'][name]
            try:
                ast.parse(raw, filename=name, feature_version=(3, 12))
                compile(raw, name, 'exec', dont_inherit=True)
            except SyntaxError:
                refuse('guest_python312_grammar_refused')
        return {'python_files': len(names)}

    def g8_pins_and_custody():
        control, _pins = loaded()
        custody = json.loads(regular_bytes(root / (QA + 'recipe-source-custody-r10.json')))
        if (custody.get('schema') != 1 or custody.get('dispatch_admitted') is not False
                or custody.get('accepted_native_evidence', 'missing') is not None):
            refuse('false_null_preadmission_custody_required')
        verify_historical_r43(custody)
        if not R37_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']):
            refuse('r37_recipe_custody_incomplete')
        if not R38_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']):
            refuse('r38_recipe_custody_incomplete')
        if not R39_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']):
            refuse('r39_recipe_custody_incomplete')
        if not R40_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']):
            refuse('r40_recipe_custody_incomplete')
        if not R41_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']):
            refuse('r41_recipe_custody_incomplete')
        if not R42_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']):
            refuse('r42_recipe_custody_incomplete')
        if not R43_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']):
            refuse('r43_recipe_custody_incomplete')
        if not R44_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']):
            refuse('r44_recipe_custody_incomplete')
        if not BATCH_FROZEN_RECIPES<=set(custody['frozen_recipe_sha256']):
            refuse('batch_recipe_custody_incomplete')
        for name, expected in custody['frozen_recipe_sha256'].items():
            if (root / name).is_symlink() or sha(regular_bytes(root / name)) != expected:
                refuse('frozen_recipe_source_changed')
        raw = regular_bytes(root / SELECTION)
        selection = json.loads(raw)
        if (sha(raw) != control['SELECTION_SHA256']
                or sha(regular_bytes(root / (QA + 'cohort-source-binding-r10.json')))
                != selection['cohort_receipt_sha256']
                or len(selection['source_pins']) != 233 or len(selection['tests']) != 39
                or len(set(selection['tests'])) != 39 or len(selection['include_ignored']) != 4):
            refuse('selection_binding_refused')
        for name, expected in selection['source_pins'].items():
            if sha(regular_bytes(root / name, 8 << 20)) != expected:
                refuse('product_source_pin_changed')
        done = subprocess.run([str(PYTHON), '-I', '-B', QA + 'renew-pins-r10.py', '--check'],
                              stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=300, check=False)
        if done.returncode:
            refuse('renew_pins_check_refused')
        return {}

    def g9_identity():
        control, _pins = loaded()
        preadmission = runpy.run_path(str(root / (QA + 'run-local-preadmission-r10.py')))
        number = re.fullmatch(r'aegis-b02-native39-[0-9]{8}-r([0-9]{1,3})', vm)
        if number is None or preadmission['EXACT_VM'] != vm:
            refuse('preadmission_vm_identity_refused')
        if preadmission['EXACT_IMAGE'] != control['LOCAL_ARM64_IMAGE_SHA256']:
            refuse('image_identity_refused')
        for name in (QA + 'run-local-preadmission-r10.py', CONTROLLER):
            text = regular_bytes(root / name).decode()
            labels = set(re.findall(r'dev\\?\.aegis\\?\.qa\\?\.r([0-9]{1,3})\\?\.', text))
            if set(VM_LITERAL.findall(text)) != {vm} or labels != {number.group(1)}:
                refuse('stale_vm_identity_literal')
        label = "'dev.aegis.qa.r" + number.group(1) + ".'"
        if label not in regular_bytes(root / (QA + 'run-local-preadmission-r10.py')).decode():
            refuse('stop_label_identity_refused')
        return {}

    def g10_bounds():
        calls = result.get('git_calls', [])
        largest = max(len(raw) for raw in state['members'].values())
        if (len(calls) != 2 or calls[0]['stdout_bytes'] > (1 << 20) // 2
                or calls[1]['stdout_bytes'] > (64 << 20) // 2 or largest > (16 << 20) // 2
                or calls[0]['elapsed'] > 30 / 4 or calls[1]['elapsed'] > 60 / 4):
            refuse('stage_arm_source_bounds_margin_refused')
        return {'largest_member_bytes': largest}

    def g11_kit_coverage():
        if kit_home is None:
            refuse('kit_home_required')
        manifest = json.loads(regular_bytes(kit_home / 'source-manifest-r10.json'))
        allow = json.loads(regular_bytes(kit_home / 'object-allowlist-r10.json'))
        files = {item['path']: item['sha256'] for item in manifest['files']}
        if any(part in ('artifacts', 'target') or part.startswith('.scratch-')
               for name in files for part in name.split('/')):
            refuse('kit_manifest_excluded_member')
        if ({oid for _mode, oid in state['expected'].values()}
                - set(allow['allowed_blob_oids'])):
            refuse('kit_allowlist_misses_trusted_blob')
        if any(files.get(name) != pin for name, pin in state['pins'].items()):
            refuse('kit_manifest_misses_pinned_source')
        if files.get(GATE) != sha(regular_bytes(root / GATE)):
            refuse('kit_manifest_misses_gate')
        return {'manifest_files': len(files)}

    for name, function in zip(CHECKS, (g2_members, g3_git_sweep, g4_materialize,
                                       g5_installer_closure, g6_stage_arm_bindings,
                                       g7_guest_python_grammar, g8_pins_and_custody,
                                       g9_identity, g10_bounds, g11_kit_coverage)):
        check(name, function)
    print(json.dumps(result, sort_keys=True))


# ----------------------------------------------------------- guest probe --
def guest_probe(head, expect_roster):
    """Non-mutating guest readiness check; exit 0 only on the gate roster."""
    root = Path.cwd().resolve()
    record = {'schema': PROBE_SCHEMA, 'head': head, 'uid': os.geteuid(),
              'status': 'refused', 'release_acceptance': False}
    try:
        current = subprocess.run(['git', '-c', 'safe.directory=' + str(root),
                                  'rev-parse', 'HEAD'], stdin=subprocess.DEVNULL,
                                 capture_output=True, timeout=30, check=False)
        if current.returncode or current.stderr or current.stdout.decode().strip() != head:
            refuse('guest_probe_head_refused')
        version = subprocess.run(['git', '--version'], stdin=subprocess.DEVNULL,
                                 capture_output=True, timeout=30, check=False)
        record['git_version'] = version.stdout.decode('ascii', 'replace').strip()[:80]
        _control, _pins, expected, dirs, members, calls = committed_members(root, head)
        record.update(git_calls=calls, members=len(members), directories=len(dirs),
                      roster_sha256=roster_digest(expected, members))
        if record['roster_sha256'] != expect_roster:
            refuse('guest_probe_roster_mismatch')
        record['status'] = 'pass'
    except Exception as error:
        record['code'] = token(error)
    print(json.dumps(record, sort_keys=True))
    sys.stdout.flush()
    return record['status'] == 'pass'


# ---------------------------------------------------- guest kernel probe --
def bounded_output(argv, timeout=30, limit=4 << 20, env=None):
    done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=timeout, check=False, env=env)
    if done.returncode or done.stderr or len(done.stdout) > limit:
        refuse('kernel_probe_readback_refused')
    return done.stdout


def kernel_state(root, head):
    """Init-namespace state that the namespaced suites must leave unchanged."""
    git_env = dict(os.environ, GIT_OPTIONAL_LOCKS='0', LC_ALL='C')
    git = ['git', '-c', 'safe.directory=' + str(root)]
    current = bounded_output([*git, 'rev-parse', 'HEAD'], env=git_env).decode().strip()
    status = bounded_output([*git, 'status', '--porcelain'], env=git_env)
    netns = os.stat('/proc/self/ns/net').st_ino
    if current != head or status or netns != os.stat('/proc/1/ns/net').st_ino:
        refuse('kernel_probe_clean_init_checkout_required')
    named = bounded_output(['/usr/sbin/ip', 'netns', 'list'])
    modules = sorted({line.split()[0] for line in
                      Path('/proc/modules').read_text(encoding='ascii').splitlines() if line})
    return {'head': current, 'init_netns_inode': netns,
            'ruleset_sha256': sha(bounded_output(['/usr/sbin/nft', '--json', 'list', 'ruleset'])),
            'hooks_sha256': sha(bounded_output(['/usr/sbin/nft', 'list', 'hooks'])),
            'named_netns': len(named.split()), 'modules': modules}


def kernel_suite(root, work, name, argv, expected, bound):
    log = work / (name + '.log')
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/root',
           'TMPDIR': str(work / 'tmp'), 'PYTHONDONTWRITEBYTECODE': '1'}
    started = time.monotonic()
    with log.open('xb') as stream:
        child = subprocess.Popen(['/usr/bin/nice', '-n', '10', '/usr/bin/python3', '-I', '-B',
                                  *argv], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                 stdout=stream, stderr=subprocess.STDOUT,
                                 start_new_session=True)
        code = None
        try:
            while os.waitid(os.P_PID, child.pid,
                            os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                if time.monotonic() - started >= bound:
                    code = 'timeout'
                    break
                time.sleep(0.05)
        finally:
            # The leader is still unreaped, so its group cannot be reused:
            # close the whole session, the suite's netns holders included.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            returncode = child.wait(timeout=10)
        code = returncode if code is None else code
        stream.flush()
        os.fsync(stream.fileno())
    raw = regular_bytes(log, 16 << 20)
    item = suite_verdict(raw.decode('utf-8', 'replace'), code, expected)
    item.update(elapsed=round(time.monotonic() - started, 1), log_sha256=sha(raw))
    return item


def suite_verdict(text, code, expected):
    """Exact nonzero count, plain OK (no skip, no expected failure), one run."""
    ran = re.findall(r'^Ran ([0-9]+) tests? in ', text, re.M)
    summary = re.findall(r'^(OK|FAILED)( \([^)]*\))?$', text, re.M)
    item = {'returncode': code, 'ran': int(ran[-1]) if ran else None,
            'summary': ''.join(summary[-1]) if summary else None, 'expected': expected}
    item['status'] = ('pass' if code == 0 and expected > 0 and item['ran'] == expected
                      and len(ran) == 1
                      and len(summary) == 1 and item['summary'] == 'OK' else 'refused')
    return item


def guest_kernel_probe(head, work):
    """Root guest kernel readiness check; exit 0 only when every rule holds."""
    root = Path.cwd().resolve()
    record = {'schema': KERNEL_PROBE_SCHEMA, 'head': head, 'uid': os.geteuid(),
              'status': 'refused', 'release_acceptance': False}
    try:
        work = Path(work)
        if not sys.platform.startswith('linux') or os.geteuid() != 0:
            refuse('root_linux_guest_required')
        if (work.parent != KERNEL_PROBE_PARENT or not KERNEL_PROBE_WORK.fullmatch(work.name)
                or not work.name.startswith('aegis-guest-kernel-probe-' + head[:8] + '-')
                or work.exists() or work.is_symlink()):
            refuse('unique_kernel_probe_work_required')
        if not all(Path(binary).is_file() for binary in KERNEL_PROBE_BINARIES):
            refuse('kernel_probe_tool_missing')
        before = kernel_state(root, head)
        if before['named_netns']:
            refuse('kernel_probe_named_netns_present')
        work.mkdir(mode=0o700)
        (work / 'tmp').mkdir(mode=0o700)
        record['work'] = str(work)
        record['sources'] = {name: sha(regular_bytes(root / name)) for name in KERNEL_PROBE_FILES}
        record['suites'] = {name: kernel_suite(root, work, name, argv, expected, bound)
                            for name, argv, expected, bound in KERNEL_PROBE_SUITES}
        after = kernel_state(root, head)
        added = sorted(set(after['modules']) - set(before['modules']))
        record.update(
            before={key: value for key, value in before.items() if key != 'modules'},
            after={key: value for key, value in after.items() if key != 'modules'},
            modules_before=len(before['modules']), modules_after=len(after['modules']),
            modules_added=added,
            modules_removed=sorted(set(before['modules']) - set(after['modules'])))
        if any(item['status'] != 'pass' for item in record['suites'].values()):
            refuse('kernel_probe_suite_refused')
        if (record['before'] != record['after'] or after['named_netns']
                or record['modules_removed']
                or not all(KERNEL_PROBE_MODULES.fullmatch(name) for name in added)):
            refuse('kernel_probe_left_guest_changed')
        record['status'] = 'pass'
    except Exception as error:
        record['code'] = token(error)
    print(json.dumps(record, sort_keys=True))
    sys.stdout.flush()
    return record['status'] == 'pass'


# ------------------------------------------------------- guest ELF probe --
def owned_regular(path, limit):
    """(bytes, fstat) of a single-link regular file the caller owns, not
    group or world writable; never follows a symlink."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit
                or info.st_uid != os.geteuid() or info.st_mode & 0o022):
            refuse('elf_probe_input_refused')
        digest = hashlib.sha256()
        size = 0
        head = b''
        while True:
            block = os.read(fd, 1 << 20)
            if not block:
                break
            if not head:
                head = block[:4]
            size += len(block)
            digest.update(block)
        if size != info.st_size:
            refuse('elf_probe_input_changed_during_read')
        return digest.hexdigest(), head, info
    finally:
        os.close(fd)


def elf_state(root, head, build):
    """The admitted test ELF and the clean checkout it was built from."""
    git_env = dict(os.environ, GIT_OPTIONAL_LOCKS='0', LC_ALL='C')
    git = ['git', '-c', 'safe.directory=' + str(root)]
    current = bounded_output([*git, 'rev-parse', 'HEAD'], env=git_env).decode().strip()
    status = bounded_output([*git, 'status', '--porcelain'], env=git_env)
    if current != head or status:
        refuse('elf_probe_clean_checkout_required')
    info = build.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        refuse('elf_probe_build_directory_refused')
    record_sha, _head, _info = owned_regular(build / 'build-record.json', 65536)
    record = json.loads(regular_bytes(build / 'build-record.json', 65536))
    admission_sha, _head, _info = owned_regular(build / 'compiled-test-elf-admission.json', 4096)
    admission = json.loads(regular_bytes(build / 'compiled-test-elf-admission.json', 4096))
    target = record.get('native_target')
    binary = Path(str(record.get('binary', '')))
    if (record.get('schema') != 1 or record.get('head') != head
            or target not in ('aarch64-unknown-linux-gnu', 'x86_64-unknown-linux-gnu')
            or record.get('test_build_command') != [
                'cargo', 'test', '--locked', '-p', 'aegis-client', '--bin', 'aegis-client',
                '--all-features', '--target', target, '--no-run', '--message-format=json']
            or not binary.is_absolute() or '..' in binary.parts
            or not binary.is_relative_to(build / 'cargo-target')
            or not re.fullmatch(r'[0-9a-f]{64}', str(record.get('binary_sha256', '')))):
        refuse('elf_probe_build_record_refused')
    binary_sha, magic, binary_info = owned_regular(binary, ELF_PROBE_LIMIT)
    if (binary_sha != record['binary_sha256'] or magic != b'\x7fELF'
            or not binary_info.st_mode & stat.S_IXUSR
            or admission != {'schema': 1, 'descriptor_fstat_observed': True,
                             'is_regular': True, 'size_bytes': binary_info.st_size,
                             'link_count': 1, 'limit_bytes': ELF_PROBE_LIMIT,
                             'regular_gate_would_admit': True}):
        refuse('elf_probe_admitted_elf_required')
    return {'head': current, 'build_record_sha256': record_sha,
            'admission_sha256': admission_sha, 'binary_sha256': binary_sha,
            'binary_bytes': binary_info.st_size, 'binary_inode': binary_info.st_ino}, binary


def elf_verdict(text, code, names):
    """Every pinned test ran once and passed; nothing else ran or was ignored."""
    running = re.findall(r'^running ([0-9]+) tests?$', text, re.M)
    ran = re.findall(r'^test (\S+) \.\.\. (\S+)$', text, re.M)
    results = re.findall(r'^test result: (\S+)\. ([0-9]+) passed; ([0-9]+) failed; '
                         r'([0-9]+) ignored; ([0-9]+) measured; ([0-9]+) filtered out; '
                         r'finished in [0-9.]+s$', text, re.M)
    item = {'returncode': code, 'running': [int(n) for n in running],
            'passed': int(results[0][1]) if len(results) == 1 else None,
            'filtered_out': int(results[0][5]) if len(results) == 1 else None,
            'expected': len(names)}
    item['status'] = ('pass' if code == 0 and names and len(set(names)) == len(names)
                      and item['running'] == [len(names)]
                      and sorted(ran) == sorted((name, 'ok') for name in names)
                      and len(results) == 1
                      and results[0][:5] == ('ok', str(len(names)), '0', '0', '0')
                      else 'refused')
    return item


def elf_tests(binary, work, names, bound):
    log = work / 'elf-tests.log'
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(work),
           'TMPDIR': str(work / 'tmp'), 'RUST_BACKTRACE': '0'}
    started = time.monotonic()
    with log.open('xb') as stream:
        child = subprocess.Popen(['/usr/bin/nice', '-n', '10', str(binary), '--exact',
                                  '--test-threads=1', *names], cwd=work, env=env,
                                 stdin=subprocess.DEVNULL, stdout=stream,
                                 stderr=subprocess.STDOUT, start_new_session=True)
        code = None
        try:
            while os.waitid(os.P_PID, child.pid,
                            os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                if time.monotonic() - started >= bound:
                    code = 'timeout'
                    break
                time.sleep(0.05)
        finally:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            returncode = child.wait(timeout=10)
        code = returncode if code is None else code
        stream.flush()
        os.fsync(stream.fileno())
    raw = regular_bytes(log, 16 << 20)
    item = elf_verdict(raw.decode('utf-8', 'replace'), code, list(names))
    item.update(elapsed=round(time.monotonic() - started, 1), log_sha256=sha(raw))
    return item


def guest_elf_probe(head, build, work):
    """Build-user guest ELF check; exit 0 only when every pinned test passed."""
    root = Path.cwd().resolve()
    record = {'schema': ELF_PROBE_SCHEMA, 'head': head, 'uid': os.geteuid(),
              'status': 'refused', 'release_acceptance': False}
    try:
        work, build = Path(work), Path(build)
        if not sys.platform.startswith('linux') or os.geteuid() == 0:
            refuse('unprivileged_linux_build_user_required')
        if not ELF_PROBE_BUILD.fullmatch(str(build)):
            refuse('elf_probe_build_directory_refused')
        if (work.parent != ELF_PROBE_PARENT or not ELF_PROBE_WORK.fullmatch(work.name)
                or not work.name.startswith('aegis-guest-elf-probe-' + head[:8] + '-')
                or work.exists() or work.is_symlink()):
            refuse('unique_elf_probe_work_required')
        before, binary = elf_state(root, head, build)
        record.update(build=str(build), tests=list(ELF_PROBE_TESTS),
                      sources={name: sha(regular_bytes(root / name, 8 << 20))
                               for name in ELF_PROBE_FILES})
        work.mkdir(mode=0o700)
        (work / 'tmp').mkdir(mode=0o700)
        record['work'] = str(work)
        record['result'] = elf_tests(binary, work, ELF_PROBE_TESTS, ELF_PROBE_BOUND)
        after, _binary = elf_state(root, head, build)
        record.update(before=before, after=after)
        if record['result']['status'] != 'pass':
            refuse('elf_probe_tests_refused')
        if before != after:
            refuse('elf_probe_left_build_changed')
        record['status'] = 'pass'
    except Exception as error:
        record['code'] = token(error)
    print(json.dumps(record, sort_keys=True))
    sys.stdout.flush()
    return record['status'] == 'pass'


# ---------------------------------------------------------------- parent --
def private_new_directory(path, allow_tmp_parent):
    path = Path(path)
    parent = path.parent
    if (not path.is_absolute() or path.exists() or path.is_symlink()
            or parent.is_symlink() or not parent.is_dir()):
        refuse('unique_private_output_required')
    info = parent.stat()
    sticky_tmp = allow_tmp_parent and parent == Path('/private/tmp')
    if not sticky_tmp and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        refuse('unique_private_output_required')
    return path


def verify_kit(kit, head, vm):
    receipts = sorted(kit.glob('kit-receipt-r*.json'))
    if len(receipts) != 1:
        refuse('one_kit_receipt_required')
    raw = regular_bytes(receipts[0])
    receipt = json.loads(raw)
    if receipt.get('head') != head or receipt.get('accepted_native_evidence', 'x') is not None:
        refuse('kit_head_refused')
    for name, item in receipt['files'].items():
        if '/' in name:
            refuse('kit_file_changed')
        data = regular_bytes(kit / name, 256 << 20)
        if len(data) != item['bytes'] or sha(data) != item['sha256']:
            refuse('kit_file_changed')
    for name in KIT_FILES + ('prepare-guest-r10.py', 'transfer-guest-r10.py'):
        if name not in receipt['files']:
            refuse('kit_file_missing')
    for name in ('source-manifest-r10.json', 'object-allowlist-r10.json'):
        if json.loads(regular_bytes(kit / name)).get('head') != head:
            refuse('kit_manifest_head_refused')
    prepare = regular_bytes(kit / 'prepare-guest-r10.py').decode()
    transfer = regular_bytes(kit / 'transfer-guest-r10.py').decode()
    if (re.findall(r"SHA='([0-9a-f]{40})'", prepare) != [head]
            or set(VM_LITERAL.findall(transfer)) != {vm}):
        refuse('kit_identity_refused')
    return receipts[0].name, sha(raw)


def admission_failures(record, gits):
    failures = sorted(
        [label + ':' + name + ':' + item.get('code', '')
         for label, shape in record['shapes'].items()
         for name, item in shape.get('checks', {}).items() if item['status'] != 'pass']
        + [label + ':' + shape['code'] for label, shape in record['shapes'].items()
           if shape.get('status') == 'refused']
        + [label + ':incomplete_checks' for label, shape in record['shapes'].items()
           if label != 'canonical-control' and set(shape.get('checks', {})) != set(CHECKS)]
        + ['suite:' + name for name, item in record['suites'].items() if item['returncode']])
    shapes = [shape for label, shape in record['shapes'].items() if label != 'canonical-control']
    if len(shapes) != gits or not all(shape.get('roster_sha256') for shape in shapes):
        failures.append('shape_coverage_incomplete')
    if len(record['suites']) != len(SUITES):
        failures.append('suite_coverage_incomplete')
    if ({era: view.get('suite_count') for era, view in
            record.get('historical_source_views', {}).items()} !=
            {'R42': 6, 'R43': 1} or
            {name for name, item in record['suites'].items()
             if item.get('source_era') == 'R42-frozen'} !=
            HISTORICAL_NAMES - {'test-product-cardinality-r43.py'} or
            {name for name, item in record['suites'].items()
             if item.get('source_era') == 'R43-frozen'} !=
            {'test-product-cardinality-r43.py'}):
        failures.append('historical_source_view_coverage_incomplete')
    if not record.get('roster_identical_to_canonical'):
        failures.append('roster_not_identical')
    if record.get('data_free_kib_after', 0) < FLOOR_KIB:
        failures.append('data_floor_breached')
    return failures


def run_child(gate, checkout, head, git, home, sim, vm, log, kit_home=None, only=None):
    env = git_env(git, home, checkout)
    sim.mkdir(mode=0o700)
    argv = [str(PYTHON), '-I', '-B', str(gate), 'child', '--head', head, '--vm', vm,
            '--sim', str(sim)]
    if kit_home is not None:
        argv += ['--kit-home', str(kit_home)]
    if only:
        argv += ['--only', only]
    with log.open('xb') as err:
        done = subprocess.run(argv, cwd=checkout, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=err, timeout=900, check=False)
    if done.returncode:
        return {'status': 'refused', 'code': 'gate_child_failed'}
    return json.loads(done.stdout)


def gate(args):
    os.umask(0o077)
    gate_path = Path(__file__).resolve()
    if (sys.platform != 'darwin' or os.geteuid() == 0 or gate_path != REPO / GATE
            or not re.fullmatch(r'aegis-b02-native39-[0-9]{8}-r[0-9]{1,3}', args.vm or '')):
        refuse('unprivileged_darwin_canonical_gate_required')
    out = private_new_directory(args.out, False)
    work = private_new_directory(args.work, True)
    kit = Path(args.kit).resolve(strict=True)
    if data_free_kib() < START_KIB:
        refuse('data_reserve_below_gate_start')
    head = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=REPO, capture_output=True,
                          check=True, timeout=15).stdout.decode().strip()
    dirty = subprocess.run(['git', 'status', '--porcelain'], cwd=REPO, capture_output=True,
                           check=True, timeout=60).stdout
    committed_gate = subprocess.run(['git', 'show', 'HEAD:' + GATE], cwd=REPO,
                                    capture_output=True, check=True, timeout=15).stdout
    gate_raw = regular_bytes(gate_path)
    if head != args.head or dirty or committed_gate != gate_raw:
        refuse('clean_exact_canonical_head_required')
    receipt_name, kit_receipt_sha = verify_kit(kit, head, args.vm)
    out.mkdir(mode=0o700)
    work.mkdir(mode=0o700)
    fakehome = work / 'fakehome'
    fakehome.mkdir(mode=0o700)
    helpers = work / 'helpers'
    helpers.mkdir(mode=0o700)
    shutil.copyfile(kit / 'prepare-guest-r10.py', helpers / 'prepare-guest-r10.py')
    record = {'schema': GATE_SCHEMA, 'head': head, 'vm': args.vm, 'kit': str(kit),
              'kit_receipt': receipt_name, 'kit_receipt_sha256': kit_receipt_sha,
              'gate_sha256': sha(gate_raw), 'work': str(work), 'prototype': False,
              'created_epoch': int(time.time()), 'data_free_kib_before': data_free_kib(),
              'shapes': {}, 'suites': {}, 'release_acceptance': False}
    control_home = work / 'control'
    control_home.mkdir(mode=0o700)
    record['shapes']['canonical-control'] = run_child(
        gate_path, REPO, head, GITS[0], fakehome, control_home / 'sim', args.vm,
        out / 'canonical-control.stderr', only='G2_committed_members')
    first = None
    rosters = set()
    for git in GITS:
        version = subprocess.run([str(git), '--version'], capture_output=True, text=True,
                                 check=True, timeout=10).stdout.strip()
        label = re.sub(r'[^a-z0-9.]+', '-', version.lower()).strip('-')
        home = work / ('home-' + label)
        home.mkdir(mode=0o700)
        for name in KIT_FILES:
            shutil.copyfile(kit / name, home / name)
        with (out / (label + '.prepare.stdout')).open('xb') as stdout, \
                (out / (label + '.prepare.stderr')).open('xb') as stderr:
            prepared = subprocess.run([str(PYTHON), '-I', '-B',
                                       str(helpers / 'prepare-guest-r10.py'),
                                       '--home', str(home)], env=git_env(git, fakehome),
                                      stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                      timeout=600, check=False)
        try:
            ready = json.loads((out / (label + '.prepare.stdout')).read_text() or '{}')
        except ValueError:
            ready = {}
        shape = {'git_version': version, 'prepare_returncode': prepared.returncode,
                 'prepare_stderr_bytes': (out / (label + '.prepare.stderr')).stat().st_size,
                 'prepare_status': ready.get('status')}
        checkout = home / 'aegis'
        if (prepared.returncode or shape['prepare_stderr_bytes']
                or ready.get('status') != 'exact_filtered_source_ready'
                or ready.get('head') != head):
            shape.update(status='refused', code='kit_guest_shape_prepare_refused')
        elif sha(regular_bytes(checkout / GATE)) != record['gate_sha256']:
            shape.update(status='refused', code='kit_gate_copy_changed')
        else:
            shape.update(run_child(checkout / GATE, checkout, head, git, fakehome,
                                   work / ('sim-' + label), args.vm,
                                   out / (label + '.child.stderr'), kit_home=home))
            rosters.add(shape.get('roster_sha256'))
            first = first or (git, checkout)
        record['shapes'][label] = shape
    control_roster = record['shapes']['canonical-control'].get('roster_sha256')
    record['roster_identical_to_canonical'] = (rosters == {control_roster}
                                               and control_roster is not None)
    record['roster_sha256'] = control_roster if record['roster_identical_to_canonical'] else None
    if first is not None:
        git, checkout = first
        tests = out / 'suites'
        tests.mkdir(mode=0o700)
        historical_receipts = {}
        record['historical_source_views'] = {}
        for suite in SUITES:
            name = suite_name(suite)
            if name in HISTORICAL_NAMES:
                era = 'R43' if name == 'test-product-cardinality-r43.py' else 'R42'
                commit, tree, roster = ((HISTORICAL_R43_COMMIT, HISTORICAL_R43_TREE,
                                         HISTORICAL_R43_ROSTER_SHA) if era == 'R43' else
                                        (HISTORICAL_COMMIT, HISTORICAL_TREE,
                                         HISTORICAL_ROSTER_SHA))
                historical_out = out / ('historical-' + era.lower())
                historical_work = work / ('historical-' + era.lower())
                names = ({name} if era == 'R43' else HISTORICAL_NAMES -
                         {'test-product-cardinality-r43.py'})
                if era not in historical_receipts:
                    with (out / ('historical-runner-' + era.lower() + '.stderr')).open('xb') as stderr:
                        runner = subprocess.run(
                            [str(PYTHON), '-I', '-B', str(checkout / HISTORICAL_VIEW),
                             '--era', era,
                             '--repo', str(REPO), '--head', head,
                             '--out', str(historical_out), '--work', str(historical_work)],
                            cwd=checkout, env=git_env(git, fakehome), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=stderr, timeout=len(names) * 900 + 300,
                            check=False)
                    receipt_path = historical_out / 'historical-suites.json'
                    if runner.returncode == 0 and receipt_path.is_file():
                        historical_receipt = json.loads(regular_bytes(receipt_path))
                        if (historical_receipt.get('schema') !=
                                'aegis_r43_historical_cardinality_source_view_v1' or
                                historical_receipt.get('current_head') != head or
                                historical_receipt.get('source_commit') != commit or
                                historical_receipt.get('source_tree') != tree or
                                historical_receipt.get('source_roster_sha256') != roster or
                                historical_receipt.get('status') != 'pass' or
                                set(historical_receipt.get('suites', {})) != names):
                            refuse('historical_source_view_receipt_refused')
                    else:
                        refuse('historical_source_view_failed')
                    historical_receipts[era] = historical_receipt
                    record['historical_source_views'][era] = {
                        'source_commit': commit,
                        'receipt_sha256': sha(regular_bytes(receipt_path)),
                        'source_manifest_sha256': historical_receipt['source_manifest_sha256'],
                        'filtered_archive_sha256': historical_receipt['filtered_archive_sha256'],
                        'suite_count': len(names), 'source_era': era + '-frozen'}
                item = historical_receipts[era]['suites'][name]
                if (item.get('source_commit') != commit or
                        item.get('source_era') != era + '-frozen' or
                        item.get('returncode') != 0 or
                        item.get('log_sha256') != sha(regular_bytes(historical_out / (name + '.log')))):
                    refuse('historical_suite_result_refused')
                record['suites'][name] = item
                continue
            log = tests / (name + '.log')
            started = time.monotonic()
            with log.open('xb') as stream:
                done = subprocess.run(['/usr/bin/nice', '-n', '10', str(PYTHON), '-I', '-B',
                                       *suite], cwd=checkout,
                                      env=git_env(git, fakehome), stdin=subprocess.DEVNULL,
                                      stdout=stream, stderr=subprocess.STDOUT,
                                      timeout=900, check=False)
            record['suites'][name] = {'returncode': done.returncode,
                                      'elapsed': round(time.monotonic() - started, 1),
                                      'log_sha256': sha(log.read_bytes()),
                                      'source_era': 'current', 'source_commit': head}
    record['data_free_kib_after'] = data_free_kib()
    record['failures'] = admission_failures(record, len(GITS))
    record['vm_creation_admitted'] = not record['failures']
    record['status'] = 'pass' if record['vm_creation_admitted'] else 'refused'
    put(out / 'prevm-gate-receipt.json', record)
    print(json.dumps({'status': record['status'], 'failures': record['failures'][:40],
                      'roster_sha256': record['roster_sha256'],
                      'receipt': str(out / 'prevm-gate-receipt.json')}, sort_keys=True))
    return record['vm_creation_admitted']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('gate', 'child', 'guest-probe', 'guest-kernel-probe',
                                         'guest-elf-probe'))
    parser.add_argument('--head', required=True)
    parser.add_argument('--vm')
    parser.add_argument('--kit')
    parser.add_argument('--out')
    parser.add_argument('--work')
    parser.add_argument('--sim')
    parser.add_argument('--kit-home')
    parser.add_argument('--only', choices=CHECKS)
    parser.add_argument('--expect-roster')
    parser.add_argument('--build-directory')
    args = parser.parse_args()
    if not re.fullmatch(r'[0-9a-f]{40}', args.head):
        refuse('exact_head_required')
    if args.mode == 'child':
        if args.vm is None or args.sim is None:
            refuse('child_arguments_required')
        child(args.head, args.vm, Path(args.sim),
              Path(args.kit_home) if args.kit_home else None, args.only)
        return True
    if args.mode == 'guest-probe':
        if not re.fullmatch(r'[0-9a-f]{64}', args.expect_roster or ''):
            refuse('expected_roster_required')
        return guest_probe(args.head, args.expect_roster)
    if args.mode == 'guest-kernel-probe':
        if args.work is None:
            refuse('kernel_probe_work_required')
        return guest_kernel_probe(args.head, args.work)
    if args.mode == 'guest-elf-probe':
        if args.work is None or args.build_directory is None:
            refuse('elf_probe_arguments_required')
        return guest_elf_probe(args.head, args.build_directory, args.work)
    if None in (args.vm, args.kit, args.out, args.work):
        refuse('gate_arguments_required')
    return gate(args)


if __name__ == '__main__':
    try:
        admitted = main()
    except RuntimeError as error:
        print(json.dumps({'status': 'refused', 'code': token(error)}), file=sys.stderr)
        raise SystemExit(1)
    raise SystemExit(0 if admitted else 1)
