#!/usr/bin/env python3
"""Renew R10 source custody in dependency order; never admit native dispatch.

Run after the final source edits and before committing them together with the
resulting pins. This helper does not change the cohort roster, selectors, or
admission decision. The independent R10 validator remains the acceptance gate.
"""
import argparse
import base64
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import stat
import subprocess
import sys

QA = 'scripts/qa/auto-native/'
SEC = 'scripts/security/'
COMPOSITION = QA + 'source-composition-r10.json'
COHORT = QA + 'cohort-source-binding-r10.json'
SELECTION = SEC + 'installer-auto-native-selection-r10.json'
CONTROLLER = SEC + 'run-installer-auto-native-ci-r10.py'
LISTING = QA + 'compiled-list-controls-r10.py'
CUSTODY = QA + 'recipe-source-custody-r10.json'
WORKFLOW = '.github/workflows/installer-auto-native-qa.yml'
VALIDATOR = QA + 'validate-cohort-r10.py'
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
LINUX_FS_ADDED = frozenset({
    'aegis-boot-policy/src/linux_fs.rs',
    'aegis-boot-policy/src/linux_fs/tests.rs',
})
SNAPSHOT_EDITIONS_ADDED = frozenset({
    'aegis-boot-policy/src/debian13/data/editions/files.jsonl',
    'aegis-boot-policy/src/debian13/data/editions/header.json',
    'aegis-boot-policy/src/debian13/data/editions/modules.jsonl',
    'aegis-boot-policy/src/debian13/editions.rs',
    'aegis-boot-policy/src/debian13/tests/edition_tests.rs',
})
LIBC_EDITIONS_ADDED = frozenset({
    'aegis-boot-policy/src/debian13/data/libc_editions.json',
    'aegis-boot-policy/src/debian13/libc_editions.rs',
    'aegis-boot-policy/src/debian13/tests/libc_edition_tests.rs',
    'aegis-boot-policy/src/dracut_editions.json',
})
CLASSIC_EDITIONS_ADDED = frozenset({
    'aegis-boot-policy/src/classic_editions.rs',
    'scripts/lib/aegis_initrd_classic_editions.json',
    'scripts/tests/test_initrd_classic_editions.py',
})
CLOUD_INERT_ADDED = frozenset({
    'scripts/tests/public_initrd_fixtures.py',
    'aegis-boot-policy/src/cloud_inert/owned_boot.rs',
    'scripts/tests/test_initrd_classic_predecessor.py',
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
})

TERMINAL_ADDED = frozenset({
    'scripts/lib/aegis_auto_boot_transition.py',
    'scripts/lib/aegis_auto_terminal_boot_store.py',
    'scripts/lib/aegis_auto_terminal_register.py',
    'scripts/lib/aegis_auto_terminal_witness.py',
    'packaging/systemd/aegis-auto-terminal-a@.service',
    'packaging/systemd/aegis-auto-terminal-b@.service',
    'packaging/systemd/aegis-auto-terminal-observer.service',
    'packaging/systemd/aegis-auto-terminal-transition.service',
    'packaging/systemd/system-shutdown/aegis-auto-terminal-hook',
})
A10_ADDED = frozenset({
    'scripts/lib/aegis_auto_uninstall_journal.py',
    'scripts/purge-installed-aegis.sh',
    'scripts/aegis-ubuntu-uninstall.sh',
    'scripts/build-split-deb-packages.sh',
    'scripts/build-package-root.sh',
    'scripts/build-release-bundle.sh',
    'tools/measure/src/release_artifacts.rs',
})
R22_REFRESH_ADDED = frozenset({
    'packaging/systemd/aegis-device-dhcp-refresh.service',
    'packaging/systemd/aegis-device-dhcp-refresh.timer',
})
R19_ADDED = frozenset({
    'aegis-client/src/profile_auto_stderr_drain.rs',
    'packaging/systemd/aegis-auto-clean-shutdown.service',
})
# Independently reviewed a4d recipe bodies. Updating any of these values is
# a recipe review, never an automatic source-pin renewal. The controller and
# listing templates normalize only the literal SHA slots updated below.
FROZEN_EXACT = {
    QA + 'inert-supervisor-exception-fixture.py': '6d79e66bf8f40c70177e00f5b40f5bcfa4be8e321833ab14275b46e8a6db5467',
    QA + 'original-r3-supervisor.py': 'd9affac68df4c6f005e6902c54e0a64754f02ab9eae54300102b3f686a3f2e49',
    QA + 'retain-failed-diagnostics.py': 'd59a33d41faa213d0632d948f4c09c8725976f617e60df52e75a65eb8f802ec8',
    QA + 'retain-success-summary-r10.py': '328ca671cb8c8290eb876779257c43927a963287e0192e71897ccd342921d820',
    QA + 'run-lane-r10.py': '761fed9066b1ccd67afc74f97eb4e2525a863c2f01bb3f09b508e326436ecf93',
    QA + 'test-local-target-tmpfs-r10.py': '485d1eb9ba4172c17254fd03a286d37dccc2d44fc89aa9acae91b1eff8b69108',
    QA + 'run-hosted-guest-r10.py': '681e12d9e9ed8233c751e26b005158a974cbf5b5080623d93a1cf7fbef49c58d',
    QA + 'cloud-init-marker-profile-r21.py': '677af08d382d037afc7e14ae87ea4f16b2dd491a1e61112c1f0358c9604c2a38',
    QA + 'cloud-init-marker-profile-r44.py': '672fc6f92cf9d53e92827f957832e86fec2bcb50671c6da2424fea506e126477',
    QA + 'cloud-init-marker-guest-r21.py': '9a1945613428d93f5a61821c4b5fcd4c170cf96d112bcde404f1d28facbfae31',
    QA + 'test-hosted-cloud-profile.py': '13ccabd78277bbb056c96319edde66ef6bde40dcab0b25c6ec8a2dc173646d7f',
    QA + 'run-local-preadmission-r10.py': 'a1f57d525ff54390e000638fb167574b27f02c50fe0cce8bfa4b556956bee4cb',
    QA + 'test-real-fd-admission.py': 'fcd04b0c374f88812be108bdaa1180d77de30e1ea8b7cf78f95d903005bff494',
    QA + 'test-hosted-offline-evidence-r10.py': '24460f442d46df63de3de17317826f32d32f8472227753b0710cf29d55b4808c',
    QA + 'test_local_preadmission_r10.py': 'fc99ab41a364c105ca5ef0f33684cdfd4cae8772d08d5cdc87d8b07174491290',
    QA + 'test-trusted-installer-source-r10.py': '23d5752e83280d1cdaaf5b85ac09ec6259911f0796c2b004e5617880365ed541',
    QA + 'test-safe-native-failure-location.py': 'f67db9b36ab3b9c7493e3f90f47fed7be383f1ae7bb2e2c71f06e736afec27df',
    VALIDATOR: '2456d7a54319e14f69cfe79120c5cd3ee627183c3350acb66343d6cdc2d26afb',
    QA + 'run-local-host-stage-r10.py': '1eb5592cfaf9f6c5b9ac0dc1b5047c62544a3bf010a45d57beeefcedd912c72b',
    QA + 'run-local-transport-r10.py': '80627c81677eb2389a0031c9ee4f0d90baedc9a6749311472d48904617e08567',
    QA + 'test_local_host_stage_r10.py': 'de3670a8083a4fc681a0c814a9a90a95e79ac377092da97088091988d02c4ba4',
    QA + 'test_local_transport_r10.py': 'de9d0704c4f1f25cb256b55d8b71a02f304d940ba465c166b6a274cd0cfd0c09',
    QA + 'run-kvm-preadmission-r10.py': 'ef4e3151cde00ffc05faca3d417fbddc51ccc7b0f9d01a918677eacd4de6a0d3',
    QA + 'test_kvm_preadmission_r10.py': '0fab5f6c1384a987b84854fa85d8e1525e2435e9e21dafbe2828f0f0af7ea84f',
    QA + 'initrd-normal-boot-guest-r37.py': '1c83bb8f4987d645c3874ec369f635fdb69b93e9f655950ecf6d3c767bfbab8c',
    QA + 'initrd-normal-boot-profile-r37.py': 'e15e161ae026f5284a5414796f38da475e67b7a9a5027fd5fec031bbb7a34802',
    QA + 'rebind-operator-r37.py': 'f5c9291d307b0f0501ac1b02d3e0a2e034e6acd7b0c38df1efa57df825ce98d0',
    QA + 'run-initrd-normal-boot-r37.py': '5e895f4ac23be721d4e8a2ece4d2f66a175bdaa4b215a3afb83039ab3f805831',
    QA + 'test-initrd-normal-boot-guest-r37.py': 'bb829b1fe1aaeb446cd0ece9cc657fef33da8b6ef3389be58ad4e66c3dda5c92',
    QA + 'test-initrd-normal-boot-profile-r37.py': '2fa856b39f735680f7cbbcda60fff2f97bd042a778e28572f06970671db48347',
    QA + 'test-product-cardinality-r37.py': '56d4b6ff85a108027768667f2099f237a4cafa866618c8d248bcb9ed5052cad4',
    QA + 'test-rebind-operator-r37.py': '3e79b5ab9a72f1b2a25d7e64c5ba4897e553fa4123756947771db251258169ee',
    QA + 'test-run-initrd-normal-boot-r37.py': '235509e4a364ef080cbfc092fe246838f1360b9851c44c0f5cbcb628e184c079',
    QA + 'initrd-normal-boot-guest-r38.py': '98e428e52d0f21aa8acd2b0cb08ce8b3493635443cb68a899be8edac5d67b193',
    QA + 'initrd-normal-boot-profile-r38.py': '3ab1b1751659661f288b38283d8a9d39d5fab44a8a6b4f9d8d93348b58f8d4fa',
    QA + 'prevm-kit-gate-r10.py': 'bdc73b0174642dc979c59b5967daacebd0632101b094d24a75a6fa19167e1ad1',
    QA + 'rebind-operator-r38.py': 'ab2eb0579a647ab73ef11fb0dffcdacc453590f1d1854a7ca3aa828df73030e3',
    QA + 'run-initrd-normal-boot-r38.py': 'f1f522052eb36ccf8c99e2f094d5859294d585c485537b1e0e379f1ddb40867a',
    QA + 'run-local-batch-observer.py': '014424732de8c1522c913d614fdc3d0573d70949bf791343ecd4809ce5170e54',
    QA + 'test-cloud-init-marker-profile-r21.py': '9d2eb27763e0c6148cce3e36cc99f3fe62e7335d7f6a2a8a2e7a759ee6f4204b',
    QA + 'test-cloud-init-marker-profile-r44.py': '617c5f99ec4dd4dd2ad3bfb9c051cffa290193792578f0444012558b8013065f',
    QA + 'test-initrd-normal-boot-guest-r38.py': 'c468ec6b5f421b251c7ce05d1a023f6b5e7a58d54af96df26686f1e85fae75ee',
    QA + 'test-initrd-normal-boot-profile-r38.py': '517a70776f71fb0a4fb1cc136a2eba5977d6db11d3a76eeeecf89809d7d0de98',
    QA + 'test-local-batch-observer.py': '462884591056e99b2191ad2a4c274f1d8fcc5276f2d8b09fb1974c78dd3a7151',
    QA + 'test-prevm-kit-gate-r10.py': '9ae61956045e18f556fb118cd583abf5ef19f8f10ea9a192d9d3c05ff5adb624',
    QA + 'test-product-cardinality-r38.py': 'c8308c87cb6b580d18e9ae89e4394b7064bf57896d71e4db973be76ba8e5f25f',
    QA + 'test-rebind-operator-r38.py': '6ea91faa7500c88672b9d9cc9f8b2f7d0042f36ad4b1dcbae42a6a66d9a38410',
    QA + 'test-run-initrd-normal-boot-r38.py': 'efc1dc8576d595e52f9a285e12c8e1ee2790691ab67f06fb58a9b592f47f239a',
    QA + 'initrd-normal-boot-guest-r39.py': 'cf278bad36933cfaec43f22c97e22ac3420aa5a42407df69c1895582542332ca',
    QA + 'initrd-normal-boot-profile-r39.py': 'bf704f5aa1c39e148a8feca54d5ef69948c2827ac3b3b81ee66e0eb5568e91ca',
    QA + 'rebind-operator-r39.py': '112c13c10dbf8bc0914f31f5ede36e99bae250a47e8f44de5eafd5f247040762',
    QA + 'run-initrd-normal-boot-r39.py': 'c851a21535e8d46e0e2b8f660e8f1cd8bed7ad160e6c5c73ed3433aa1628abd4',
    QA + 'test-initrd-normal-boot-guest-r39.py': '174de7aca83eb9107a7816ff403e238c8a75d4d740f57bc45720cc94b81e97b0',
    QA + 'test-initrd-normal-boot-profile-r39.py': 'dc8c899b5e827dda57ce31b4d5f46f777444cce973d98d00f0f6401cda563152',
    QA + 'test-product-cardinality-r39.py': 'd1703386cfa0803542a840966f38ba4726b6963d84b6189f4bf96ffb3ef4cd9e',
    QA + 'test-rebind-operator-r39.py': '75a9bea6d8282215b892839a14776e7d6d27068f76ed4a484adee7558585a767',
    QA + 'test-run-initrd-normal-boot-r39.py': '2fe390b19cb7aaa351b78db2d507476572267264860811773ed53cb5779f8288',
    QA + 'initrd-normal-boot-guest-r40.py': '3c5303890e2594f8e5757cb4a1b11d3a67a582c46f16b0e965eca91c04ffd15a',
    QA + 'initrd-normal-boot-profile-r40.py': '01f70990efc5671243157265f8436b6b4744ed69faab6c6f3a10842f40c78be2',
    QA + 'rebind-operator-r40.py': '2e2de2ff594ebb74eec1887dcd64cebc3aee151782db2f116e90111c14ccd2cd',
    QA + 'run-initrd-normal-boot-r40.py': '44eee8195ef054cefb60c65321e3eb6197d31664618acd361d15bc23b68943ee',
    QA + 'test-initrd-normal-boot-guest-r40.py': 'd3e4084f69cda1d2620e587f08ca59e798d9f0c9a05f6d765b3b4b2f2267e001',
    QA + 'test-initrd-normal-boot-profile-r40.py': 'b19edb7e297020831e96243285ab9a507f41c3445aca6baa499d760591ed451f',
    QA + 'test-product-cardinality-r40.py': '119b04a56a4b43b4a6eb398f5a0b2bdc46a308bd5129fa8df1b75189450d014a',
    QA + 'test-rebind-operator-r40.py': '1694af6fedfe8edb1fb79b28315fd9a78ad63024a3dab8d9e8cbfe1623efbfa1',
    QA + 'test-run-initrd-normal-boot-r40.py': '8e98e040a87077ff0066957e3a6e2c9ce2c00b49787e601882ace574eeef6bbc',
    QA + 'initrd-normal-boot-guest-r41.py': '812dc1086e8ca3832af0e0ae5bf6f0417c0fa961395b896cbee595143951d331',
    QA + 'initrd-normal-boot-profile-r41.py': 'fd68a5189640b4c2c6effc372680adf143cc0e991937d118732ba5aa892a0922',
    QA + 'rebind-operator-r41.py': '8b7bcf3a44664cd8eb30216df73d15b01bc05663162e5b0fb54f61911d21beeb',
    QA + 'run-initrd-normal-boot-r41.py': '3a38eb4f0362afc61a2e91e3175f682f188c33d15b061f66cebae20553c51e22',
    QA + 'test-initrd-normal-boot-guest-r41.py': 'ac32737e3c1060bc263b69b9b0e47a4092f9922adddc7528b204f2af94d55f6b',
    QA + 'test-initrd-normal-boot-profile-r41.py': '433e8370f9a2190fc41153efce1bba18128170949673474b97f59b22652f8901',
    QA + 'test-native-bootstrap-helpers.py': 'f6cb0e53e9c4409959eec41ef8c30c59a4f23b0691b0acf46a86df52c5ca171d',
    QA + 'test-product-cardinality-r41.py': '25bb56340d65c1b0de344c86d627ed49ce04fefaf2e0a82a3f21730f6c065f7c',
    QA + 'test-rebind-operator-r41.py': 'd12770e57b8481eb09c25d47ee763513791d4aaebbd15c7bcb3fc5ad858ad7a4',
    QA + 'test-run-initrd-normal-boot-r41.py': '982104d7aefe766cfed08841eec59ee1f704b5e5d58ce13bf3715237697d5f65',
    QA + 'initrd-normal-boot-guest-r42.py': 'a69195b0ae49ff28d0f0241c4be72f5c5f44ef2ed8d254b3558b2c4935f98c17',
    QA + 'initrd-normal-boot-profile-r42.py': 'eb03bb545e1b981d8ba5056af79f6e976d6dd9fb3b5175011c7764903a7f90e9',
    QA + 'rebind-operator-r42.py': '6d8edb4d148f36b00d596a428345d487b787157886138a0ae9e9070b0f94fcd5',
    QA + 'run-initrd-normal-boot-r42.py': 'dd3704b2e42d88a955377087d003ccc8c060275f18e1f0741d465d4126ce3ca9',
    QA + 'test-initrd-normal-boot-guest-r42.py': 'b152117f9c85d1df847ad1cf0bfbed8b1dcec0d767177f9a2cdc9bfb3db6125d',
    QA + 'test-initrd-normal-boot-profile-r42.py': '11d9d35cee006687ec202d57ee5d4b655dac8d3a78052e156e27c781c6f3832c',
    QA + 'test-product-cardinality-r42.py': '3ad277301494d533179b68d03fa26af4b087624dcaffbdad60c71c5fb7b01d60',
    QA + 'test-rebind-operator-r42.py': 'c60503c47eade3a93cbf7cbeb312508efdee56b5934b67c802c7a2d90246c2d7',
    QA + 'test-run-initrd-normal-boot-r42.py': '066b8536897f03b3a44f045304bbceaa21a28bc6fcf3858d0527086041bf3aa4',
    'scripts/tests/test_auto_stop_assessment_reservation.py': '1fcec6ba947c57011dd88aa44ff3098af617c0ca677d14607c6a48c331be8946',
    QA + 'initrd-normal-boot-guest-r43.py': '486f8eef3224f01a402c14543e59308b730681658992505aa658890ee6964f4c',
    QA + 'initrd-normal-boot-profile-r43.py': 'bd20ef08a220ba2c9d534e1b8310d8a4dd93879d6de173d121bd5d681cd35ba5',
    QA + 'rebind-operator-r43.py': '39b81ce2cd8567a868c0326a4f41361d385e405a11bc4a9855b433e1c8b75969',
    QA + 'run-initrd-normal-boot-r43.py': 'c713ec89040b1bb2f47e768860703b807bb35c4f295ae96a7017d4165a279abd',
    QA + 'test-initrd-normal-boot-guest-r43.py': '665f099ae6a96c217d92657bbec857b18809027c7ee0bb04bd9560160787155a',
    QA + 'test-initrd-normal-boot-profile-r43.py': '4123e0123608acee56b0a1eeb9902b4211fc214c7f4c31dad5bc06d73c5f1f18',
    QA + 'test-product-cardinality-r43.py': '8a34a3dd3ba231d663024e015f136492395c94839ae4bcc8a7b88ec3748c0ca6',
    QA + 'test-rebind-operator-r43.py': '2120b024b628d9cd8b2158356202463370298f21cea10db9aca0f3d2eb1dc486',
    QA + 'test-run-initrd-normal-boot-r43.py': '05b864b4bca0e01521e0b77f397c7c68ef3aff4bee8fe71e98e5f649fc1501b0',
    QA + 'initrd-normal-boot-guest-r44.py': 'b89060247be3544796db9f92f50c11099c1486804bded1b3048a7a72e8585449',
    QA + 'initrd-normal-boot-profile-r44.py': '3c2a483be25212d48acfeca57f84466745f4c75b047278ac5a8f45d77a1ae1a0',
    QA + 'rebind-operator-r44.py': 'd8e68049be3c8d439212b60cb0702a3d07db05f73c1649268fbc6e05a170c6f8',
    QA + 'run-initrd-normal-boot-r44.py': '0a61b3f37da4a4f8268c09edaa79386cd5d3a96a6dcb256a20676ea159cb2964',
    QA + 'test-initrd-normal-boot-guest-r44.py': '1079b281af70bd9b00f9cf2eb48082aa7bac648dfe127eb948905018481f2016',
    QA + 'test-initrd-normal-boot-profile-r44.py': '882441a612867aa835aa4e90314c3f56bcd989b50131e283484d2ec33b95728a',
    QA + 'test-rebind-operator-r44.py': '578b9ea89380bb7df5f7ed83184a9f634a17bda2c4763c89150dd572d9a41652',
    QA + 'test-run-initrd-normal-boot-r44.py': 'a220c5d16a4b2f19a64602890eab6b3b8ec2584c4c9348660d57ab399871e66b',
    QA + 'test-product-cardinality-r44.py': '545b63aeef4010a8e14991738a3ae99063e655bbc4711bea17239e4f80721679',
}
FROZEN_TEMPLATE = {
    COMPOSITION: '9a7a05e83762b4b1b6f42b4d2cbf73aa53c0f223f81e43339c6bcd7fbfcf825f',
    COHORT: 'f4d5fb644980672d5973787beffe8a7fde613cf96583d8352837fe9a3776e3be',
    SELECTION: 'e874fc9863371bd0814b694f10475d47f679a7d77961e5b10d4575e8ecbd6ab1',
    CONTROLLER: 'f86bd2b573ee9fbb59e6c405af687c246a8a6a00956795bd96009cd4b3b11e75',
    LISTING: 'a247f7040dc8a3ad2cd3bf83dc95a845a5c88bf56efb891e01ad006619634330',
    CUSTODY: '7f7bba004269c12c07925175b4823c7772100c26182c0dbc9fefbe13a9b66f70',
}
FROZEN_WORKFLOW = '19a22d0cbdd133739f8d633053d875193fdf3a2f254572735919f227bbb2544b'


R37_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r37.py', 'initrd-normal-boot-profile-r37.py', 'rebind-operator-r37.py', 'run-initrd-normal-boot-r37.py', 'test-initrd-normal-boot-guest-r37.py', 'test-initrd-normal-boot-profile-r37.py', 'test-rebind-operator-r37.py', 'test-run-initrd-normal-boot-r37.py', 'test-product-cardinality-r37.py'))
R38_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r38.py', 'initrd-normal-boot-profile-r38.py', 'rebind-operator-r38.py', 'run-initrd-normal-boot-r38.py', 'test-initrd-normal-boot-guest-r38.py', 'test-initrd-normal-boot-profile-r38.py', 'test-rebind-operator-r38.py', 'test-run-initrd-normal-boot-r38.py', 'test-product-cardinality-r38.py'))
R39_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r39.py', 'initrd-normal-boot-profile-r39.py', 'rebind-operator-r39.py', 'run-initrd-normal-boot-r39.py', 'test-initrd-normal-boot-guest-r39.py', 'test-initrd-normal-boot-profile-r39.py', 'test-rebind-operator-r39.py', 'test-run-initrd-normal-boot-r39.py', 'test-product-cardinality-r39.py'))
R40_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r40.py', 'initrd-normal-boot-profile-r40.py', 'rebind-operator-r40.py', 'run-initrd-normal-boot-r40.py', 'test-initrd-normal-boot-guest-r40.py', 'test-initrd-normal-boot-profile-r40.py', 'test-rebind-operator-r40.py', 'test-run-initrd-normal-boot-r40.py', 'test-product-cardinality-r40.py'))
R41_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r41.py', 'initrd-normal-boot-profile-r41.py', 'rebind-operator-r41.py', 'run-initrd-normal-boot-r41.py', 'test-initrd-normal-boot-guest-r41.py', 'test-initrd-normal-boot-profile-r41.py', 'test-rebind-operator-r41.py', 'test-run-initrd-normal-boot-r41.py', 'test-product-cardinality-r41.py', 'test-native-bootstrap-helpers.py'))
R42_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r42.py', 'initrd-normal-boot-profile-r42.py', 'rebind-operator-r42.py', 'run-initrd-normal-boot-r42.py', 'test-initrd-normal-boot-guest-r42.py', 'test-initrd-normal-boot-profile-r42.py', 'test-rebind-operator-r42.py', 'test-run-initrd-normal-boot-r42.py', 'test-product-cardinality-r42.py'))|frozenset(('scripts/tests/test_auto_stop_assessment_reservation.py',))
R43_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r43.py', 'initrd-normal-boot-profile-r43.py', 'rebind-operator-r43.py', 'run-initrd-normal-boot-r43.py', 'test-initrd-normal-boot-guest-r43.py', 'test-initrd-normal-boot-profile-r43.py', 'test-rebind-operator-r43.py', 'test-run-initrd-normal-boot-r43.py', 'test-product-cardinality-r43.py'))|frozenset(('scripts/tests/test_auto_stop_assessment_reservation.py',))
R44_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('initrd-normal-boot-guest-r44.py', 'initrd-normal-boot-profile-r44.py', 'rebind-operator-r44.py', 'run-initrd-normal-boot-r44.py', 'test-initrd-normal-boot-guest-r44.py', 'test-initrd-normal-boot-profile-r44.py', 'test-rebind-operator-r44.py', 'test-run-initrd-normal-boot-r44.py', 'test-product-cardinality-r44.py', 'cloud-init-marker-profile-r44.py', 'test-cloud-init-marker-profile-r44.py'))|frozenset(('scripts/tests/test_auto_stop_assessment_reservation.py',))
BATCH_FROZEN_RECIPES=frozenset('scripts/qa/auto-native/'+name for name in ('run-local-batch-observer.py', 'test-local-batch-observer.py', 'prevm-kit-gate-r10.py', 'test-prevm-kit-gate-r10.py', 'test-cloud-init-marker-profile-r21.py', 'test-cloud-init-marker-profile-r44.py'))

def require_r37_recipe_roster(frozen,reviewed):
    require(R37_FROZEN_RECIPES<=set(reviewed),'r37_recipe_review_pending')
    require(R37_FROZEN_RECIPES<=set(frozen),'r37_recipe_custody_incomplete')

def require_r38_recipe_roster(frozen,reviewed):
    require(R38_FROZEN_RECIPES<=set(reviewed),'r38_recipe_review_pending')
    require(R38_FROZEN_RECIPES<=set(frozen),'r38_recipe_custody_incomplete')

def require_r39_recipe_roster(frozen,reviewed):
    require(R39_FROZEN_RECIPES<=set(reviewed),'r39_recipe_review_pending')
    require(R39_FROZEN_RECIPES<=set(frozen),'r39_recipe_custody_incomplete')

def require_r40_recipe_roster(frozen,reviewed):
    require(R40_FROZEN_RECIPES<=set(reviewed),'r40_recipe_review_pending')
    require(R40_FROZEN_RECIPES<=set(frozen),'r40_recipe_custody_incomplete')

def require_r41_recipe_roster(frozen,reviewed):
    require(R41_FROZEN_RECIPES<=set(reviewed),'r41_recipe_review_pending')
    require(R41_FROZEN_RECIPES<=set(frozen),'r41_recipe_custody_incomplete')

def require_r42_recipe_roster(frozen,reviewed):
    require(R42_FROZEN_RECIPES<=set(reviewed),'r42_recipe_review_pending')
    require(R42_FROZEN_RECIPES<=set(frozen),'r42_recipe_custody_incomplete')

def require_r43_recipe_roster(frozen,reviewed):
    require(R43_FROZEN_RECIPES<=set(reviewed),'r43_recipe_review_pending')
    require(R43_FROZEN_RECIPES<=set(frozen),'r43_recipe_custody_incomplete')

def require_r44_recipe_roster(frozen,reviewed):
    require(R44_FROZEN_RECIPES<=set(reviewed),'r44_recipe_review_pending')
    require(R44_FROZEN_RECIPES<=set(frozen),'r44_recipe_custody_incomplete')

def require_batch_recipe_roster(frozen,reviewed):
    require(BATCH_FROZEN_RECIPES<=set(reviewed),'batch_recipe_review_pending')
    require(BATCH_FROZEN_RECIPES<=set(frozen),'batch_recipe_custody_incomplete')


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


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


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def normalized_python(raw, keys):
    text = raw.decode()
    for key in keys:
        pattern = r"(?m)^" + re.escape(key) + r" = '[0-9a-f]{64}'$"
        text, count = re.subn(pattern, key + " = '<PIN>'", text)
        require(count == 1, 'recipe_constant_shape_changed: ' + key)
    return text.encode()


def open_root_no_symlinks(path):
    """Hold every ancestor, including the root, without following a symlink."""
    require(path.is_absolute(), 'absolute_root_required')
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            require(part not in ('', '.', '..'), 'unsafe_root_component')
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                              dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def historical_product_rosters(expected):
    """Finite exact predecessor identities, including both reviewed generic profiles."""
    require(CLOUD_INERT_ADDED <= expected, "cloud_inert_roster_required")
    require(CLASSIC_EDITIONS_ADDED <= expected, "classic_editions_roster_required")
    require(LINUX_FS_ADDED <= expected, "linux_fs_roster_required")
    linux_fs_predecessor = expected - LINUX_FS_ADDED
    require(SNAPSHOT_EDITIONS_ADDED <= linux_fs_predecessor, "snapshot_editions_roster_required")
    editions_predecessor = linux_fs_predecessor - SNAPSHOT_EDITIONS_ADDED
    require(LIBC_EDITIONS_ADDED <= editions_predecessor, "libc_editions_roster_required")
    libc_predecessor = editions_predecessor - LIBC_EDITIONS_ADDED
    current_predecessor = libc_predecessor - CLOUD_INERT_ADDED - CLASSIC_EDITIONS_ADDED
    expected = current_predecessor
    socks_added={'aegis-client/src/profile_auto_socks.rs'}
    require(socks_added<=expected, 'socks_module_member_required')
    before_socks=expected-socks_added
    settle_added={'scripts/lib/aegis-device-guard-ruleset-settle.sh'}
    require(settle_added<=expected, 'settle_module_member_required')
    settled_predecessor=before_socks-settle_added
    purge_added={'scripts/lib/aegis-ubuntu-manual-purge.sh'}
    require(purge_added<=expected and len(purge_added)==1, 'purge_module_member_required')
    previous=settled_predecessor-purge_added
    classic={'scripts/lib/aegis_initrd_classic.py'}
    require(classic<=previous and TERMINAL_ADDED<=previous and len(TERMINAL_ADDED)==9,
            'named_terminal_and_classic_members_required')
    legacy=previous-{name for name in EXTRAS if name.startswith('aegis-boot-policy/')}
    prior=legacy-TERMINAL_ADDED
    pre_classic=prior-classic
    pre_refresh=pre_classic-R22_REFRESH_ADDED
    # The accepted 145-member predecessor contains exactly the original generic
    # crate, before the separately merged Debian source and publisher fixtures.
    dracut_added = {'aegis-boot-policy/src/profile.rs',
                    'aegis-boot-policy/src/runtime/tests/dracut_tests.rs'}
    debian_added = {'aegis-boot-policy/src/runtime/tests/debian_tests.rs'}
    boot_prior = {name for name in EXTRAS if name.startswith('aegis-boot-policy/')
                  and '/debian13' not in name and not name.endswith('/aegis-debian13.rs')
                  and name not in CLOUD_INERT_ADDED and name not in CLASSIC_EDITIONS_ADDED
                  and name not in LIBC_EDITIONS_ADDED
                  and name not in SNAPSHOT_EDITIONS_ADDED
                  and name not in LINUX_FS_ADDED} - dracut_added - debian_added
    require(len(boot_prior) == 40, 'historical_boot_policy_roster_changed')
    return (pre_refresh-A10_ADDED,
            pre_refresh-{'scripts/aegis-ubuntu-uninstall.sh'},
            pre_refresh-R19_ADDED,pre_refresh,pre_classic,prior,legacy,legacy|boot_prior,legacy|boot_prior|dracut_added,previous,settled_predecessor,before_socks,current_predecessor,libc_predecessor,editions_predecessor,linux_fs_predecessor)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[3])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true', help='refuse if any R10 pin is stale')
    mode.add_argument('--write', action='store_true', help='renew all R10 pins and validate')
    args = parser.parse_args()
    root = Path(os.path.abspath(args.root))
    root_fd = open_root_no_symlinks(root)
    updates = {}

    def open_parent(name):
        parts = Path(name).parts
        require(parts and not Path(name).is_absolute()
                and all(part not in ('', '.', '..') for part in parts),
                'unsafe_relative_path: ' + name)
        fd = os.dup(root_fd)
        try:
            for part in parts[:-1]:
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                  dir_fd=fd)
                os.close(fd)
                fd = next_fd
            return fd, parts[-1]
        except BaseException:
            os.close(fd)
            raise

    def disk_read(name):
        parent_fd, leaf = open_parent(name)
        try:
            fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
            try:
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                        and info.st_size <= 16 * 1024 * 1024,
                        'unsafe_input_file: ' + name)
                with os.fdopen(fd, 'rb', closefd=False) as stream:
                    raw = stream.read(16 * 1024 * 1024 + 1)
                require(len(raw) == info.st_size, 'input_changed_during_read: ' + name)
                return raw
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)

    def read(name):
        return updates.get(name, disk_read(name))

    def replace_file(name, raw, expected):
        parent_fd, leaf = open_parent(name)
        temporary = '.r10-pin-' + secrets.token_hex(12)
        try:
            leaf_fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
            try:
                info = os.fstat(leaf_fd)
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                        and info.st_size <= 16 * 1024 * 1024,
                        'unsafe_output_file: ' + name)
                with os.fdopen(leaf_fd, 'rb', closefd=False) as stream:
                    current = stream.read(16 * 1024 * 1024 + 1)
                require(current == expected and len(current) == info.st_size,
                        'output_changed_before_replace: ' + name)
            finally:
                os.close(leaf_fd)
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         stat.S_IMODE(info.st_mode), dir_fd=parent_fd)
            with os.fdopen(fd, 'wb') as output:
                output.write(raw)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, leaf, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            os.fsync(parent_fd)
        finally:
            try:
                os.unlink(temporary, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
            os.close(parent_fd)

    def digest(name):
        return sha(read(name))

    def load(name):
        return json.loads(read(name))

    def put_json(name, value):
        updates[name] = (json.dumps(value, indent=2, sort_keys=True) + '\n').encode()

    def put_constant(name, key, value):
        raw = read(name).decode()
        pattern = r"(?m)^" + re.escape(key) + r" = '[0-9a-f]{64}'$"
        changed, count = re.subn(pattern, key + " = '" + value + "'", raw)
        require(count == 1, 'constant_shape_changed: ' + name + ':' + key)
        updates[name] = changed.encode()

    composition, cohort, selection, custody = map(load, (COMPOSITION, COHORT, SELECTION, CUSTODY))
    frozen = custody['frozen_recipe_sha256']
    verify_historical_r43(custody)
    require_r37_recipe_roster(frozen,FROZEN_EXACT)
    require_r38_recipe_roster(frozen,FROZEN_EXACT)
    require_r39_recipe_roster(frozen,FROZEN_EXACT)
    require_r40_recipe_roster(frozen,FROZEN_EXACT)
    require_r41_recipe_roster(frozen,FROZEN_EXACT)
    require_r42_recipe_roster(frozen,FROZEN_EXACT)
    require_r43_recipe_roster(frozen,FROZEN_EXACT)
    require_r44_recipe_roster(frozen,FROZEN_EXACT)
    require_batch_recipe_roster(frozen,FROZEN_EXACT)
    require(set(frozen) == set(FROZEN_EXACT) | (set(FROZEN_TEMPLATE) - {CUSTODY}),
            'frozen_recipe_roster_changed')
    require(digest(WORKFLOW) == custody['existing_ci_workflow_sha256'] == FROZEN_WORKFLOW,
            'workflow_recipe_changed_requires_independent_audit')
    for name, expected_hash in FROZEN_EXACT.items():
        require(digest(name) == frozen[name] == expected_hash,
                'recipe_changed_requires_independent_audit: ' + name)
    for name in set(FROZEN_TEMPLATE) - {CUSTODY}:
        require(digest(name) == frozen[name], 'existing_recipe_pin_mismatch: ' + name)

    manifests = ((COMPOSITION, composition, {'source_pins', 'candidate_source_pin_set_sha256'}),
                 (COHORT, cohort, {'source_pins', 'prepared_coherent_receipt_sha256',
                                   'candidate_source_pin_set_sha256'}),
                 (SELECTION, selection, {'source_pins', 'cohort_receipt_sha256',
                                         'server_source_closure_sha256'}))
    for name, record, variable_fields in manifests:
        reviewed = {key: value for key, value in record.items() if key not in variable_fields}
        require(sha(canonical_json(reviewed)) == FROZEN_TEMPLATE[name],
                'manifest_semantics_changed_requires_independent_audit: ' + name)
    require(sha(normalized_python(read(CONTROLLER),
            ('SELECTION_SHA256', 'COHORT_RECEIPT_SHA256'))) == FROZEN_TEMPLATE[CONTROLLER],
            'controller_logic_changed_requires_independent_audit')
    require(sha(normalized_python(read(LISTING),
            ('RUNNER_SHA256', 'SELECTION_SHA256'))) == FROZEN_TEMPLATE[LISTING],
            'compiled_list_logic_changed_requires_independent_audit')
    reviewed_custody = copy.deepcopy(custody)
    for name in FROZEN_TEMPLATE:
        if name != CUSTODY:
            del reviewed_custody['frozen_recipe_sha256'][name]
    require(sha(canonical_json(reviewed_custody)) == FROZEN_TEMPLATE[CUSTODY],
            'custody_semantics_changed_requires_independent_audit')
    require(custody['schema'] == 1 and type(custody['dispatch_admitted']) is bool,
            'dispatch_admission_requires_independent_review')
    if custody['dispatch_admitted'] is False:
        require(custody.get('accepted_native_evidence') is None,
                'closed_dispatch_has_acceptance_evidence')
    else:
        validator = runpy.run_path(str(root / VALIDATOR))
        validator['verify_native_admission'](
            custody, selection, root / SELECTION, root / CONTROLLER)
        require(all(digest(name) == value for name, value in selection['source_pins'].items()),
                'accepted_native_product_source_changed')
    require(composition['schema'] == 'aegis_auto_r10_conditional_source_composition_v1'
            and cohort['schema'] == 'aegis_auto_native_r10_coherent_source_receipt_v1'
            and selection['schema'] == 'aegis_installer_auto_native_selection_r10_v1',
            'r10_schema_changed')
    require(composition['source_pins'] == cohort['source_pins'] == selection['source_pins'],
            'source_pin_sets_disagree')
    require(composition['native_methods_executed'] == cohort['tests_executed_by_this_receipt'] == 0
            and cohort['native_acceptance'] is False, 'acceptance_scope_changed')
    require(len(selection['tests']) == len(set(selection['tests'])) == 39
            and len(selection['include_ignored']) == 4, 'selector_scope_changed')

    tree = ast.parse(read(CONTROLLER), filename=CONTROLLER)
    declarations = [node for node in tree.body if isinstance(node, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == 'MODULES' for t in node.targets)]
    require(len(declarations) == 1, 'module_declaration_changed')
    modules = ast.literal_eval(declarations[0].value)
    expected = {'aegis-client/src/' + name + '.rs' for name in modules} | EXTRAS
    require(len(modules) == 37 and len(expected) == 272 and A10_ADDED <= EXTRAS
            and TERMINAL_ADDED <= EXTRAS
            and 'packaging/systemd/aegis-auto-clean-shutdown.service' in EXTRAS,
            'source_roster_count_changed')
    actual = {p.relative_to(root).as_posix() for p in (root / 'aegis-client/src').glob('profile_auto*.rs')}
    # Historical95 and earlier receipts migrate only by exact member sets.
    require((set(composition['source_pins']) == expected
             or set(composition['source_pins']) in historical_product_rosters(expected))
            and expected == actual | EXTRAS
            and len(modules) == composition['module_count'] == cohort['module_count'],
            'source_roster_requires_manual_review')
    require(composition['original_r9_selection_sha256'] == digest(SEC + 'installer-auto-native-selection.json')
            and composition['original_r9_cohort_sha256'] == digest(QA + 'cohort-source-binding-r9.json'),
            'historical_r9_changed')
    require(COMPOSITION in custody['frozen_recipe_sha256'] and COHORT in custody['frozen_recipe_sha256']
            and SELECTION in custody['frozen_recipe_sha256'] and CONTROLLER in custody['frozen_recipe_sha256']
            and LISTING in custody['frozen_recipe_sha256'] and VALIDATOR in custody['frozen_recipe_sha256']
            and CUSTODY not in custody['frozen_recipe_sha256'], 'custody_dependency_shape_changed')
    require(not ({COMPOSITION, COHORT, SELECTION, CONTROLLER, LISTING, CUSTODY}
                 & set(composition['source_pins'])), 'self_reference_in_source_pins')

    # Bind the shipped template before hashing install.sh. The template has no
    # dependency on the installer, so this adds no source-custody cycle.
    template_digest = digest('packaging/systemd/aegis-client.service')
    installer = read('install.sh').decode()
    pattern = r"(?m)^  local expected_sha256='[0-9a-f]{64}'$"
    installer, count = re.subn(pattern,
        "  local expected_sha256='" + template_digest + "'", installer)
    require(count == 1, 'client_unit_template_pin_shape_changed')
    updates['install.sh'] = installer.encode()

    pins = {name: digest(name) for name in sorted(expected)}
    server_roots = ('aegis-server', 'aegis-core', 'aegis-web-carrier',
                    'aegis-chrome-profile', 'aegis-browser-profile',
                    'aegis-family-chromium', 'aegis-browser-catalog', 'aegis-geneva', 'third_party/h2',
                    'third_party/quinn-proto', 'third_party/tungstenite',
                    'aegis-own-server-policy', 'aegis-explain')
    server_files = ('Cargo.toml', 'Cargo.lock', 'LICENSE-MIT', 'LICENSE-APACHE',
                    'NOTICE', 'THIRD-PARTY-NOTICES', 'rust-toolchain.toml')
    require(len(set(server_roots)) == len(server_roots)
            and len(set(server_files)) == len(server_files)
            and not any(f == r or f.startswith(r + '/') for r in server_roots for f in server_files),
            'server_closure_duplicate_scope')
    indexed = subprocess.run(['git', 'ls-files', '--stage', '-z', '--',
                              *server_roots, *server_files],
                             cwd=root, check=True, capture_output=True, timeout=15).stdout
    server_entries = []
    server_seen = set()
    for item in indexed.split(b'\0'):
        if not item:
            continue
        header, raw_path = item.split(b'\t', 1)
        mode, _blob, stage = header.split(b' ')
        name = raw_path.decode('utf-8')
        require(mode in (b'100644', b'100755') and stage == b'0'
                and name not in server_seen and not Path(name).is_absolute() and '..' not in Path(name).parts
                and (name in server_files or any(name.startswith(r + '/') for r in server_roots)),
                'server_closure_index_changed')
        server_seen.add(name)
        server_entries.append((name, mode.decode('ascii'), digest(name)))
    require(set(server_files) <= server_seen, 'server_closure_exact_file_missing')
    require(len(server_entries) >= 100, 'server_closure_incomplete')
    selection['server_source_closure_sha256'] = sha(json.dumps(
        sorted(server_entries), ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
    candidate = sha(canonical_json(pins))
    for record in (composition, cohort, selection):
        record['source_pins'] = pins.copy()
    composition['candidate_source_pin_set_sha256'] = candidate
    cohort['candidate_source_pin_set_sha256'] = candidate
    put_json(COMPOSITION, composition)
    cohort['prepared_coherent_receipt_sha256'] = digest(COMPOSITION)
    put_json(COHORT, cohort)
    selection['cohort_receipt_sha256'] = digest(COHORT)
    put_json(SELECTION, selection)
    put_constant(CONTROLLER, 'COHORT_RECEIPT_SHA256', digest(COHORT))
    put_constant(CONTROLLER, 'SELECTION_SHA256', digest(SELECTION))
    put_constant(LISTING, 'RUNNER_SHA256', digest(CONTROLLER))
    put_constant(LISTING, 'SELECTION_SHA256', digest(SELECTION))
    for name in set(FROZEN_TEMPLATE) - {CUSTODY}:
        custody['frozen_recipe_sha256'][name] = digest(name)
    put_json(CUSTODY, custody)

    stale = sorted(name for name, raw in updates.items() if disk_read(name) != raw)

    def validate():
        result = subprocess.run([sys.executable, '-B', str(root / VALIDATOR)], cwd=root,
                                capture_output=True, text=True)
        require(result.returncode == 0, 'independent_r10_validation_failed: ' + result.stderr.strip())

    if args.check:
        require(not stale, 'stale_r10_pins: ' + ', '.join(stale))
        validate()
        print('PASS: R10 pins current; dispatch unchanged; 39 selectors unchanged')
        return

    originals = {name: disk_read(name) for name in stale}
    replaced = []
    try:
        for name in stale:
            replace_file(name, updates[name], originals[name])
            replaced.append(name)
        validate()
        print('PASS: renewed ' + str(len(stale)) + ' R10 pin files; independent static validator passed')
    except BaseException:
        for name in reversed(replaced):
            replace_file(name, originals[name], updates[name])
        raise


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, ValueError, SyntaxError, OSError, KeyError, TypeError) as error:
        print('R10 pin renewal refused: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
