#!/usr/bin/env bash
set -euo pipefail
umask 022

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
. "${ROOT}/scripts/lib/release-sfu.sh"
export PATH="${HOME}/.cargo/bin:${PATH}"

usage() {
  cat <<'EOF'
Usage: scripts/build-split-deb-packages.sh <output-dir> [--debian-revision <positive-integer>]

  <output-dir>/frivane-server_<upstream-version>[-<debian-revision>]_<arch>.deb
  <output-dir>/frivane-client_<upstream-version>[-<debian-revision>]_<arch>.deb
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage; exit 0
fi

if [[ $# -ne 1 && ! ( $# -eq 3 && "$2" == "--debian-revision" ) ]]; then
  usage >&2; exit 1
fi

DEBIAN_REVISION="${3:-}"
if [[ $# -eq 3 ]]; then
  # A revision changes Debian package ordering, not the Cargo upstream version.
  if [[ ! "${DEBIAN_REVISION}" =~ ^[1-9][0-9]{0,17}$ ]]; then
    echo "Debian revision must be a canonical positive integer (at most 18 digits)" >&2
    exit 1
  fi
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "dpkg-deb is required" >&2
  exit 1
fi
if ! command -v dpkg-shlibdeps >/dev/null 2>&1; then
  echo "dpkg-shlibdeps is required (dpkg-dev; provision offline on the build host)" >&2
  exit 1
fi

OUTPUT_DIR="$1"
# shellcheck source=scripts/lib/host-arch.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib/host-arch.sh"
# shellcheck source=scripts/lib/release-path-remap.sh
. "${ROOT}/scripts/lib/release-path-remap.sh"
ARCH="$(host_arch)"

DEB_ARCH="$(map_deb_arch "${ARCH}")"
META="$(cargo run --locked -q -p aegis-measure -- release-package-metadata --root "${ROOT}")"
UPSTREAM_VERSION="$(printf '%s\n' "${META}" | sed -n '2p')"
VERSION="${UPSTREAM_VERSION}"
if [[ -n "${DEBIAN_REVISION}" ]]; then
  VERSION="${VERSION}-${DEBIAN_REVISION}"
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aegis-split-deb-build.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

"${ROOT}/scripts/build-package-root.sh" "${TMP_DIR}" >/dev/null

PACKAGE_ROOT_DIR="${TMP_DIR}/frivane-package-root-${UPSTREAM_VERSION}-linux-${ARCH}"
ROOTFS_DIR="${PACKAGE_ROOT_DIR}/rootfs"
PROJECT_LICENSE_PATHS=(
  "usr/share/doc/aegis/LICENSE-MIT"
  "usr/share/doc/aegis/LICENSE-APACHE"
  "usr/share/doc/aegis/NOTICE"
  "usr/share/doc/aegis/THIRD-PARTY-NOTICES"
)
H2_LICENSE_PATH="usr/share/doc/aegis/third-party/h2/LICENSE"
TUNGSTENITE_LICENSE_PATHS=(
  "usr/share/doc/aegis/third-party/tungstenite/LICENSE-MIT"
  "usr/share/doc/aegis/third-party/tungstenite/LICENSE-APACHE"
)
QUINN_PROTO_LICENSE_PATHS=(
  "usr/share/doc/aegis/third-party/quinn-proto/LICENSE-MIT"
  "usr/share/doc/aegis/third-party/quinn-proto/LICENSE-APACHE"
)
TOMLI_DOCUMENT_PATHS=(
  "usr/share/doc/aegis/third-party/tomli/LICENSE"
  "usr/share/doc/aegis/third-party/tomli/tomli-2.3.1.cdx.json"
)
SERVER_HELPER_PATHS=(
  "usr/share/aegis/scripts/lib/aegis-device-guard-ruleset-settle.sh"
  "usr/share/aegis/scripts/lib/root-state.sh"
  "usr/share/aegis/scripts/bootstrap-wide-linux-validation-host.sh"
  "usr/share/aegis/scripts/generate-relay-materials.sh"
  "usr/share/aegis/scripts/render-client-bundle.sh"
  "usr/share/aegis/scripts/package-client-bundle.sh"
  "usr/share/aegis/scripts/issue-fronted-bundle.sh"
  "usr/share/aegis/scripts/aegis-wide-enable.sh"
  "usr/share/aegis/scripts/aegis-wide-disable.sh"
  "usr/share/aegis/scripts/aegis-wide-persist-install.sh"
  "usr/share/aegis/scripts/janitor-wide-linux-tproxy.sh"
  "usr/share/aegis/scripts/setup-wide-linux-redirect.sh"
  "usr/share/aegis/scripts/setup-wide-linux-tproxy.sh"
  "usr/share/aegis/scripts/validate-debian-package-host.sh"
  "usr/share/aegis/scripts/verify-deb-archive-ownership"
  "usr/share/aegis/scripts/verify-split-deb-package-set"
  "usr/share/aegis/scripts/build-ubuntu-controlled-pilot-playbook.sh"
  "usr/share/aegis/scripts/build-ubuntu-operator-reapply-canary.sh"
  "usr/share/aegis/scripts/build-ubuntu-controlled-pilot-bundle.sh"
  "usr/share/aegis/scripts/build-ubuntu-release-review.sh"
  "usr/share/aegis/scripts/build-ubuntu-controlled-pilot-review-bundle.sh"
  "usr/share/aegis/scripts/ubuntu-release-wave-status.sh"
  "usr/share/aegis/scripts/build-ubuntu-release-wave-bundle.sh"
  "usr/share/aegis/scripts/build-ubuntu-field-pilot-remote-bundle.sh"
  "usr/share/aegis/scripts/build-post-release-stealth-wave-summary.sh"
  "usr/share/aegis/scripts/mimicry-wire-validation-contract.sh"
  "usr/share/aegis/scripts/build-mimicry-wire-witness-summary.sh"
  "usr/share/aegis/scripts/validate-mimicry-wire-host.sh"
  "usr/share/aegis/scripts/build-ubuntu-mimicry-next-contour.sh"
)
CLIENT_PROTECTED_HELPER_PATHS=(
  "usr/local/lib/aegis/helpers/lib/aegis-device-guard-ruleset-settle.sh"
  "usr/local/lib/aegis/helpers/lib/root-state.sh"
  "usr/local/lib/aegis/helpers/lib/aegis-ubuntu-manual-purge.sh"
  "usr/local/lib/aegis/helpers/lib/aegis_installer_auto_v2.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_uninstall_journal.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_capture.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_capture_topology.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_endpoint.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_guard_policy.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_foreign_policy.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_foreign_monitor.py"
  "usr/local/lib/aegis/helpers/lib/aegis_gateway_control.py"
  "usr/local/lib/aegis/helpers/lib/aegis_gateway_policy_verify.py"
  "usr/local/lib/aegis/helpers/lib/aegis_gateway_egress.py"
  "usr/local/lib/aegis/helpers/lib/aegis_toml_loader.py"
  "usr/local/lib/aegis/helpers/lib/aegis_gateway_tomli/__init__.py"
  "usr/local/lib/aegis/helpers/lib/aegis_gateway_tomli/_parser.py"
  "usr/local/lib/aegis/helpers/lib/aegis_gateway_tomli/_re.py"
  "usr/local/lib/aegis/helpers/lib/aegis_gateway_tomli/_types.py"
  "usr/local/lib/aegis/helpers/lib/aegis_gateway_tomli/LICENSE"
  "usr/local/lib/aegis/helpers/lib/aegis_gateway_tomli/py.typed"
  "usr/local/lib/aegis/helpers/lib/aegis_gateway_client_sandbox.py"
  "usr/local/lib/aegis/helpers/lib/aegis_gateway_enroll.py"
  "usr/local/lib/aegis/helpers/lib/aegis_gateway_socket_broker.py"
  "usr/local/lib/aegis/helpers/lib/aegis-client-gateway-slice.conf"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_ufw_pins.json"
  "usr/local/lib/aegis/helpers/lib/aegis_initrd_policy.py"
  "usr/local/lib/aegis/helpers/lib/aegis_initrd_classic.py"
  "usr/local/lib/aegis/helpers/lib/aegis_initrd_classic_editions.json"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_guardian.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_guardian_watchdog.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_terminal_witness.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_terminal_boot_store.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_terminal_register.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_boot_transition.py"
  "usr/local/lib/aegis/helpers/lib/aegis-auto-terminal-hook"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_launch.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_native_witness.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_sink.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_trace_rollback.py"
  "usr/local/lib/aegis/helpers/lib/aegis_auto_witness_topology.py"
  "usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh"
  "usr/local/lib/aegis/helpers/purge-installed-aegis.sh"
  "usr/local/lib/aegis/helpers/aegis-ubuntu-uninstall.sh"
  "usr/local/lib/aegis/helpers/aegis-wide-enable.sh"
  "usr/local/lib/aegis/helpers/aegis-wide-disable.sh"
  "usr/local/lib/aegis/helpers/aegis-wide-persist-install.sh"
  "usr/local/lib/aegis/helpers/janitor-wide-linux-tproxy.sh"
  "usr/local/lib/aegis/helpers/setup-wide-linux-redirect.sh"
  "usr/local/lib/aegis/helpers/setup-wide-linux-tproxy.sh"
  "usr/local/lib/aegis/helpers/setup-wide-linux-nfqueue.sh"
  "usr/local/lib/aegis/helpers/aegis-rpi-gateway.sh"
)
# postinst retains the exact installer for the separately sealed enrolled-
# residue resume. Keep its admission parser beside the package entrypoint as
# well as in the protected helper tree. Ordinary AUTO/SOCKS lifecycle work
# starts from the authenticated administrative release bundle, whose manifest
# and nested exact DEB are required by the recovery protocol.
CLIENT_INSTALLER_TOML_PATHS=(
  "aegis_toml_loader.py"
  "aegis_gateway_tomli/__init__.py"
  "aegis_gateway_tomli/_parser.py"
  "aegis_gateway_tomli/_re.py"
  "aegis_gateway_tomli/_types.py"
  "aegis_gateway_tomli/LICENSE"
  "aegis_gateway_tomli/py.typed"
)
CLIENT_AUTO_UNIT_PATHS=(
  "etc/systemd/system/aegis-auto-config.service"
  "etc/systemd/system/aegis-auto-capture-topology.service"
  "etc/systemd/system/aegis-auto-guardian-watchdog.service"
  "etc/systemd/system/aegis-auto-guardian.service"
  "etc/systemd/system/aegis-auto-gateway-authority.service"
  "etc/systemd/system/aegis-auto-gateway-apply.service"
  "etc/systemd/system/aegis-auto-gateway-optout.service"
  "etc/systemd/system/aegis-auto-gateway-recover.service"
  "etc/systemd/system/aegis-auto-gateway-boot-recover.service"
  "etc/systemd/system/aegis-auto-gateway-boot-fence.service"
  "etc/systemd/system/aegis-auto-gateway-sockets.service"
  "etc/systemd/system/aegis-auto-gateway-identity.service"
  "etc/systemd/system/aegis-auto-gateway-identity.timer"
  "etc/systemd/system/aegisgateway.slice"
  "etc/systemd/system/aegis-auto-terminal-a@.service"
  "etc/systemd/system/aegis-auto-terminal-b@.service"
  "etc/systemd/system/aegis-auto-terminal-observer.service"
  "etc/systemd/system/aegis-auto-terminal-transition.service"
  "etc/systemd/system/aegis-auto-trace-rollback-actor.service"
  "etc/systemd/system/aegis-auto-trace-rollback.service"
  "etc/systemd/system/aegis-auto-trace-rollback.timer"
  "etc/systemd/system/aegis-auto-witness-topology.service"
  "etc/systemd/system/aegis-foreign-policy-monitor.service"
  "etc/systemd/system/aegis-auto-clean-shutdown.service"
  "etc/systemd/system/aegis-device-dhcp-refresh.service"
  "etc/systemd/system/aegis-device-dhcp-refresh.timer"
)
# dpkg removes a directory a package lists once it is empty and no other
# package lists it. Stock Ubuntu creates /usr/local/{bin,lib} in base-files
# postinst, so a DEB that listed them was their only dpkg owner and apt purge
# removed a stock /usr/local/bin (r1203/r1205 amd64+arm64). A package lists
# only its AEGIS-named directories; these shared parents stay out of its file
# list. Its preinst creates an absent one and records it, and purge removes
# only a recorded one that is still empty. The build refuses any other
# shared directory until it is reviewed into this closed list.
PACKAGE_SHARED_PARENT_DIRS=(
  "etc"
  "etc/default"
  "etc/systemd"
  "etc/systemd/system"
  "usr"
  "usr/lib"
  "usr/lib/systemd"
  "usr/lib/systemd/system"
  "usr/lib/systemd/system-preset"
  "usr/lib/sysusers.d"
  "usr/lib/tmpfiles.d"
  "usr/local"
  "usr/local/bin"
  "usr/local/lib"
  "usr/share"
  "usr/share/doc"
)

mkdir -p "${OUTPUT_DIR}"
UNVERIFIED_DIR="$(mktemp -d "${OUTPUT_DIR}/.aegis-split-deb-unverified.XXXXXX")"
trap 'rm -rf -- "${TMP_DIR}" "${UNVERIFIED_DIR}"' EXIT

copy_rootfs_file() {
  local rel="$1"
  local stage_dir="$2"
  local destination="${3:-${rel}}"
  mkdir -p "${stage_dir}/$(dirname "${destination}")"
  cp --preserve=mode "${ROOTFS_DIR}/${rel}" "${stage_dir}/${destination}"
}

write_control() {
  local path="$1"
  local package_name="$2"
  local description="$3"
  local dependencies="systemd, ca-certificates, bash, coreutils, iproute2, iptables, nftables, util-linux, python3"
  dependencies="${dependencies} (>= 3.10)"
  if [[ "${package_name}" == "aegis-server" ]]; then
    dependencies="${dependencies}, openssl, xz-utils"
  fi
  dependencies="$(python3 -I -B "${ROOT}/scripts/deb-shlibdeps.py" \
    --stage "$(dirname "$(dirname "${path}")")" --arch "${DEB_ARCH}" --base "${dependencies}")" || return 1
  # Breaking 0.3.54 would trigger removal before unpack. Replaces lets
  # dpkg transfer the complete payload and retire the emptied predecessor.
  cat > "${path}" <<EOF
Package: ${package_name/aegis/frivane}
Provides: ${package_name} (= ${VERSION})
Replaces: ${package_name} (<< ${VERSION})
Breaks: ${package_name} (<< 0.3.54)
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: degree team <degree-team@users.noreply.github.com>
Depends: ${dependencies}
Description: ${description}
 Role-specific Debian package generated from the canonical AEGIS package-root
 staging layout.
EOF
}

# Removal hooks authenticate their own source bytes from the build-time
# protected roster. postrm uses retained source after dpkg removes helpers.
write_client_removal_hook() {
  local path="$1" operation="$2"
  cat > "$path" <<'PY_REMOVAL'
#!/usr/bin/python3 -I
"""Authenticated passive-package handoff; active AUTO keeps its typed journal."""
import hashlib
import json
import os
from pathlib import Path
import grp
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import types

EXPECTED = json.loads(AEGIS_INCOMING_ROSTER_JSON)
HOOK = 'AEGIS_REMOVAL_HOOK'
# Owner decision (B-14, 8 Nov): purge leaves no secret on disk. The gateway
# uninstall retains its enrollment (device identity incl. device.key) under
# this root; a plain remove keeps it, purge deletes it.
GATEWAY_RECOVERY = Path('/var/lib/aegis-gateway-recovery')
GATEWAY_ARCHIVE = r'gateway-enrollment\.failed\.[0-9a-f]{24}'
GATEWAY_EMPTY_DIRS = ('/run/aegis-gateway-view', '/var/lib/aegis-identity',
                      '/var/lib/aegis-install', '/etc/aegis/client', '/etc/aegis')
OWNER_UID = 0


def need(value):
    if not value:
        raise ValueError('AEGIS AUTO owner requires typed serial teardown; package removal refused')


def _relative_name(path):
    """Return a path below the already selected purge root, without resolving links."""
    try:
        relative = Path(path).relative_to(PURGE_ROOT)
    except ValueError as error:
        raise ValueError('AEGIS removal target escapes its purge root; purge refused') from error
    if not relative.parts or any(part in ('', '.', '..') for part in relative.parts):
        raise ValueError('AEGIS removal target is not a strict relative path; purge refused')
    return str(relative)


# Ubuntu and Debian ship /var/log as 0775 root:syslog (or root:adm). Only that
# exact ancestor may be group-writable, and only when root-owned and not
# world-writable: every component is opened O_NOFOLLOW, and each purged tree
# is bound to its preflight inode before its contents are removed fd-relative.
SYSTEM_LOG_ANCESTOR = 'var/log'


def _safe_ancestor(info, walked):
    mode = stat.S_IMODE(info.st_mode)
    if _owned_identity(info) and not mode & 0o022:
        return True
    return walked == SYSTEM_LOG_ANCESTOR and info.st_uid == OWNER_UID and not mode & 0o002


def _open_relative_parent(name):
    """Open every ancestor without following a link and return (parent-fd, leaf)."""
    relative = Path(name)
    if relative.is_absolute() or not relative.parts or any(
            part in ('', '.', '..') for part in relative.parts):
        raise ValueError('AEGIS removal path is not a strict relative path; purge refused')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(PURGE_ROOT, flags)
    try:
        root = os.fstat(fd)
        if (not stat.S_ISDIR(root.st_mode) or not _owned_identity(root) or
                stat.S_IMODE(root.st_mode) & 0o022):
            raise ValueError('AEGIS purge root custody changed; purge refused')
        walked = []
        for part in relative.parts[:-1]:
            walked.append(part)
            row = os.stat(part, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(row.st_mode) or not _safe_ancestor(row, '/'.join(walked)):
                raise ValueError('AEGIS removal ancestor is linked or unsafe; purge refused')
            child = os.open(part, flags, dir_fd=fd)
            opened = os.fstat(child)
            if (opened.st_dev, opened.st_ino) != (row.st_dev, row.st_ino):
                os.close(child)
                raise ValueError('AEGIS removal ancestor changed during preflight; purge refused')
            os.close(fd)
            fd = child
        return fd, relative.parts[-1]
    except BaseException:
        os.close(fd)
        raise


def _relative_lstat(name):
    """lstat a relative leaf after nofollow/root-owned ancestor traversal."""
    try:
        parent, leaf = _open_relative_parent(name)
    except FileNotFoundError:
        return None
    try:
        try:
            return os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return None
    finally:
        os.close(parent)


def _open_relative_dir(name):
    """Open a preflighted directory through the same nofollow ancestor chain."""
    parent, leaf = _open_relative_parent(name)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        row = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        if (not stat.S_ISDIR(row.st_mode) or not _owned_identity(row) or
                stat.S_IMODE(row.st_mode) & 0o022):
            raise ValueError('AEGIS removal directory custody changed; purge refused')
        fd = os.open(leaf, flags, dir_fd=parent)
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (row.st_dev, row.st_ino):
            os.close(fd)
            raise ValueError('AEGIS removal directory changed during preflight; purge refused')
        return fd
    finally:
        os.close(parent)


def source_bytes(path, mode, expected):
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=parent)
            info = os.fstat(child)
            need(info.st_uid == info.st_gid == 0 and not stat.S_IMODE(info.st_mode) & 0o022)
            os.close(parent)
            parent = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=parent)
        try:
            before = os.fstat(fd)
            need(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0 and
                 before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == mode and
                 0 < before.st_size <= 4 << 20)
            raw = os.read(fd, (4 << 20) + 1)
            after = os.fstat(fd)
            named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            need(len(raw) == before.st_size and hashlib.sha256(raw).hexdigest() == expected and
                 all(getattr(before, key) == getattr(after, key) for key in (
                     'st_dev', 'st_ino', 'st_size', 'st_mode', 'st_nlink', 'st_mtime_ns', 'st_ctime_ns')) and
                 (named.st_dev, named.st_ino) == (before.st_dev, before.st_ino))
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(parent)


IDENTITY = Path('/var/lib/aegis-identity/client')


def _owned_identity(info):
    if info.st_uid != OWNER_UID:
        return False
    if OWNER_UID == 0:
        return info.st_gid == 0
    return info.st_gid == os.getegid()


def _client_service_ids():
    """Return only installer-supported non-root system user/group pairs."""
    result = set()
    accounts = pwd.getpwall()
    groups = grp.getgrall()
    for name in ('aegis', 'aegis-svc'):
        try:
            account = pwd.getpwnam(name)
            group = grp.getgrnam(name)
        except KeyError:
            continue
        if (account.pw_name == group.gr_name == name and
                account.pw_gid == group.gr_gid and 0 < account.pw_uid < 1000 and
                0 < account.pw_gid < 1000 and account.pw_dir.startswith('/') and
                account.pw_shell == '/usr/sbin/nologin' and not group.gr_mem and
                pwd.getpwuid(account.pw_uid).pw_name == name and
                grp.getgrgid(group.gr_gid).gr_name == name and
                set(os.getgrouplist(name, account.pw_gid)) == {account.pw_gid} and
                [row.pw_name for row in accounts if row.pw_uid == account.pw_uid] == [name] and
                [row.pw_name for row in accounts if row.pw_gid == account.pw_gid] == [name] and
                [row.gr_name for row in groups if row.gr_gid == group.gr_gid] == [name]):
            result.add((account.pw_uid, account.pw_gid))
    return result


def _client_tree_owner_ok(name, info):
    """Admit root custody or the exact dedicated client runtime account."""
    if stat.S_IMODE(info.st_mode) & 0o022:
        return False
    if _owned_identity(info):
        return True
    service = _client_service_ids()
    if name == 'etc/aegis/client':
        return info.st_uid == OWNER_UID and info.st_gid in {gid for _uid, gid in service}
    if name in ('var/lib/aegis-client', 'var/log/aegis-client'):
        return (info.st_uid, info.st_gid) in service
    return False


def _secret_copy_name(name):
    return (name == 'device.key' or name.endswith('.key') or name.startswith('.tmp')
            or name in ('online-ca-transition.json', 'hard-link.json'))


# A completed uninstall journal: the passive DEB copy (apt remove/purge) or
# the typed AUTO archive. The live /var/lib/aegis-auto-uninstall stays the
# recovery barrier until its own completion; a completed copy only keeps the
# config, CA and bundle certificates, event log and recovery scripts. B-14:
# remove keeps it beside the retained key, purge erases it whole.
COMPLETED_RECEIPT = re.compile(r'aegis-auto-(?:passive-)?uninstall-completed-[0-9a-f]{32}')


def preflight_completed_receipts():
    """Bind every completed uninstall copy before the first deletion.

    Each is a root directory that is not group- or world-writable. A secret
    name inside must be a regular single-link root file: a hard link would
    keep the key under another name, so it refuses the purge.
    """
    parent_info = _relative_lstat('var/lib')
    if parent_info is None:
        return []
    if (not stat.S_ISDIR(parent_info.st_mode) or not _owned_identity(parent_info) or
            stat.S_IMODE(parent_info.st_mode) & 0o022):
        raise ValueError('retained uninstall parent is not a directory; purge refused')
    fd = _open_relative_dir('var/lib')
    try:
        found = []
        for name in sorted(os.listdir(fd)):
            if COMPLETED_RECEIPT.fullmatch(name) is None:
                continue
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode):
                raise ValueError('retained uninstall copy is not a directory; purge refused')
            if not _owned_identity(info) or stat.S_IMODE(info.st_mode) & 0o022:
                raise ValueError('retained uninstall copy is not a root directory; purge refused')
            found.append((name, info))
    finally:
        os.close(fd)
    for name, _info in found:
        for current, dirnames, filenames in os.walk(PURGE_ROOT / 'var/lib' / name,
                                                    followlinks=False):
            here = Path(current)
            if any((here / entry).is_symlink() for entry in dirnames):
                raise ValueError('retained uninstall copy contains a directory link; purge refused')
            for entry in filenames:
                path = here / entry
                if not _secret_copy_name(path.name):
                    continue
                if path.is_symlink():
                    raise ValueError('retained secret is a link; purge refused')
                row = path.lstat()
                if not stat.S_ISREG(row.st_mode) or row.st_nlink != 1 or not _owned_identity(row):
                    raise ValueError('retained secret is not a regular root file; purge refused')
    return found


def purge_completed_receipts(plan=None):
    """Erase each bound completed copy fd-relative, never following a link."""
    found = preflight_completed_receipts() if plan is None else plan
    if not found:
        return
    fd = _open_relative_dir('var/lib')
    try:
        for name, expected in found:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=fd)
            try:
                opened = os.fstat(child)
                if (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
                    raise ValueError('retained uninstall copy changed after preflight; purge refused')
                _purge_open_tree(child, shown='/var/lib/' + name, quarantine_parent=fd)
            finally:
                os.close(child)
            named = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (named.st_dev, named.st_ino) != (expected.st_dev, expected.st_ino):
                raise ValueError('retained uninstall copy changed during purge; purge refused')
            os.rmdir(name, dir_fd=fd)
    finally:
        os.close(fd)


def preflight_device_identity():
    """Validate every identity deletion target without changing the filesystem."""
    entries = []
    info = _relative_lstat(_relative_name(IDENTITY))
    if info is not None:
        need(stat.S_ISDIR(info.st_mode) and _owned_identity(info) and
             not stat.S_IMODE(info.st_mode) & 0o022)
        entries = sorted(IDENTITY.iterdir())
        for entry in entries:
            row = entry.lstat()
            if (entry.is_symlink() or not stat.S_ISREG(row.st_mode) or row.st_nlink != 1
                    or not _owned_identity(row)):
                raise ValueError('device identity entry is not a regular file; purge refused')
    return entries


def erase_device_identity(plan=None):
    """Purge deletes every regular root file in the live identity directory.

    A NamedTempFile leftover and any other regular root file go with the key.
    A link or a hard link refuses the purge. rmdir must succeed. The empty
    parent goes with the gateway's empty directories after this.
    """
    entries = preflight_device_identity() if plan is None else plan
    if IDENTITY.exists():
        for entry in entries:
            entry.unlink()
        IDENTITY.rmdir()


def preflight_gateway_retained():
    """Validate retained gateway archives without deleting an enrollment."""
    archives = []
    recovery_info = _relative_lstat(_relative_name(GATEWAY_RECOVERY))
    if recovery_info is not None:
        if not stat.S_ISDIR(recovery_info.st_mode):
            raise ValueError('gateway recovery root is not a directory; purge refused')
        info = recovery_info
        need(info.st_uid == OWNER_UID and not stat.S_IMODE(info.st_mode) & 0o022)
        need(shutil.rmtree.avoids_symlink_attacks)
        for entry in sorted(GATEWAY_RECOVERY.iterdir()):
            if not re.fullmatch(GATEWAY_ARCHIVE, entry.name):
                continue
            row = entry.lstat()
            need(not entry.is_symlink() and stat.S_ISDIR(row.st_mode) and
                 row.st_uid == OWNER_UID and stat.S_IMODE(row.st_mode) == 0o700)
            archives.append(entry)
    empty_dirs = []
    for name in GATEWAY_EMPTY_DIRS:
        path = Path(name)
        relative = _relative_name(path)
        info = _relative_lstat(relative)
        if info is None:
            continue
        owner_ok = (_client_tree_owner_ok(relative, info)
                    if relative == 'etc/aegis/client' else _owned_identity(info))
        if (not stat.S_ISDIR(info.st_mode) or not owner_ok or
                stat.S_IMODE(info.st_mode) & 0o022):
            raise ValueError('gateway empty-directory custody changed; purge refused')
        empty_dirs.append(path)
    return archives, empty_dirs


def purge_gateway_retained(plan=None):
    """Delete retained gateway enrollment archives and the gateway's empty dirs.

    Only exactly named root-owned 0700 archive directories are removed, with
    the symlink-attack-resistant rmtree; another owner's entry stays, and a
    directory that is not empty (another install mode's config) stays.
    """
    archives, empty_dirs = preflight_gateway_retained() if plan is None else plan
    if GATEWAY_RECOVERY.is_dir() and archives:
        fd = _open_relative_dir(_relative_name(GATEWAY_RECOVERY))
        try:
            for entry in archives:
                before = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
                child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                                os.O_CLOEXEC, dir_fd=fd)
                try:
                    opened = os.fstat(child)
                    if ((opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino) or
                            opened.st_dev != os.fstat(fd).st_dev):
                        raise ValueError('AEGIS enrollment archive changed; purge refused')
                    _purge_open_tree(child, any_link=False, shown='/' + _relative_name(entry),
                                     quarantine_parent=fd)
                finally:
                    os.close(child)
                after = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
                if (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino):
                    raise ValueError('AEGIS enrollment archive changed during purge; purge refused')
                os.rmdir(entry.name, dir_fd=fd)
        finally:
            os.close(fd)
    if GATEWAY_RECOVERY.is_dir():
        try:
            GATEWAY_RECOVERY.rmdir()
        except OSError:
            pass
    for path in empty_dirs:
        try:
            path.rmdir()
        except OSError:
            pass


# dpkg lists none of these shared system parents (PACKAGE_SHARED_PARENT_DIRS
# in the builder). The preinst records one it created for the unpack.
SHARED_PARENTS = tuple(json.loads(AEGIS_SHARED_PARENTS_JSON))
CREATED_PARENTS = 'var/lib/aegis-package/aegis-client.created-dirs'
# A recorded parent that another AEGIS package still fills (S1: the server's
# preinst created /usr/local/bin and the client binary is in it) cannot go
# with this purge. It is handed to the record of the first of these packages
# dpkg still knows, whose own purge removes it once it is empty.
CREATED_PARENT_HEIRS = ('aegis', 'aegis-server')
DPKG_INFO = 'var/lib/dpkg/info'


def _created_parent_heir():
    """The record of an AEGIS package whose postrm dpkg will still run."""
    # dpkg names changed, but both generations use the same record names.
    for package in CREATED_PARENT_HEIRS:
        for name in (package.replace('aegis', 'frivane', 1), package):
            try:
                info = _relative_lstat(DPKG_INFO + '/' + name + '.postrm')
            except (OSError, ValueError):
                continue
            if info is not None and stat.S_ISREG(info.st_mode):
                return package + '.created-dirs'
    return None


def preflight_created_parents():
    """Read and validate the created-parent record before the first deletion.

    No record means none was created. A record that is not a single regular
    root file of at most 64 KiB of ASCII refuses the purge here, while every
    client file, key and receipt is still in place.
    """
    info = _relative_lstat(CREATED_PARENTS)
    if info is None:
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
            not _owned_identity(info) or info.st_size > 65536):
        raise ValueError('AEGIS created-directory record is not a regular root file; '
                         'purge refused')
    parent, leaf = _open_relative_parent(CREATED_PARENTS)
    try:
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            opened = os.fstat(fd)
            raw = os.read(fd, 65537)
        finally:
            os.close(fd)
    finally:
        os.close(parent)
    if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino) or len(raw) > 65536:
        raise ValueError('AEGIS created-directory record changed during preflight; '
                         'purge refused')
    try:
        names = raw.decode('ascii').splitlines()
    except UnicodeDecodeError:
        raise ValueError('AEGIS created-directory record is not ASCII; purge refused') from None
    return types.SimpleNamespace(
        identity=(info.st_dev, info.st_ino),
        created=sorted(set(names) & set(SHARED_PARENTS), reverse=True),
        heir=_created_parent_heir())


def _remove_empty_created_parent(name):
    """rmdir one recorded parent below safe ancestors; keep it on any doubt.

    Return whether it is gone; False means it stays, for example because it
    is not empty."""
    try:
        parent, leaf = _open_relative_parent(name)
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        return False
    try:
        try:
            info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return True
        if stat.S_ISDIR(info.st_mode) and _owned_identity(info):
            os.rmdir(leaf, dir_fd=parent)
            return True
        return False
    except OSError:
        return False
    finally:
        os.close(parent)


def _hand_over_created_parent(parent, heir, name):
    """Append one still-filled parent to the heir's record; on doubt keep none."""
    try:
        fd = os.open(heir, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW |
                     os.O_CLOEXEC, 0o600, dir_fd=parent)
    except OSError:
        return
    try:
        info = os.fstat(fd)
        if (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and _owned_identity(info) and
                stat.S_IMODE(info.st_mode) == 0o600):
            os.write(fd, (name + '\n').encode('ascii'))
            os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def remove_created_parents(plan):
    """Remove a shared parent only if an AEGIS preinst created it.

    The plan comes from preflight_created_parents: nothing here refuses. A
    recorded parent that is not empty stays; another AEGIS package dpkg still
    knows inherits it, otherwise it is the administrator's. Any name outside
    this package's shared parents is ignored.
    """
    if plan is not None:
        try:
            parent, leaf = _open_relative_parent(CREATED_PARENTS)
        except (OSError, ValueError):
            return
        try:
            for name in plan.created:
                if not _remove_empty_created_parent(name.lstrip('/')) and plan.heir:
                    _hand_over_created_parent(parent, plan.heir, name)
            try:
                current = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
                if (current.st_dev, current.st_ino) == plan.identity:
                    os.unlink(leaf, dir_fd=parent)
            except OSError:
                pass
        finally:
            os.close(parent)
    try:
        parent, leaf = _open_relative_parent(os.path.dirname(CREATED_PARENTS))
    except (OSError, ValueError):
        return
    try:
        os.rmdir(leaf, dir_fd=parent)
    except OSError:
        pass
    finally:
        os.close(parent)

# Debian purge also removes the client's configuration, state, logs and its
# exclusively client-owned helpers subtree, including runtime state and the
# copies install.sh keeps of each asset it replaced
# (<file>.bak.<YYYYmmddHHMMSS>; after a package install these are copies of
# this package's own files). remove keeps all of it: resume after remove needs
# the sealed config beside the retained identity. /var/lib/aegis-install
# (guard receipts, release floor) is never touched here.
PURGE_ROOT = Path('/')
CLIENT_PURGE_TREES = ('etc/aegis/client', 'var/lib/aegis-client', 'var/log/aegis-client',
                      'usr/local/lib/aegis/helpers')
CLIENT_PURGE_EMPTY_DIRS = ('usr/local/lib/aegis',)
# A killed purge leaves its private quarantine beside the tree it erased. The
# same purge continues with that tree's owners; nothing else has that name there.
CLIENT_QUARANTINES = {'etc/aegis': 'etc/aegis/client', 'var/lib': 'var/lib/aegis-client',
                      'usr/local/lib/aegis': 'usr/local/lib/aegis/helpers',
                      'var/lib/aegis-install': 'var/lib/aegis-install',
                      'etc/systemd/system': 'etc/systemd/system',
                      'var/lib/aegis-identity': 'var/lib/aegis-identity',
                      'var/lib/aegis-gateway-recovery': 'var/lib/aegis-gateway-recovery'}
QUARANTINE = re.compile(r'\.aegis-quarantine-[0-9a-f]{24}')
CLIENT_BACKUP_FILES = ('usr/bin/aegis-client', 'etc/default/aegis-client')
CLIENT_BACKUP_UNITS = ('aegis-client.service', 'aegis-device-egress-guard.service',
                       'aegis-wide.service', 'aegis-wide-tun-firewall.service',
                       'aegis-legacy-tun-guard.service', 'aegis-client-capture.service')
INSTALL_BACKUP = re.compile(r'(.+)\.bak\.[0-9]{14}')
# The passive removal fence already requires the installer's state directory
# (guard records, receipts, relay intents) and its client unit to be gone. If
# either is back, an installer-activated client or its guard recovery may still
# need these files; a selected relay keeps its separately reviewed teardown.
# Each refuses before deletion.
CLIENT_PURGE_BLOCKERS = (
    'var/lib/aegis-install/client',
    'etc/systemd/system/aegis-client.service',
    # F20: the installer-rendered capture owner and its worker drop-in.
    'etc/systemd/system/aegis-client-capture.service',
    'etc/systemd/system/aegis-client.service.d/15-capture-privsep.conf',
    'usr/local/lib/aegis/aegis-relay-geneva-profile.sh',
    'etc/systemd/system/aegis-client.service.d/25-relay-geneva-profile.conf',
    'run/aegis-relay-geneva')


def _client_backup_names():
    """Directory -> exact client base names: this payload plus rendered client assets."""
    units = {name.rsplit('/', 1)[1] for name in EXPECTED['files']
             if name.startswith('etc/systemd/system/')}
    files = [name for name in EXPECTED['files']
             if not name.startswith(('etc/systemd/system/', 'usr/local/lib/aegis/'))]
    files.extend(CLIENT_BACKUP_FILES)
    for unit in (*units, *CLIENT_BACKUP_UNITS):
        files.extend(('etc/systemd/system/' + unit, 'usr/lib/systemd/system/' + unit))
    names = {}
    for name in files:
        parent, base = name.rsplit('/', 1)
        names.setdefault(parent, set()).add(base)
    return names


def preflight_client_installation():
    """Return a complete, read-only client cleanup plan or refuse it.

    Each tree must be absent or a real directory; its identity is retained for
    an fd-relative, symlink-attack-resistant removal. A backup has an exact
    client base name, a 14-digit stamp, as a regular file of this owner. A link,
    a directory or another owner's file of that name stays for verify to report.
    """
    for name in CLIENT_PURGE_BLOCKERS:
        if _relative_lstat(name) is not None:
            raise ValueError('AEGIS removal refused: /' + name + ' remains; its recovery or '
                             'teardown comes first. The client files were kept.')
    trees = []
    for name in CLIENT_PURGE_TREES:
        path = PURGE_ROOT / name
        info = _relative_lstat(name)
        if info is not None and not stat.S_ISDIR(info.st_mode):
            raise ValueError('AEGIS removal refused: /' + name + ' is not a directory. '
                             'The client files were kept.')
        if info is not None:
            if not _client_tree_owner_ok(name, info):
                raise ValueError('AEGIS removal refused: /' + name +
                                 ' has unsafe ownership or permissions. The client files were kept.')
            trees.append((name, info))
    for parent in CLIENT_QUARANTINES:
        if _relative_lstat(parent) is None:
            continue
        for entry in sorted(filter(QUARANTINE.fullmatch, os.listdir(PURGE_ROOT / parent))):
            info = _relative_lstat(parent + '/' + entry)
            if (not stat.S_ISDIR(info.st_mode) or not _owned_identity(info) or
                    stat.S_IMODE(info.st_mode) != 0o700):
                raise ValueError('AEGIS removal refused: /' + parent + '/' + entry +
                                 ' is not a private quarantine. The client files were kept.')
            trees.append((parent + '/' + entry, info))
    # A log staging may hold a tree that replaced ours: name it, never erase it.
    for path in sorted((PURGE_ROOT / 'var').glob('.aegis-purge-*')):
        print('AEGIS: an interrupted purge left /var/%s; check and remove it.' % path.name, file=sys.stderr)
    need(shutil.rmtree.avoids_symlink_attacks)
    empty_dirs = []
    for name in CLIENT_PURGE_EMPTY_DIRS:
        path = PURGE_ROOT / name
        info = _relative_lstat(name)
        if info is not None and not stat.S_ISDIR(info.st_mode):
            raise ValueError('AEGIS removal refused: /' + name + ' is not a directory. '
                             'The client files were kept.')
        if info is not None:
            if (not _owned_identity(info) or stat.S_IMODE(info.st_mode) & 0o022 or
                    set(entry.name for entry in path.iterdir()) - {'helpers'} -
                    {tree.rpartition('/')[2] for tree, _info in trees
                     if tree.rpartition('/')[0] == name}):
                raise ValueError('AEGIS removal refused: /' + name +
                                 ' contains foreign or unsafe entries. The client files were kept.')
            empty_dirs.append(path)
    backups = []
    for parent, bases in sorted(_client_backup_names().items()):
        directory = PURGE_ROOT / parent
        parent_info = _relative_lstat(parent)
        if parent_info is None:
            continue
        if not stat.S_ISDIR(parent_info.st_mode):
            raise ValueError('AEGIS removal refused: /' + parent +
                             ' is not a directory. The client files were kept.')
        fd = _open_relative_dir(parent)
        try:
            for entry in sorted(os.listdir(fd)):
                match = INSTALL_BACKUP.fullmatch(entry)
                if match is None or match.group(1) not in bases:
                    continue
                info = os.stat(entry, dir_fd=fd, follow_symlinks=False)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                        not _owned_identity(info)):
                    raise ValueError('AEGIS removal refused: /' + parent + '/' + entry +
                                     ' is not an owned regular file. The client files were kept.')
                backups.append((parent, entry))
        finally:
            os.close(fd)
    return trees, empty_dirs, backups


# CHG-2026-11-14-32: the same fail-closed removal as every other AEGIS purge,
# run in a private namespace (this module has its own Refused).
FAIL_CLOSED_REMOVAL = r'''# >>> AEGIS fail-closed tree removal (CHG-2026-11-14-21 D3, CHG-2026-11-14-30)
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
'''
FS = {'__name__': 'aegis_fail_closed_removal'}
exec(compile(FAIL_CLOSED_REMOVAL, '<fail-closed tree removal>', 'exec'), FS)
MOUNT_TABLE = FS['MOUNTINFO']


def _purge_open_tree(fd, last=None, any_link=True, shown='/', quarantine_parent=None):
    """Empty an opened tree with st_dev/st_ino re-checked at every level.

    The reviewed client rule stays: a link is removed and never followed
    (any_link); the boot policy's private trees admit none. `last` names a
    leaf removed only after everything else, so an interrupted erase keeps it
    as long as anything it describes remains. Every entry goes through a
    private quarantine in quarantine_parent (a root-owned directory closed to
    group and others on the tree's device); directories below the tree belong
    to root or the tree's documented service account (CHG-2026-11-14-32).
    """
    if quarantine_parent is None:
        raise ValueError('AEGIS removal refused: no private quarantine for ' + shown)
    dev = os.fstat(fd).st_dev
    try:
        quarantine = FS['open_quarantine'](quarantine_parent, dev)
        try:
            FS['erase_open'](fd, dev, shown, (), any_link, last, FS['owners_for'](shown[1:]),
                             quarantine)
        except BaseException:
            try:
                FS['close_quarantine'](quarantine_parent, quarantine)
            except (FS['Refused'], OSError):
                pass
            raise
        FS['close_quarantine'](quarantine_parent, quarantine)
    except FS['Refused'] as error:
        raise ValueError('AEGIS removal refused: %s; purge refused' % error) from None


def _stage_client_log(parent, leaf, expected):
    """Move the log tree under a protected same-device parent before removal."""
    varfd = _open_relative_dir('var')
    stagefd = None
    created = moved = False
    stage_name = '.aegis-purge-' + secrets.token_hex(16)
    try:
        if os.fstat(parent).st_dev != os.fstat(varfd).st_dev:
            raise ValueError('AEGIS log purge has no same-device protected staging; purge refused')
        os.mkdir(stage_name, 0o700, dir_fd=varfd)
        created = True
        stagefd = os.open(stage_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                          os.O_CLOEXEC, dir_fd=varfd)
        os.rename(leaf, leaf, src_dir_fd=parent, dst_dir_fd=stagefd)
        moved = True
        named = os.stat(leaf, dir_fd=stagefd, follow_symlinks=False)
        if (named.st_dev, named.st_ino) != (expected.st_dev, expected.st_ino):
            raise ValueError('AEGIS log tree changed during staging; unexpected tree preserved at '
                             '/var/' + stage_name + '/' + leaf)
        return varfd, stagefd, stage_name
    except BaseException as error:
        if stagefd is not None:
            os.close(stagefd)
        if created and not moved:
            os.rmdir(stage_name, dir_fd=varfd)
        os.close(varfd)
        if (moved and isinstance(error, Exception) and
                not isinstance(error, ValueError)):
            raise ValueError('AEGIS log purge interrupted after staging; tree preserved at '
                             '/var/' + stage_name + '/' + leaf) from error
        raise


def purge_client_installation(plan=None):
    """Remove the client residue described by a successful global preflight."""
    trees, empty_dirs, backups = preflight_client_installation() if plan is None else plan
    opened = []
    stage = None
    stage_removed = False
    log_parent = None
    log_reappeared = False
    try:
        # Bind every tree before deleting anything. In particular /var/log may
        # be root:syslog 0775, so its leaf name can change after preflight.
        for name, expected in trees:
            parent, leaf = _open_relative_parent(name)
            try:
                fd = os.open(leaf, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                             os.O_CLOEXEC, dir_fd=parent)
                try:
                    actual = os.fstat(fd)
                    if (not _client_tree_owner_ok(name, actual) or
                            any(getattr(actual, key) != getattr(expected, key)
                                for key in ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode'))):
                        raise ValueError('AEGIS removal tree changed after preflight; purge refused')
                    opened.append((name, parent, leaf, fd, expected))
                except BaseException:
                    os.close(fd)
                    raise
            except BaseException:
                os.close(parent)
                raise
        for name, parent, leaf, _fd, expected in opened:
            if name == 'var/log/aegis-client':
                log_parent = parent
                stage = _stage_client_log(parent, leaf, expected)
                break
        for name, parent, leaf, fd, expected in opened:
            if name == 'var/log/aegis-client':
                _varfd, parent, _stage_name = stage
            # The quarantine holds what its neighbour tree held: same owners.
            tree = CLIENT_QUARANTINES[name.rpartition('/')[0]] if QUARANTINE.fullmatch(leaf) else name
            _purge_open_tree(fd, shown='/' + tree, quarantine_parent=parent)
            named = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
            if (named.st_dev, named.st_ino) != (expected.st_dev, expected.st_ino):
                raise ValueError('AEGIS removal tree changed during purge; purge refused')
            os.rmdir(leaf, dir_fd=parent)
        if stage is not None:
            try:
                os.stat('aegis-client', dir_fd=log_parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                log_reappeared = True
                raise ValueError('AEGIS log name reappeared during purge; foreign path preserved at '
                                 '/var/log/aegis-client')
            varfd, _stagefd, stage_name = stage
            os.rmdir(stage_name, dir_fd=varfd)
            stage_removed = True
    except Exception as error:
        if stage is not None and not stage_removed:
            _varfd, _stagefd, stage_name = stage
            reason = ('AEGIS log name reappeared; foreign path preserved at '
                      '/var/log/aegis-client; ' if log_reappeared else
                      'AEGIS purge interrupted; ')
            raise ValueError(reason + 'protected staging retained at '
                             '/var/' + stage_name) from error
        raise
    finally:
        for _name, parent, _leaf, fd, _expected in opened:
            os.close(fd)
            os.close(parent)
        if stage is not None:
            varfd, stagefd, _stage_name = stage
            os.close(stagefd)
            os.close(varfd)
    for path in empty_dirs:
        path.rmdir()
    for directory, entry in backups:
        fd = _open_relative_dir(directory)
        try:
            info = os.stat(entry, dir_fd=fd, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                    not _owned_identity(info)):
                raise ValueError('AEGIS removal target changed after preflight; purge refused')
            os.unlink(entry, dir_fd=fd)
        finally:
            os.close(fd)


# CHG-2026-11-14-21 (D2): the explicit boot policy (install.sh initrd-policy apply) installs a
# dracut drop-in, an initrd gate module and two kernel hooks (classic: an initramfs-tools hook)
# that execute the packaged aegis_initrd_policy.py, which dpkg deletes before postrm. prerm
# keeps a private copy of the helper generation the owner manifest records (the published
# copies, or a copy already saved beside the backups) and runs
# its 'uninstall' (owned files out, ordinary initrd back, reverse checks) before any step of
# the guard teardown; postrm remove repeats it for an owner prerm did not end; postrm purge
# erases the backups, archives, the copy and the lock. A reinstall of full-wide applies it anew.
# Fail closed (c1u26-a3, 17 Nov): checks run before the guard disarms, a prerm refusal re-arms
# it, a refusal with the guard down says protection is off, and the public wrapper runs 'prerm
# boot-policy-end' before its guard recovery. The helper only goes forward: a refusal after its
# first deletion says so.
#
# Ownership evidence never depends on the manifest alone (Reviewer_a review, 14
# Nov): every path a dracut or classic generation owns, AEGIS candidates and
# quarantined images in /boot, and private initrd copies. Material without an
# owner manifest cannot be uninstalled or reverse-checked, so prerm (before any
# change) and postrm (before the first deletion) refuse it.
BOOT_INSTALL = 'var/lib/aegis-install'
BOOT_BACKUP = BOOT_INSTALL + '/boot-backup'
BOOT_HELPER = 'purge-helper'
BOOT_HELPER_FILES = ('aegis_initrd_policy.py', 'aegis_initrd_classic.py',
                     'aegis_initrd_classic_editions.json',
                     'aegis_auto_foreign_policy.py', 'aegis_auto_ufw_pins.json')
BOOT_ARCHIVE = re.compile(r'boot-backup-(?:classic-(removed|rolled_back)|removed)-[0-9a-f]{24}')
BOOT_LOCK = 'initrd-policy.lock'
BOOT_UNINSTALL_TIMEOUT = 1800
# Pinned to policy_files()/previous_policy_files()/classic owned_policy_files()
# plus the GRUB refusal by a contract test.
BOOT_POLICY_PATHS = (
    'etc/dracut.conf.d/99-aegis-no-initrd-network.conf',
    'usr/lib/dracut/modules.d/99aegis-initrd-gate',
    'etc/kernel/postinst.d/zy-aegis-initrd-assess',
    'etc/kernel/postinst.d/00-aegis-initrd-space',
    'etc/default/grub.d/99-aegis-initrd-refusal.cfg',
    'etc/initramfs-tools/hooks/zz-aegis-classic-network-policy',
    'var/lib/aegis-install/initrd-classic-source.json',
    'usr/lib/aegis/initrd-policy',
)
# AEGIS build/restore/rollback candidates and quarantined images in /boot.
BOOT_IMAGE_RESIDUE = re.compile(r'\.aegis-.+|initrd\.img-.+\.aegis-refused(?:-[0-9a-f]{16})?')
BOOT_REMOVED_NOTICE = ('AEGIS: the networkless boot policy was uninstalled with the package; '
                       'ordinary initrd images, with their early network, are back. Its private '
                       'backups stay until purge. Before installing full-wide again, apply the '
                       'policy anew (initrd-policy apply, reboot, verify --boot).')

BOOT_PART_WAY = ('AEGIS removal refused: the boot policy uninstall refused part-way: its owned policy '
                 'files are %s, so a new kernel gets an ordinary initrd and a kernel whose image was '
                 'already regenerated or restored boots with its early network. The private backups '
                 'were kept. Before the next reboot, fix the cause above, then remove again (that '
                 'finishes the policy removal) or, to keep the networkless boot, run the release '
                 'bundle\'s install.sh initrd-policy rollback and initrd-policy apply --opt-in, then '
                 'reboot. The client files were kept.')


def _boot_private_dir(info):
    return (stat.S_ISDIR(info.st_mode) and _owned_identity(info) and
            stat.S_IMODE(info.st_mode) == 0o700)


# CHG-2026-11-26-REMOVAL-AFTER-UPDATE: scripts/lib/boot-removal-generation.inc
# is spliced here. The build keeps the fragment only when its SHA-256 matches.
AEGIS_BOOT_REMOVAL_GENERATION = None


def _owned_boot_archive(name):
    """A classic archive is AEGIS's only while the live owner manifest lists its exact name."""
    match = BOOT_ARCHIVE.fullmatch(name)
    if not match or match[1] is None:
        return bool(match)
    listed = _boot_manifest_phase('histories')
    return type(listed) is list and name in listed


def _boot_manifest_phase(key='phase'):
    """None without an owner manifest; its phase otherwise ('' when unreadable)."""
    relative = BOOT_BACKUP + '/manifest.json'
    if _relative_lstat(relative) is None:
        return None
    parent, leaf = _open_relative_parent(relative)
    try:
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=parent)
        try:
            info = os.fstat(fd)
            raw = os.read(fd, (1 << 20) + 1) if stat.S_ISREG(info.st_mode) else b''
        finally:
            os.close(fd)
    finally:
        os.close(parent)
    try:
        value = json.loads(raw.decode('utf-8')).get(key)
    except (UnicodeError, ValueError, AttributeError):
        return ''
    return value if isinstance(value, str) or key != 'phase' else ''


def _boot_listing(relative):
    """Names in a root-owned directory, or () when it is absent or not a directory."""
    info = _relative_lstat(relative)
    if info is None or not stat.S_ISDIR(info.st_mode):
        return ()
    fd = _open_relative_dir(relative)
    try:
        return tuple(sorted(os.listdir(fd)))
    finally:
        os.close(fd)


def boot_policy_evidence(*, copies):
    """Owned boot-policy material present on the host, read without the manifest."""
    found = [name for name in BOOT_POLICY_PATHS if _relative_lstat(name) is not None]
    found += ['boot/' + name for name in _boot_listing('boot') if BOOT_IMAGE_RESIDUE.fullmatch(name)]
    if copies:
        found += [BOOT_BACKUP + '/' + name for name in _boot_listing(BOOT_BACKUP)
                  if name not in ('manifest.json', '.aegis-tmp-278815cad5defda5df1744a83d7ffdb9')]
    return found


def boot_policy_owner():
    """True while a policy owner needs its uninstall; refuses orphan material.

    No manifest: any owned path, /boot candidate or private initrd copy is an
    orphan that no helper can reverse-check, so removal refuses before any
    change. A 'removed' owner must have no policy files left.
    """
    phase = _boot_manifest_phase()
    if phase is None:
        found = boot_policy_evidence(copies=True)
        if found:
            raise ValueError('AEGIS removal refused: boot policy material remains without its owner '
                             'manifest (/' + ', /'.join(found[:4]) + (', ...' if len(found) > 4 else '') +
                             '). Restore /' + BOOT_BACKUP + '/manifest.json or follow the boot policy '
                             'recovery, then remove again. The client files were kept.')
        return False
    if phase == 'removed':
        found = boot_policy_evidence(copies=False)
        if found:
            raise ValueError('AEGIS removal refused: the removed boot policy owner still has policy '
                             'files (/' + ', /'.join(found[:4]) + '). The client files were kept.')
        return False
    return True


def preflight_boot_policy():
    """Bind the boot policy material; refuse orphans and an owner without its helper."""
    owner = boot_policy_owner()
    install = _relative_lstat(BOOT_INSTALL)
    if install is None:
        return None
    if (not stat.S_ISDIR(install.st_mode) or not _owned_identity(install) or
            stat.S_IMODE(install.st_mode) & 0o022):
        raise ValueError('AEGIS removal refused: /' + BOOT_INSTALL + ' has unsafe ownership. '
                         'The client files were kept.')
    fd = _open_relative_dir(BOOT_INSTALL)
    try:
        trees, files = [], []
        for name in sorted(os.listdir(fd)):
            if name == 'boot-backup' or _owned_boot_archive(name):
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if not _boot_private_dir(info):
                    raise ValueError('AEGIS removal refused: /' + BOOT_INSTALL + '/' + name +
                                     ' is not a private root directory. The client files were kept.')
                trees.append((name, info))
            elif name == BOOT_LOCK:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                        not _owned_identity(info)):
                    raise ValueError('AEGIS removal refused: /' + BOOT_INSTALL + '/' + BOOT_LOCK +
                                     ' is not a regular root file. The client files were kept.')
                files.append((name, info))
    finally:
        os.close(fd)
    if owner and not _retained_boot_helper_ok():
        raise ValueError('AEGIS removal refused: the boot policy remains but its retained helper '
                         'is missing or changed. Run the release bundle\'s install.sh '
                         'initrd-policy uninstall, then purge again. The client files were kept.')
    return {'owner': owner, 'trees': trees, 'files': files}


def uninstall_boot_policy(plan):
    """Remove the owned dracut/classic policy with the retained helper."""
    if plan is None or not plan['owner']:
        return False
    helper = PURGE_ROOT / BOOT_BACKUP / BOOT_HELPER / 'aegis_initrd_policy.py'
    if not _retained_boot_helper_ok():
        raise ValueError('AEGIS removal refused: the retained boot policy helper changed. '
                         'The client files were kept.')
    inherited = os.environ.get('AEGIS_BOOT_POLICY_INSTALL_FD')
    descriptors = () if inherited is None else (int(inherited),)
    arguments = [] if inherited is None else ['--inherited-install-fd', str(int(inherited))]
    done = subprocess.run(['/usr/bin/python3', '-I', '-B', str(helper), 'uninstall', *arguments],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=BOOT_UNINSTALL_TIMEOUT,
                          env={**os.environ, 'AEGIS_BOOT_POLICY_REMOVAL': 'package'},
                          pass_fds=descriptors, check=False)
    if done.returncode != 0:
        detail = (done.stderr or b'')[-2000:].decode('utf-8', 'replace').strip()
        if detail:
            print(detail, file=sys.stderr)
        left = ', /'.join(name for name in BOOT_POLICY_PATHS if _relative_lstat(name) is not None)
        if _boot_manifest_phase() == 'uninstalling':
            raise ValueError(BOOT_PART_WAY % ('partly removed (/%s remain)' % left if left else 'removed'))
        raise ValueError('AEGIS removal refused: the boot policy uninstall refused; its owned '
                         'files and private backups were kept. The client files were kept.')
    boot_policy_owner()  # residue refuses here, while the guard is still armed
    return True


def purge_boot_policy(plan):
    """Erase the private backups, archives, retained helper and lock fd-relative."""
    if plan is None:
        return
    fd = _open_relative_dir(BOOT_INSTALL)
    try:
        # Archives first; the live backup last and its manifest last of all, so
        # an interrupted erase never leaves copies without their manifest.
        for name, expected in sorted(plan['trees'], key=lambda row: row[0] == 'boot-backup'):
            try:
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                                os.O_CLOEXEC, dir_fd=fd)
            except FileNotFoundError:
                continue
            try:
                opened = os.fstat(child)
                if (opened.st_dev, opened.st_ino) != (expected.st_dev, expected.st_ino):
                    raise ValueError('AEGIS boot policy backup changed after preflight; purge refused')
                _purge_open_tree(child, last='manifest.json', any_link=False,
                                 shown='/' + BOOT_INSTALL + '/' + name, quarantine_parent=fd)
            finally:
                os.close(child)
            os.rmdir(name, dir_fd=fd)
        for name, expected in (*plan['files'], (BOOT_LOCK, None)):
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if expected is None:
                # The uninstall above opened the lock after preflight.
                if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and _owned_identity(info)):
                    raise ValueError('AEGIS removal refused: /' + BOOT_INSTALL + '/' + BOOT_LOCK +
                                     ' is not a regular root file. The client files were kept.')
            elif (info.st_dev, info.st_ino) != (expected.st_dev, expected.st_ino):
                raise ValueError('AEGIS boot policy lock changed after preflight; purge refused')
            os.unlink(name, dir_fd=fd)
    finally:
        os.close(fd)


def preflight_fail_closed(client, gateway, receipts, boot):
    """CHG-2026-11-14-32: a mount at or under any purge tree, or a tree on
    another device than its parent, refuses before the first deletion."""
    trees = [(name, True) for name, _info in client[0]]
    if _relative_lstat(_relative_name(IDENTITY)) is not None:
        trees.append((_relative_name(IDENTITY), False))
    trees += [('var/lib/' + name, True) for name, _info in receipts]
    trees += [(_relative_name(entry), False) for entry in gateway[0]]
    if boot is not None:
        trees += [(BOOT_INSTALL + '/' + name, False) for name, _info in boot['trees']]
    plans = []
    try:
        points = FS['mount_points'](MOUNT_TABLE)
        real_root = os.path.realpath(str(PURGE_ROOT))
        for relative, copy in trees:
            plan = FS['inspect'](str(PURGE_ROOT), relative, points, real_root, True, (),
                                 ('var/log',), copy)
            if plan is not None:
                plans.append(plan)
    except (FS['Refused'], OSError, RecursionError) as error:
        raise ValueError('AEGIS removal refused: %s. The client files were kept.' % error) from None
    finally:
        for plan in plans:
            FS['release'](plan)


def preflight_purge():
    """Finish every refusal-capable check before deleting the first file."""
    identity = preflight_device_identity()
    client = preflight_client_installation()
    gateway = preflight_gateway_retained()
    receipts = preflight_completed_receipts()
    created = preflight_created_parents()
    boot = preflight_boot_policy()
    preflight_fail_closed(client, gateway, receipts, boot)
    return identity, client, gateway, receipts, created, boot


def postrm_cleanup(action):
    if action == 'remove':
        # Removed state: no kernel hook or dracut drop-in may call the deleted
        # helper. postrm purge after this finds a 'removed' owner.
        if uninstall_boot_policy(preflight_boot_policy()):
            print(BOOT_REMOVED_NOTICE, file=sys.stderr)
    if action == 'purge':
        plans = preflight_purge()
        uninstall_boot_policy(plans[5])
        purge_client_installation(plans[1])
        erase_device_identity(plans[0])
        purge_completed_receipts(plans[3])
        purge_boot_policy(plans[5])
        purge_gateway_retained(plans[2])
        remove_created_parents(plans[4])
    if action == 'purge' and Path('/usr/bin/systemd-tmpfiles').is_file():
        subprocess.run(['/usr/bin/systemd-tmpfiles', '--remove',
                        '/usr/lib/tmpfiles.d/aegis-client.conf'], timeout=15,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    if Path('/usr/bin/systemctl').is_file():
        subprocess.run(['/usr/bin/systemctl', 'daemon-reload'], timeout=15,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    if action in ('remove', 'purge'):
        finish_removal_residue()


def end_boot_policy(plan):
    """prerm: inverse finishes while the guard and package files remain."""
    if uninstall_boot_policy(plan):
        print(BOOT_REMOVED_NOTICE, file=sys.stderr)


TEARDOWN_STARTED = False
GUARD_TABLES = ('aegis_device_guard', 'aegis_legacy_tun_guard')


def guard_table_present():
    """Whether an AEGIS guard table is in the kernel; None when nft cannot say."""
    try:
        done = subprocess.run(['/usr/sbin/nft', 'list', 'tables'], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    names = {row.split()[-1] for row in done.stdout.decode('ascii', 'replace').splitlines() if row.split()}
    return None if done.returncode != 0 else any(name in names for name in GUARD_TABLES)


def protection_off_notice():
    """A refusal after a teardown (prerm's, or the wrapper's: its journal) is not 'nothing happened'."""
    if HOOK == 'prerm' and not TEARDOWN_STARTED and not Path('/var/lib/aegis-auto-uninstall').exists():
        return None
    present = guard_table_present()
    if present:
        return None
    state = ('the AEGIS egress guard state could not be read; protection is unverified'
             if present is None else 'no AEGIS egress guard is armed')
    files = ('dpkg has already deleted the package program files; check the client service '
             'state.' if HOOK == 'postrm' else 'the package stays installed; check the client '
             'service state with systemctl is-active aegis-client.service.')
    return ('AEGIS removal needs attention: ' + state + '; ' + files +
            ' Keep the device off untrusted networks, then either fix the cause above and '
            'remove again, or reinstall the package (apt install --reinstall aegis-client) '
            'and review the client service state.')


UPGRADE_HANDOFFS = (Path('/var/lib/aegis-install/client/client-restart-handoff.json'),
                    Path('/var/lib/aegis-install/client/client-upgrade-handoff.json'))


def clear_upgrade_handoff():
    for path in UPGRADE_HANDOFFS:
        try:
            path.unlink()
        except FileNotFoundError:
            pass


def main():
    global TEARDOWN_STARTED
    action = sys.argv[1] if len(sys.argv) > 1 else ''
    if HOOK == 'prerm' and action == 'boot-policy-end':  # wrapper purge, guard still armed
        need(sys.platform == 'linux' and os.geteuid() == 0)
        retain_boot_policy_helper()
        return end_boot_policy(preflight_boot_policy())
    if HOOK == 'postrm' and action == 'abort-upgrade':
        # dpkg runs this after the new preinst or the unpack failed, once the
        # previous files are restored: the window that preinst armed ends.
        # failed-upgrade is not an end: dpkg continues to configure, whose
        # postinst removes the record on exit.
        clear_upgrade_handoff()
        return
    if HOOK == 'postrm' and action == 'abort-install':
        # The preinst or the first unpack failed: a shared parent that this
        # preinst created goes again while it is empty.
        remove_created_parents(preflight_created_parents())
        return
    if action not in (('remove', 'deconfigure') if HOOK == 'prerm' else ('remove', 'purge')):
        return
    # Deconfiguration does not imply package deletion and has no matching
    # removal completion. Refuse before publishing intent or stopping a unit.
    need(not (HOOK == 'prerm' and action == 'deconfigure'))
    need(sys.platform == 'linux' and os.geteuid() == 0)
    boot = None
    if HOOK == 'prerm':
        retain_boot_policy_helper()
        boot = preflight_boot_policy()
    journal = Path('/var/lib/aegis-auto-uninstall')
    if HOOK == 'postrm' and not journal.exists() and not journal.is_symlink():
        postrm_cleanup(action)
        return
    sources = {}
    for name in ('aegis_installer_auto_v2.py', 'aegis_auto_uninstall_journal.py'):
        relative = 'usr/local/lib/aegis/helpers/lib/' + name
        path = Path('/' + relative)
        mode = 0o500
        if HOOK == 'postrm' and not path.exists() and not path.is_symlink():
            path = journal / 'recovery' / name
            mode = 0o600
        sources[name] = (path, source_bytes(path, mode, EXPECTED['files'][relative]['sha256']))
    modules = {}
    for name in ('aegis_auto_uninstall_journal.py', 'aegis_installer_auto_v2.py'):
        path, raw = sources[name]
        module = types.ModuleType('aegis_verified_' + name.removesuffix('.py'))
        module.__file__ = str(path)
        exec(compile(raw, str(path), 'exec'), module.__dict__)
        modules[name] = module
    coordinator = modules['aegis_installer_auto_v2.py']
    coordinator.uninstall_journal.module = modules['aegis_auto_uninstall_journal.py']
    if HOOK == 'prerm':
        # Remove and purge share this hook. Run the closed-first teardown
        # first; the device key stays until postrm sees action purge.
        TEARDOWN_STARTED = True
        coordinator.prepare_package_removal(final_step=lambda: end_boot_policy(boot))
        result = coordinator.passive_package_prerm(EXPECTED)
        if result['state'] != 'active-package-handoff':
            coordinator.call_output(['/usr/bin/systemctl', '--no-reload', 'disable', '--now',
                                     'aegis-client.service'], maximum=4096, timeout=30)
            # F20: the capture owner removes aegis-tun0 and its IPv6 routes
            # when it stops; stop it only after its worker.
            if Path('/etc/systemd/system/aegis-client-capture.service').exists():
                coordinator.call_output(['/usr/bin/systemctl', 'stop',
                                         'aegis-client-capture.service'], maximum=4096, timeout=30)
            coordinator._passive_removal_no_owner()
            coordinator._passive_removal_actors()
            coordinator._passive_removal_recheck_payload(EXPECTED)
    else:
        # Plain purge may archive the live barrier below. Erase the retained
        # key first, so a failed cleanup cannot advertise purge completion.
        if action == 'purge':
            postrm_cleanup(action)
        coordinator.passive_package_postrm(EXPECTED, action)
        if action != 'purge':
            postrm_cleanup(action)
        else:
            # The archive rename cleared the live barrier atomically. Purge
            # then erases that completed copy; an interrupted erase leaves a
            # non-barrier copy that the next purge removes.
            purge_completed_receipts()


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        source, line = 'hook', 0
        trace = error.__traceback__
        while trace:
            name = Path(trace.tb_frame.f_code.co_filename).name
            if name in ('aegis_installer_auto_v2.py', 'aegis_auto_uninstall_journal.py'):
                source, line = name, trace.tb_lineno
            trace = trace.tb_next
        line = line if 0 <= line <= 99999 else 0
        kind = type(error).__name__
        kind = kind if kind in ('Refused', 'OSError', 'ValueError', 'KeyError', 'TypeError',
                               'FileNotFoundError', 'PermissionError') else 'error'
        text = str(error)
        if text.startswith('AEGIS removal refused:'):
            print(text, file=sys.stderr)
        else:
            print('AEGIS AUTO owner requires typed serial teardown or passive removal recovery; refused',
                  file=sys.stderr)
        print('AEGIS_PACKAGE_REMOVAL_REFUSED source=%s line=%d class=%s' % (source, line, kind),
              file=sys.stderr)
        notice = protection_off_notice()
        if notice:
            print(notice, file=sys.stderr)
        sys.exit(1)
PY_REMOVAL
  python3 -I -B - "$path" "$operation" "$ROOT/scripts/lib/boot-removal-generation.inc" <<'PY'
import hashlib
import sys
from pathlib import Path
path = Path(sys.argv[1])
operation = sys.argv[2]
fragment = Path(sys.argv[3]).read_text()
assert operation in ('prerm', 'postrm')
body = path.read_text()
marker = 'AEGIS_BOOT_REMOVAL_GENERATION = None\n'
assert body.count('AEGIS_REMOVAL_HOOK') == 1 and body.count(marker) == 1
FRAGMENT_SHA256 = '2daed46d43de13f1051782f9ea7919231f68c795495d0f91e1a09dbfff9678c3'
assert hashlib.sha256(fragment.encode()).hexdigest() == FRAGMENT_SHA256
path.write_text(body.replace('AEGIS_REMOVAL_HOOK', operation).replace(marker, fragment, 1))
PY
  chmod 0755 "$path"
}

# The client preinst runs while the old installed helper and binary still
# exist.  Embed the exact incoming protected payload, so a V2 successor for a
# different release cannot authorize dpkg to replace these files.
write_client_upgrade_roster() {
  local stage_dir="$1" debian_dir="$2"
  python3 -I -B - "$ROOT" "$stage_dir" "$debian_dir" "$VERSION" <<'PY'
import hashlib
import json
import pathlib
import re
import stat
import sys

source, staged, debian = map(pathlib.Path, sys.argv[1:4])
builder = (source / 'scripts/build-split-deb-packages.sh').read_text()
def roster(name):
    match = re.search(r'^' + re.escape(name) + r'=\(\n(.*?)^\)', builder,
                      re.MULTILINE | re.DOTALL)
    assert match is not None
    result = re.findall(r'^\s+"([A-Za-z0-9_./@-]+)"$', match.group(1), re.MULTILINE)
    assert result and len(result) == len(set(result))
    return result

paths = ['usr/local/bin/aegis-client', 'usr/local/bin/aegis-debian13', *roster('CLIENT_PROTECTED_HELPER_PATHS'),
         *roster('CLIENT_AUTO_UNIT_PATHS')]
manifest = {}
for relative in paths:
    file = staged / relative
    assert file.is_file() and not file.is_symlink()
    if relative in ('usr/local/bin/aegis-client', 'usr/local/bin/aegis-debian13'):
        original = file
    elif relative == 'usr/local/lib/aegis/helpers/lib/aegis-auto-terminal-hook':
        original = source / 'packaging/systemd/system-shutdown/aegis-auto-terminal-hook'
    elif relative == 'usr/local/lib/aegis/helpers/lib/aegis-client-gateway-slice.conf':
        original = source / 'packaging/systemd/aegis-client-gateway-slice.conf'
    elif relative.startswith('usr/local/lib/aegis/helpers/'):
        original = source / 'scripts' / relative.removeprefix('usr/local/lib/aegis/helpers/')
    else:
        original = source / 'packaging/systemd' / relative.removeprefix('etc/systemd/system/')
    assert original.is_file() and not original.is_symlink()
    # Match auto_v2_retain_public_payload: policy modules are data even
    # when a Git/release archive marks their original source executable.
    policy_data = (relative.startswith('usr/local/lib/aegis/helpers/lib/') and
                   relative.endswith(('.py', '.json')))
    manifest[relative] = {'sha256': hashlib.sha256(file.read_bytes()).hexdigest(),
                          'mode': stat.S_IMODE(file.stat().st_mode),
                          'retained_mode': (0o444 if policy_data else
                                            (0o555 if original.stat().st_mode & 0o111 else 0o444))}
install = hashlib.sha256((source / 'install.sh').read_bytes()).hexdigest()
data = json.dumps({'files': manifest, 'install_sha256': install},
                  sort_keys=True, separators=(',', ':'))
for name in ('preinst', 'postinst', 'prerm', 'postrm'):
    path = debian / name
    body = path.read_text()
    assert body.count('AEGIS_INCOMING_ROSTER_JSON') == 1
    selected = (json.dumps({'files': manifest, 'install_sha256': install,
                           'package_version': sys.argv[4]}, sort_keys=True, separators=(',', ':'))
                if name in ('prerm', 'postrm') else data)
    body = body.replace('AEGIS_INCOMING_ROSTER_JSON', repr(selected))
    body = body.replace("SETTLE = ''\n", 'SETTLE = %r\n' % (source / 'packaging/debian/client-preinst-settle.sh').read_text()) if "SETTLE = ''\n" in body else body
    if name == 'postinst':
        assert body.count('AEGIS_RESUME_INSTALL_SHA256') == 1
        body = body.replace('AEGIS_RESUME_INSTALL_SHA256', repr(install))
    path.write_text(body)
PY
}

write_client_preinst() {
  local path="$1"
  cat > "$path" <<'PY'
#!/usr/bin/python3 -I
"""Refuse V2 package replacement without the old source's stopped successor."""
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import ctypes
import secrets
import time

EXPECTED = json.loads(AEGIS_INCOMING_ROSTER_JSON)
ACTION = sys.argv[1] if len(sys.argv) > 1 else ''
# Two records name the running client before dpkg replaces the binary it executes
# (10 Nov: an assessment during unpack found a deleted inode, sticky drift).
# 1. The guard's restart record, same path and schema as the postinst restart.
#    The previous release's monitor admits only it and no span above 90 s.
# 2. A record bound to this package run: valid only while the frontend that
#    runs this preinst (apt, or dpkg itself) still holds the dpkg frontend lock,
#    on this boot, and never past a hard cap. apt unpacks every package, runs
#    triggers and only then configures, minutes later; this release's reader
#    keeps the window across that whole run and closes it when the run ends.
UPGRADE_HANDOFF = '/var/lib/aegis-install/client/client-restart-handoff.json'
UPGRADE_WINDOW = '/var/lib/aegis-install/client/client-upgrade-handoff.json'
UPGRADE_HANDOFF_WINDOW_NS = 90 * 10**9
UPGRADE_WINDOW_CAP_NS = 30 * 60 * 10**9
FRONTEND_LOCK = '/var/lib/dpkg/lock-frontend'
# The unit's ControlGroup as PID1 reports it: system.slice, or the B-14
# gateway's aegisgateway.slice. Never a fixed slice.
CLIENT_CONTROL_GROUP = re.compile(r'/(?:[A-Za-z0-9_.@:-]+/)*aegis-client\.service')
READ_ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C', 'LC_ALL': 'C'}
HANDOFF_ARMED = []

def need(value):
    if not value:
        raise ValueError('protected V2 package transition refused')

def read_small(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        raw = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    need(0 < len(raw) <= limit)
    return raw.decode('ascii')

def proc_fields(pid):
    fields = read_small('/proc/%d/stat' % pid, 8192).rsplit(')', 1)[-1].split()
    need(len(fields) >= 20 and re.fullmatch(r'[1-9][0-9]{0,19}', fields[19]) and
         re.fullmatch(r'[0-9]{1,8}', fields[1]))
    return fields

def running_client():
    """The installed client's main process as dpkg finds it, or None."""
    try:
        run_dir = os.stat('/run/systemd/system')
        root = os.stat('/')
        init = os.stat('/proc/1/root')
    except FileNotFoundError:
        return None
    # A chroot with a bind-mounted /run must not name a host process.
    if (not stat.S_ISDIR(run_dir.st_mode) or
            (root.st_dev, root.st_ino) != (init.st_dev, init.st_ino)):
        return None
    shown = subprocess.run(['/usr/bin/systemctl', 'show', 'aegis-client.service',
                            '-p', 'MainPID', '-p', 'ControlGroup', '--no-pager'],
                           capture_output=True, timeout=10, check=False, env=READ_ENV)
    need(shown.returncode == 0 and not shown.stderr and len(shown.stdout) <= 4096)
    fields = {}
    for line in shown.stdout.decode('ascii').splitlines():
        key, sep, value = line.partition('=')
        need(sep and key not in fields)
        fields[key] = value
    need(set(fields) == {'MainPID', 'ControlGroup'} and
         re.fullmatch(r'0|[1-9][0-9]{0,6}', fields['MainPID']))
    pid = int(fields['MainPID'])
    if pid == 0:
        return None
    group = fields['ControlGroup']
    need(1 < pid <= 2**22 and len(group) <= 512 and
         CLIENT_CONTROL_GROUP.fullmatch(group) is not None)
    proc = '/proc/%d/' % pid
    before = proc_fields(pid)
    cgroup = read_small(proc + 'cgroup', 4096)
    exe = os.stat(proc + 'exe')
    binary = os.stat('/usr/local/bin/aegis-client', follow_symlinks=False)
    after = proc_fields(pid)
    need(after[19] == before[19] and cgroup == '0::' + group + '\n' and
         stat.S_ISREG(binary.st_mode) and binary.st_uid == 0 and
         not stat.S_IMODE(binary.st_mode) & 0o022 and binary.st_nlink == 1 and
         exe.st_dev > 0 and exe.st_ino > 0)
    if (exe.st_dev, exe.st_ino) != (binary.st_dev, binary.st_ino):
        # A host left by an earlier failed upgrade: the unit's main process
        # still executes the replaced inode, now unlinked, on the installed
        # binary's filesystem. Name that deleted inode; anything else is not
        # the client this package replaces.
        if not (exe.st_nlink == 0 and exe.st_dev == binary.st_dev):
            sys.stderr.write('aegis-install: aegis-client.service runs an executable that is '
                             'not the installed client; run "systemctl stop '
                             'aegis-client.service" and retry the upgrade\n')
            need(False)
    return {'pid': pid, 'starttime': int(before[19]), 'dev': exe.st_dev,
            'ino': exe.st_ino, 'cgroup': group}

def frontend_holder():
    """The frontend running this preinst, if it holds the dpkg frontend lock.

    apt holds /var/lib/dpkg/lock-frontend for its whole run (dpkg does when
    run alone). Only a POSIX write lock owned by an ancestor of this process
    counts. Inode only: btrfs reports a different device in /proc/locks.
    """
    try:
        lock = os.stat(FRONTEND_LOCK, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not (stat.S_ISREG(lock.st_mode) and lock.st_uid == 0 and lock.st_ino > 0):
        return None
    holders = set()
    for line in read_small('/proc/locks', 1 << 20).splitlines():
        fields = line.split()
        if (len(fields) == 8 and fields[1:4] == ['POSIX', 'ADVISORY', 'WRITE'] and
                re.fullmatch(r'[1-9][0-9]{0,7}', fields[4]) and
                re.fullmatch(r'[0-9a-f]+:[0-9a-f]+:%d' % lock.st_ino, fields[5])):
            holders.add(int(fields[4]))
    pid = os.getpid()
    for _ in range(64):
        if pid <= 1:
            return None
        fields = proc_fields(pid)
        if pid in holders:
            return {'pid': pid, 'starttime': int(fields[19]), 'lock_ino': lock.st_ino}
        pid = int(fields[1])
    return None

def handoff_dir_fd():
    """The client state directory, opened without following or changing it."""
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in UPGRADE_HANDOFF.split('/')[1:-1]:
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                                os.O_CLOEXEC, dir_fd=parent)
            except FileNotFoundError:
                return None
            os.close(parent)
            parent = child
            info = os.fstat(parent)
            need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and
                 not stat.S_IMODE(info.st_mode) & 0o022)
        result, parent = parent, None
        return result
    finally:
        if parent is not None:
            os.close(parent)

def publish_row(parent, path, row):
    """Root-owned 0600, written and renamed atomically in the client directory."""
    raw = (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
    temporary = '.client-restart-handoff-' + secrets.token_hex(8)
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                     os.O_CLOEXEC, 0o600, dir_fd=parent)
        try:
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o600)
            written = 0
            while written < len(raw):
                count = os.write(fd, raw[written:])
                need(count > 0)
                written += count
            os.fsync(fd)
        finally:
            os.close(fd)
        HANDOFF_ARMED.append(path)
        os.replace(temporary, path.rsplit('/', 1)[1], src_dir_fd=parent, dst_dir_fd=parent)
        temporary = None
        os.fsync(parent)
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=parent)
            except OSError:
                pass

def arm_upgrade_handoff():
    """Name the running client before dpkg replaces the binary it executes.

    The monitor admits only that process and its installed successor in the
    same unit while a window lasts; no rule, other holder or boot is admitted.
    """
    client = running_client()
    if client is None:
        return
    parent = handoff_dir_fd()
    if parent is None:
        return
    try:
        boot = read_small('/proc/sys/kernel/random/boot_id', 64).strip()
        need(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot))
        frontend = frontend_holder()
        now = time.monotonic_ns()
        named = {'boot_id': boot, 'unit': 'aegis-client.service',
                 'previous_pid': client['pid'], 'previous_starttime': client['starttime'],
                 'previous_dev': client['dev'], 'previous_ino': client['ino'],
                 'created_monotonic_ns': now}
        if frontend is not None:
            publish_row(parent, UPGRADE_WINDOW, dict(
                named, schema='aegis_client_upgrade_handoff_v1',
                previous_cgroup=client['cgroup'], frontend_pid=frontend['pid'],
                frontend_starttime=frontend['starttime'],
                frontend_lock_ino=frontend['lock_ino'],
                deadline_monotonic_ns=now + UPGRADE_WINDOW_CAP_NS))
        publish_row(parent, UPGRADE_HANDOFF, dict(
            named, schema='aegis_client_restart_handoff_v1',
            deadline_monotonic_ns=now + UPGRADE_HANDOFF_WINDOW_NS))
    finally:
        os.close(parent)

def disarm_upgrade_handoff():
    """A refused preinst ends the windows it armed (postrm abort-upgrade too)."""
    for path in HANDOFF_ARMED:
        try:
            os.unlink(path)
        except OSError:
            pass

def held(path, mode=None):
    parts = pathlib.Path(path).parts
    need(parts and parts[0] == '/' and all(part not in ('.', '..') for part in parts))
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                            os.O_CLOEXEC, dir_fd=parent)
            info = os.fstat(child)
            try:
                need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and
                     not stat.S_IMODE(info.st_mode) & 0o022)
            except BaseException:
                os.close(child)
                raise
            os.close(parent)
            parent = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC |
                     os.O_NONBLOCK, dir_fd=parent)
        info = os.fstat(fd)
        try:
            need(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and
                 info.st_nlink == 1 and info.st_size <= 512 * 1024 * 1024 and
                 (mode is None or stat.S_IMODE(info.st_mode) == mode))
            return fd
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(parent)

def control_present():
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in ('var', 'lib', 'aegis-auto', 'control'):
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY |
                                os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            except FileNotFoundError:
                return False
            info = os.fstat(child)
            try:
                need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and
                     not stat.S_IMODE(info.st_mode) & 0o022 and
                     (part != 'control' or stat.S_IMODE(info.st_mode) == 0o700))
            except BaseException:
                os.close(child)
                raise
            os.close(parent)
            parent = child
        return bool(os.listdir(parent))
    finally:
        os.close(parent)

def digest(fd):
    value = hashlib.sha256()
    while chunk := os.read(fd, 65536):
        value.update(chunk)
    return value.hexdigest()

def anchored_digest(path):
    # The old native successor commits these source bytes before package effect.
    fd = held(path, 0o444)
    try:
        before = os.fstat(fd)
        need(0 < before.st_size <= 4 * 1024 * 1024)
        value = digest(fd)
        after = os.fstat(fd)
        named = os.stat(path, follow_symlinks=False)
        keys = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid',
                'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        need(all(getattr(before, key) == getattr(after, key) ==
                 getattr(named, key) for key in keys))
        return value
    finally:
        os.close(fd)

def incoming_source(root):
    for relative, expected in EXPECTED['files'].items():
        if relative in ('usr/local/bin/aegis-client', 'usr/local/bin/aegis-debian13'):
            retained = root + '/bin/' + relative.rsplit('/', 1)[-1]
        elif relative == 'usr/local/lib/aegis/helpers/lib/aegis-auto-terminal-hook':
            retained = root + '/packaging/systemd/system-shutdown/aegis-auto-terminal-hook'
        elif relative.startswith('usr/local/lib/aegis/helpers/'):
            retained = root + '/scripts/' + relative.removeprefix('usr/local/lib/aegis/helpers/')
        elif relative.startswith('etc/systemd/system/'):
            retained = root + '/packaging/systemd/' + relative.removeprefix('etc/systemd/system/')
        else:
            need(False)
        fd = held(retained, expected['retained_mode'])
        try:
            need(digest(fd) == expected['sha256'])
        finally:
            os.close(fd)

def private_json(path, maximum):
    fd = held(path, 0o600)
    try:
        before = os.fstat(fd)
        need(0 < before.st_size <= maximum)
        raw = os.read(fd, maximum + 1)
        after = os.fstat(fd)
        need(len(raw) == before.st_size and raw.endswith(b'\n') and
             (before.st_dev, before.st_ino, before.st_size, before.st_ctime_ns) ==
             (after.st_dev, after.st_ino, after.st_size, after.st_ctime_ns))
    finally:
        os.close(fd)
    row = json.loads(raw, object_pairs_hook=lambda pairs:
                     dict(pairs) if len(dict(pairs)) == len(pairs) else need(False),
                     parse_constant=lambda _value:need(False))
    need(type(row) is dict and
         raw == (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii'))
    return row, raw

def gateway_upgrade_admit():
    root = '/var/lib/aegis-install/client/'
    journal, journal_raw = private_json(root + 'gateway-enrollment.json', 4096)
    marker, _ = private_json(root + 'gateway-upgrade-ready.json', 4096)
    need(type(journal) is dict and journal.get('schema') == 'aegis_b14_enrollment_v1' and
         journal.get('status') == 'ready' and
         type(marker) is dict and set(marker) == {
             'schema', 'nonce', 'profile_sha256', 'config_sha256',
             'journal_sha256', 'old_helper_sha256', 'old_client_sha256',
             'incoming_roster_sha256',
             'incoming_client_sha256', 'boot_id'} and
         marker['schema'] == 'aegis_b14_gateway_upgrade_ready_v1' and
         marker['nonce'] == journal.get('nonce') and
         marker['profile_sha256'] == journal.get('profile_sha256') and
         marker['config_sha256'] == journal.get('config_sha256') and
         marker['journal_sha256'] == hashlib.sha256(journal_raw).hexdigest() and
         marker['incoming_roster_sha256'] == hashlib.sha256(
             json.dumps(EXPECTED, sort_keys=True, separators=(',', ':')).encode()).hexdigest() and
         marker['incoming_client_sha256'] ==
             EXPECTED['files']['usr/local/bin/aegis-client']['sha256'] and
         re.fullmatch(r'[0-9a-f]{64}', marker['old_helper_sha256']) and
         marker['boot_id'] == pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip())
    helper = held('/usr/local/lib/aegis/helpers/lib/aegis_gateway_enroll.py', 0o500)
    try:
        need(digest(helper) == marker['old_helper_sha256'])
    finally:
        os.close(helper)
    old_client = held('/usr/local/bin/aegis-client', 0o755)
    try:
        need(digest(old_client) == marker['old_client_sha256'])
    finally:
        os.close(old_client)
    need(not control_present() and
         not os.path.lexists('/var/lib/aegis-auto-uninstall') and
         not os.path.lexists('/var/lib/aegis-auto/fresh-passive-abort-current.json'))
    for name in ('gateway-b14.json', 'gateway-b14.emergency.json',
                 'gateway-b14.boot-recovery.json', 'gateway-b14.client-stage.json',
                 'gateway-b14.identity-stage.json', 'gateway-b14.private-view.json',
                 'gateway-b14.transaction.json'):
        need(not os.path.lexists(root + name))
    tables = subprocess.run(['/usr/sbin/nft', 'list', 'tables'],
                            capture_output=True, timeout=8, check=False)
    need(tables.returncode == 0 and len(tables.stdout) <= 65536 and
         len(tables.stderr) <= 8192 and
         b'table inet aegis_b14_gateway' not in tables.stdout and
         b'table bridge aegis_b14_ports' not in tables.stdout and
         b'table inet aegis_b14_emergency' not in tables.stdout and
         b'table inet aegis_b14_failsafe' not in tables.stdout)
    for unit in ('aegis-client.service', 'aegis-auto-gateway-authority.service',
                 'aegis-auto-gateway-sockets.service',
                 'aegis-auto-gateway-identity.service',
                 'aegis-auto-gateway-identity.timer',
                 'aegis-auto-gateway-apply.service',
                 'aegis-auto-gateway-optout.service',
                 'aegis-auto-gateway-recover.service',
                 'aegis-auto-gateway-boot-recover.service'):
        keys = ('ActiveState', 'Job') if unit.endswith('.timer') else (
            'ActiveState', 'MainPID', 'ControlPID', 'Job', 'ControlGroup')
        checked = subprocess.run(['/usr/bin/systemctl', 'show', unit] +
                                  [arg for key in keys for arg in ('-p', key)],
                                 capture_output=True, timeout=3, check=False)
        need(checked.returncode == 0 and len(checked.stdout) <= 2048 and
             len(checked.stderr) <= 2048)
        fields = {}
        for line in checked.stdout.decode('ascii', 'strict').splitlines():
            key, sep, value = line.partition('=')
            need(sep and key not in fields)
            fields[key] = value
        need(set(fields) == set(keys) and fields['ActiveState'] == 'inactive'
             and fields['Job'] in ('', '0'))
        if not unit.endswith('.timer'):
            need(fields['MainPID'] == '0' and fields['ControlPID'] == '0'
                 and fields['ControlGroup'] == '')

def inherited_lock(fd, path):
    held_fd, named = os.fstat(fd), os.stat(path, follow_symlinks=False)
    need(stat.S_ISREG(held_fd.st_mode) and held_fd.st_uid == held_fd.st_gid == 0 and
         held_fd.st_nlink == 1 and stat.S_IMODE(held_fd.st_mode) == 0o600 and
         (held_fd.st_dev, held_fd.st_ino) == (named.st_dev, named.st_ino))
    fdinfo = pathlib.Path(f'/proc/self/fdinfo/{fd}').read_text(encoding='ascii')
    locks = [line.split() for line in fdinfo.splitlines() if line.startswith('lock:')]
    need(len(fdinfo) <= 4096 and len(locks) == 1 and len(locks[0]) == 9 and
         locks[0][0] == 'lock:' and
         re.fullmatch(r'[1-9][0-9]*:',locks[0][1]) and
         locks[0][2:5] == ['FLOCK', 'ADVISORY', 'WRITE'] and
         re.fullmatch(r'[0-9]+',locks[0][5]) and
         locks[0][7:] == ['0', 'EOF'])
    device = re.fullmatch(r'([0-9a-fA-F]+):([0-9a-fA-F]+):([0-9]+)',locks[0][6])
    need(device is not None and
         int(device[1],16) == os.major(held_fd.st_dev) and
         int(device[2],16) == os.minor(held_fd.st_dev) and
         int(device[3]) == held_fd.st_ino)

def cold_dir_fd(parts):
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for index,part in enumerate(parts):
            try:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY |
                                os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            except FileNotFoundError:
                return None
            try:
                info = os.fstat(child)
                mode = stat.S_IMODE(info.st_mode)
                # install.sh used to mkdir this tree as 0755. That mode is not
                # group-writable, so it is still the installer's directory, but
                # cold recovery requires 0700. Tighten only that case and say so.
                # A group- or world-writable directory stays a refusal.
                if (index >= 3 and stat.S_ISDIR(info.st_mode) and
                        info.st_uid == info.st_gid == 0 and mode != 0o700 and
                        not mode & 0o022):
                    os.fchmod(child, 0o700)
                    sys.stderr.write(
                        'aegis-install: tightened /%s from %04o to 0700\n' %
                        ('/'.join(parts[:index + 1]), mode))
                    info = os.fstat(child)
                need(stat.S_ISDIR(info.st_mode) and
                     info.st_uid == info.st_gid == 0 and
                     not stat.S_IMODE(info.st_mode) & 0o022 and
                     (index < 3 or
                      stat.S_IMODE(info.st_mode) == 0o700))
            except BaseException:
                os.close(child)
                raise
            os.close(parent)
            parent = child
        result = parent
        parent = None
        return result
    finally:
        if parent is not None:
            os.close(parent)

def cold_current_head():
    parent = ('/var/lib/aegis-install/client/terminal-migrations/'
              'cold-recovery/')
    parent_fd = cold_dir_fd(('var','lib','aegis-install','client',
                             'terminal-migrations','cold-recovery'))
    if parent_fd is None:
        return None
    boot = pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    need(re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',boot))
    try:
        names = os.listdir(parent_fd)
    finally:
        os.close(parent_fd)
    prefix = 'attempt-head-' + boot + '-'
    found = [name for name in names if name.startswith(prefix)]
    need(len(names) <= 512 and len(found) <= 1)
    if not found:
        return None
    need(re.fullmatch(r'attempt-head-' + boot + r'-[0-9a-f]{64}\.json',
                      found[0]))
    head,raw = private_json(parent + found[0],8192)
    need(set(head)=={'schema','current_boot_id','prior_boot_id',
                     'prior_intent_sha256','original_intent_sha256',
                     'barrier_sha256','attempt_intent_sha256','attempt_dir'} and
         head['schema']=='aegis_auto_terminal_cold_attempt_head_v1' and
         head['current_boot_id']==boot and
         head['attempt_intent_sha256']==found[0][-69:-5] and
         re.fullmatch(r'[0-9a-f]{64}',head['prior_intent_sha256']))
    phase=parent + 'attempts/' + boot + '-' + head['prior_intent_sha256'] + '/'
    need(head['attempt_dir']==phase[:-1])
    attempt_fd=cold_dir_fd(('var','lib','aegis-install','client',
        'terminal-migrations','cold-recovery','attempts',
        boot+'-'+head['prior_intent_sha256']))
    need(attempt_fd is not None)
    os.close(attempt_fd)
    return phase,head,hashlib.sha256(raw).hexdigest()

def cold_package_admit(selected=None):
    cold = (selected[0] if selected is not None else
            '/var/lib/aegis-install/client/terminal-migrations/cold-recovery/')
    intent, intent_raw = private_json(cold + 'intent.json', 8192)
    phase, phase_raw = private_json(cold + 'phase-01.json', 8192)
    boot = pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    root = intent.get('retained_root')
    intent_keys = {
        'schema','old_boot_id','current_boot_id','old_active_sha256',
        'old_stopped_sha256','successor_intent_sha256','old_install_sha256',
        'old_source_sha256','guardian_rotation_intent_sha256',
        'guardian_rotation_denied_sha256','guardian_rotation_retired_sha256',
        'retained_root','new_candidate_sha256','new_package_sha256',
        'selected_manager','manager31_sha256','guard30_sha256',
        'old_context_sha256','deny_policy_sha256',
        'initial_denied_proof_sha256','initial_infrastructure_rows_sha256',
        'next_bundle_manifest_sha256','next_sums_sha256',
    }
    need(set(intent) == intent_keys and
         intent.get('schema') == 'aegis_auto_terminal_cold_intent_v1' and
         type(root) is str and re.fullmatch(
             r'/var/lib/aegis-auto/releases/[A-Za-z0-9-]{16,128}',root) and
         intent.get('current_boot_id') == boot and
         type(intent.get('old_boot_id')) is str and
         intent['old_boot_id'] != boot and
         intent.get('new_candidate_sha256') ==
             EXPECTED['files']['usr/local/bin/aegis-client']['sha256'] and
         set(phase) == {'schema','intent_sha256','deny_policy_sha256',
                        'pre_quiesce_infrastructure_sha256',
                        'post_quiesce_infrastructure_sha256',
                        'quiesce_monotonic_tick'} and
         phase.get('schema')=='aegis_auto_terminal_cold_deny_v2' and
         phase.get('intent_sha256')==hashlib.sha256(intent_raw).hexdigest() and
         phase.get('deny_policy_sha256')==intent.get('deny_policy_sha256') and
         phase.get('pre_quiesce_infrastructure_sha256')==
             intent.get('initial_infrastructure_rows_sha256') and
         type(phase.get('post_quiesce_infrastructure_sha256')) is str and
         re.fullmatch(r'[0-9a-f]{64}',
                      phase['post_quiesce_infrastructure_sha256']) and
         type(phase.get('quiesce_monotonic_tick')) is int and
         phase['quiesce_monotonic_tick'] > 0)
    inherited_lock(9, '/run/aegis-auto-install.lock')
    inherited_lock(10, '/var/lib/aegis-install/client/device-guard.conf.lock')
    candidate = root + '/bin/aegis-client'
    fd = held(candidate, 0o555)
    try:
        need(digest(fd) == intent['new_candidate_sha256'])
    finally:
        os.close(fd)
    need(anchored_digest(root + '/bundle.manifest.json') ==
         intent['next_bundle_manifest_sha256'] and
         anchored_digest(root + '/SHA256SUMS') == intent['next_sums_sha256'])
    incoming_source(root)
    result = subprocess.run(
        [candidate, 'auto-verify-cold-retired-successor', '--lock-fd','9',
         '--guard-fd','10','--retained-root',root], pass_fds=(9,10),
        capture_output=True,timeout=90,check=False)
    need(result.returncode == 0 and not result.stderr and
         0 < len(result.stdout) <= 64 * 1024)
    proof = json.loads(result.stdout, object_pairs_hook=lambda pairs:
                       dict(pairs) if len(dict(pairs)) == len(pairs) else need(False))
    need(type(proof) is dict and
         proof.get('schema') == 'aegis_auto_v2_cold_retired_successor_v2' and
         proof.get('current_boot_id') == boot and
         proof.get('retained_root') == root and
         proof.get('new_candidate_sha256') == intent['new_candidate_sha256'] and
         proof.get('successor_intent_sha256') == intent['successor_intent_sha256'] and
         proof.get('cold_intent_sha256') == hashlib.sha256(intent_raw).hexdigest() and
         proof.get('deny_policy_sha256') == phase['deny_policy_sha256'] and
         proof.get('quiesce_state') == 'post' and
         proof.get('quiesce_receipt_sha256') ==
             hashlib.sha256(phase_raw).hexdigest() and
         proof.get('quiesce_monotonic_tick') ==
             phase['quiesce_monotonic_tick'] and
         proof.get('infrastructure_quiescent') is True and
         (proof.get('package_state')!='old_exact' or
          proof.get('infrastructure_rows_sha256') ==
              phase['post_quiesce_infrastructure_sha256']) and
         proof.get('package_state') in ('old_exact','known_interrupted') and
         (proof.get('migration_state')=='preparation_absent' and
          proof.get('site_state')=='a_exact' or
          proof.get('migration_state')=='pending_prefix' and
          proof.get('site_state') in
              ('a_exact','a_retiring_prefix','absent','b_prefix')) and
         proof.get('observer_state') == 'absent' and
         proof.get('infrastructure_qualified') is True and
         all(proof.get(key) is True for key in
             ('client_actors_absent','jobs_absent','cgroups_empty',
              'stop_intent_absent')) and
         (proof.get('migration_state') == 'preparation_absent' and
          proof.get('context_state') == 'absent_not_prepared' and
          proof.get('cold_context_state') == 'present_exact' or
          proof.get('migration_state') == 'pending_prefix' and
          proof.get('context_state') == 'present_exact' and
          proof.get('cold_context_state') == 'absent_not_prepared'))
    if selected is not None:
        head,head_sha=selected[1:]
        need(head['attempt_intent_sha256']==
             hashlib.sha256(intent_raw).hexdigest())
        checked=subprocess.run(
            [candidate,'auto-verify-cold-attempt-inherited',
             '--lock-fd','9','--guard-fd','10','--retained-root',root],
            pass_fds=(9,10),capture_output=True,timeout=90,check=False)
        need(checked.returncode==0 and not checked.stderr and
             0<len(checked.stdout)<=8192)
        attempt=json.loads(checked.stdout,object_pairs_hook=lambda pairs:
                 dict(pairs) if len(dict(pairs))==len(pairs) else need(False))
        need(type(attempt) is dict and
             attempt.get('schema')==
                 'aegis_auto_v2_cold_attempt_resolution_v1' and
             attempt.get('current_boot_id')==boot and
             attempt.get('attempt_dir')==cold[:-1] and
             attempt.get('attempt_intent_sha256')==
                 head['attempt_intent_sha256'] and
             attempt.get('attempt_head_sha256')==head_sha and
             attempt.get('no_client_grant') is True)
    inherited_lock(9, '/run/aegis-auto-install.lock')
    inherited_lock(10, '/var/lib/aegis-install/client/device-guard.conf.lock')
    need(private_json(cold + 'intent.json',8192)[1] == intent_raw and
         private_json(cold + 'phase-01.json',8192)[1] == phase_raw)
    if selected is not None:
        need(cold_current_head()==selected)

def main():
    need(os.geteuid() == 0 and sys.platform == 'linux')
    # A typed pre-Prepare abort may have already archived CONTROL while its
    # final receipt is still being sealed. Never unpack across that interval.
    need(not os.path.lexists('/var/lib/aegis-auto/fresh-passive-abort-current.json'))
    # A persistent uninstall intent is a package admission barrier even after
    # the ordinary V2 control tree has been archived.
    need(not os.path.lexists('/var/lib/aegis-auto-uninstall'))
    gateway_roots = ('/var/lib/aegis-install/client/gateway-enrollment.json',
                     '/var/lib/aegis-install/client/gateway-upgrade-ready.json',
                     '/var/lib/aegis-install/client/gateway-b14.json',
                     '/etc/aegis/gateway-capability.json',
                     '/etc/aegis/gateway-bundle',
                     '/etc/aegis/client-gateway.toml')
    if any(os.path.lexists(name) for name in gateway_roots):
        # A closed B-14 successor has its own exact package handoff. The V2
        # control-absent fast path never authorizes an enrolled gateway.
        gateway_upgrade_admit()
        return
    cold_intent = ('/var/lib/aegis-install/client/terminal-migrations/'
                   'cold-recovery/intent.json')
    current_attempt=cold_current_head()
    if current_attempt is not None:
        cold_package_admit(current_attempt)
        return
    if os.path.lexists(cold_intent):
        cold_package_admit()
        return
    cold_ready = ('/var/lib/aegis-install/client/terminal-migrations/'
                  'cold-recovery/transition-ready.json')
    if os.path.lexists(cold_ready):
        # A consumed cold barrier is never a passive package admission.
        # Subsequent upgrades must present the ordinary source-bound handoff.
        need(os.path.lexists('/var/lib/aegis-install/client/terminal-migrations/'
                            'cold-recovery/phase-05.json') and
             control_present())
    if not control_present():
        return
    # The old installed binary authenticates the sealed predecessor mode.
    # SOCKS carries the original InstallLock only; guarded modes carry both.
    for fd, path in ((9, '/run/aegis-auto-install.lock'),):
        named = os.stat(path, follow_symlinks=False)
        inherited = os.fstat(fd)
        need(stat.S_ISREG(named.st_mode) and named.st_uid == named.st_gid == 0 and
             named.st_nlink == 1 and stat.S_IMODE(named.st_mode) == 0o600 and
             (inherited.st_dev, inherited.st_ino) == (named.st_dev, named.st_ino))
    old = '/usr/local/bin/aegis-client'
    old_fd = held(old)
    os.close(old_fd)
    passive = subprocess.run([old, 'verify-retired-passive-successor',
                              '--lock-fd', '9'], pass_fds=(9,),
                             capture_output=True, timeout=30, check=False)
    need(len(passive.stdout) <= 128 * 1024 and len(passive.stderr) <= 1024)
    if passive.returncode == 0:
        result = passive
        expected_schema = 'aegis_auto_v2_retired_passive_successor_verification_v1'
    else:
        fd, path = 10, '/var/lib/aegis-install/client/device-guard.conf.lock'
        named = os.stat(path, follow_symlinks=False)
        inherited = os.fstat(fd)
        need(stat.S_ISREG(named.st_mode) and named.st_uid == named.st_gid == 0 and
             named.st_nlink == 1 and stat.S_IMODE(named.st_mode) == 0o600 and
             (inherited.st_dev, inherited.st_ino) == (named.st_dev, named.st_ino))
        result = subprocess.run([old, 'verify-retired-successor', '--lock-fd', '9',
                                 '--guard-fd', '10'], pass_fds=(9, 10),
                                capture_output=True, timeout=30, check=False)
        expected_schema = 'aegis_auto_v2_retired_successor_verification_v1'
    need(result.returncode == 0 and 0 < len(result.stdout) <= 128 * 1024 and
         len(result.stderr) <= 1024)
    report = json.loads(result.stdout, object_pairs_hook=lambda pairs:
                        dict(pairs) if len(dict(pairs)) == len(pairs) else need(False))
    need(type(report) is dict and set(report) == {'schema', 'stopped', 'successor', 'retired'} and
         report['schema'] == expected_schema and
         (report['stopped']['stage']['mode'] == 'socks-only') ==
         (expected_schema == 'aegis_auto_v2_retired_passive_successor_verification_v1'))
    next = report['successor']
    need(type(next) is dict and set(next) == {
        'kind', 'intent_sha256', 'old_active_sha256', 'old_stopped_sha256',
        'next_public_payload_root', 'next_candidate_binary',
        'next_candidate_sha256', 'next_installer_sha256',
        'next_bundle_manifest_sha256', 'next_sums_sha256',
        'prior_successor_intent_sha256'} and next['kind'] == 'upgrade' and
         (next['prior_successor_intent_sha256'] is None or
          (type(next['prior_successor_intent_sha256']) is str and
           re.fullmatch('[0-9a-f]{64}', next['prior_successor_intent_sha256']))))
    retired = report['retired']
    guarded = expected_schema == 'aegis_auto_v2_retired_successor_verification_v1'
    need(type(retired) is dict and set(retired) == (
        {'schema', 'boot_id', 'intent_sha256', 'denied_sha256',
         'stopped_successor_sha256', 'retired_sha256', 'deny_policy_sha256',
         'no_live_actors'} if guarded else
        {'schema', 'boot_id', 'intent_sha256', 'stopped_successor_sha256',
         'source_sha256', 'no_live_actors', 'non_actor_units_stopped'}) and
         retired['schema'] == ('aegis_auto_guard_rotation_retired_readback_v1' if guarded else
                               'aegis_auto_v2_passive_successor_retired_v1') and
         retired['no_live_actors'] is True and
         (guarded or retired['non_actor_units_stopped'] is True) and
         retired['boot_id'] == report['stopped']['terminal']['boot_id'])
    root = next['next_public_payload_root']
    need(type(root) is str and re.fullmatch(
        r'/var/lib/aegis-auto/releases/[a-zA-Z0-9-]{16,128}', root) and
         next['next_candidate_binary'] == root + '/bin/aegis-client' and
         next['next_candidate_sha256'] == EXPECTED['files']['usr/local/bin/aegis-client']['sha256'] and
         next['next_installer_sha256'] == EXPECTED['install_sha256'] and
         type(next['next_bundle_manifest_sha256']) is str and
         re.fullmatch(r'[0-9a-f]{64}', next['next_bundle_manifest_sha256']) and
         type(next['next_sums_sha256']) is str and
         re.fullmatch(r'[0-9a-f]{64}', next['next_sums_sha256']))
    need(anchored_digest(root + '/bundle.manifest.json') ==
         next['next_bundle_manifest_sha256'] and
         anchored_digest(root + '/SHA256SUMS') == next['next_sums_sha256'])
    # The AUTO units were conffiles in the prior package. The controlled
    # upgrade changes them to source-owned package files. Admit that change
    # only if every installed old unit still equals the authenticated old
    # generation's retained source, rather than overwriting an operator edit.
    old_input = report['stopped'].get('input')
    need(type(old_input) is dict)
    old_root = old_input.get('public_payload_root')
    need(type(old_root) is str and re.fullmatch(
        r'/var/lib/aegis-auto/releases/[a-zA-Z0-9-]{16,128}', old_root))
    for relative in EXPECTED['files']:
        if not relative.startswith('etc/systemd/system/aegis-auto-'):
            continue
        name = relative.removeprefix('etc/systemd/system/')
        prior = held(old_root + '/packaging/systemd/' + name, 0o444)
        installed = held('/' + relative, 0o644)
        try:
            need(digest(prior) == digest(installed))
        finally:
            os.close(prior)
            os.close(installed)
    # Retention normalizes source mode; package helpers may ship as 0500.
    incoming_source(root)
    if not guarded:
        # This write is made only by the old package preinst after the old
        # binary has authenticated the retired passive actors and source.
        payload = {'schema': 'aegis_auto_v2_passive_package_preinst_v1',
                   'successor_intent_sha256': next['intent_sha256'],
                   'retired_intent_sha256': retired['intent_sha256'],
                   'candidate_sha256': next['next_candidate_sha256'],
                   'old_install_sha256': None}
        install = '/var/lib/aegis-install/client/auto-guardian-install.json'
        old_fd = held(install, 0o600)
        try:
            payload['old_install_sha256'] = digest(old_fd)
        finally:
            os.close(old_fd)
        raw = (json.dumps(payload, sort_keys=True, separators=(',', ':')) + '\n').encode()
        path = '/var/lib/aegis-auto/control/passive-package-preinst.json'
        try:
            out = held(path, 0o600)
        except FileNotFoundError:
            out = None
        if out is not None:
            try:
                need(os.read(out, 4096) == raw)
            finally:
                os.close(out)
        else:
            parent = os.open('/var/lib/aegis-auto/control', os.O_RDONLY |
                             os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            temporary = '.passive-tmp-' + secrets.token_hex(12)
            out = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                          os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
            try:
                written = 0
                while written < len(raw):
                    count = os.write(out, raw[written:])
                    need(count > 0)
                    written += count
                os.fsync(out)
            finally:
                os.close(out)
            try:
                libc = ctypes.CDLL(None, use_errno=True)
                rename = libc.renameat2
                rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                                   ctypes.c_char_p, ctypes.c_uint)
                rename.restype = ctypes.c_int
                need(rename(parent, temporary.encode(), parent,
                            b'passive-package-preinst.json', 1) == 0)
                os.fsync(parent)
            finally:
                os.close(parent)

# dpkg removes a directory a package lists once it is empty and no other
# package lists it, so this package lists none of these shared system parents
# (r1203/r1205: apt purge removed a stock /usr/local/bin). Unpack still needs
# each one: after admission, create only an absent parent and record it.
# postrm purge removes a recorded parent again only while it is empty.
SHARED_PARENTS = tuple(json.loads(AEGIS_SHARED_PARENTS_JSON))
PACKAGE_ROOT = '/'
CREATED_PARENTS = 'var/lib/aegis-package/aegis-client.created-dirs'

def _record_created_parent(name):
    directory = os.path.join(PACKAGE_ROOT, os.path.dirname(CREATED_PARENTS))
    try:
        os.mkdir(directory, 0o700)
    except FileExistsError:
        pass
    info = os.lstat(directory)
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and
         not stat.S_IMODE(info.st_mode) & 0o077)
    fd = os.open(os.path.join(PACKAGE_ROOT, CREATED_PARENTS),
                 os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and
             info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)
        os.write(fd, (name + '\n').encode('ascii'))
        os.fsync(fd)
    finally:
        os.close(fd)

def ensure_shared_parents():
    """Create an absent shared parent (parents first) and record that AEGIS did."""
    for name in SHARED_PARENTS:
        need(re.fullmatch(r'(/[a-z0-9._-]+)+', name) is not None)
        path = os.path.join(PACKAGE_ROOT, name.lstrip('/'))
        if os.path.lexists(path):
            continue
        os.mkdir(path, 0o755)
        os.chmod(path, 0o755)
        _record_created_parent(name)

SETTLE = ''
try:
    if ACTION == 'upgrade':
        need(not subprocess.run(['/bin/sh', '-c', SETTLE], timeout=300, check=False).returncode)
        # First effect of this script, before main() (whose cold_dir_fd may
        # tighten the client directory) and before dpkg unpacks the binary.
        need(os.geteuid() == 0 and sys.platform == 'linux')
        arm_upgrade_handoff()
    main()
    if ACTION in ('install', 'upgrade'):
        ensure_shared_parents()
except Exception:
    disarm_upgrade_handoff()
    print('AEGIS client package pre-unpack custody refused', file=sys.stderr)
    sys.exit(1)
PY
  chmod 0755 "$path"
}

write_postinst() {
  local path="$1"
  local package_name="$2"
  cat > "${path}" <<'EOF'
#!/bin/sh
set -e
EOF

  if [[ "${package_name}" == "aegis-server" ]]; then
    cat >> "${path}" <<'EOF'
command -v systemd-sysusers >/dev/null 2>&1
command -v systemd-tmpfiles >/dev/null 2>&1
systemd-sysusers /usr/lib/sysusers.d/aegis-server.conf
systemd-tmpfiles --create /usr/lib/tmpfiles.d/aegis-server.conf
EOF
  else
    cat >> "${path}" <<'EOF'
# The preinst named the running client for this upgrade (the guard's refresh
# below re-arms the restart record for its own restart). Both windows end with
# this script on every exit, success or failure; the exit status is unchanged.
trap 'rm -f -- /var/lib/aegis-install/client/client-restart-handoff.json /var/lib/aegis-install/client/client-upgrade-handoff.json' EXIT
if [ -e /var/lib/aegis-auto/fresh-passive-abort-current.json ] || [ -L /var/lib/aegis-auto/fresh-passive-abort-current.json ]; then
  echo 'AEGIS fresh passive abort is incomplete; package configuration refused' >&2
  exit 1
fi
if [ -e /var/lib/aegis-auto/control/v2-enabled ] || [ -L /var/lib/aegis-auto/control/v2-enabled ]; then
  # This is the installed source that preinst admitted before unpack.  Never
  # self-heal a sealed AUTO config or normalize an administrator unit here.
  /usr/bin/python3 -I -B - <<'PY_AUTO_PACKAGE_READBACK'
import hashlib,json,os,stat,sys
expected=json.loads(AEGIS_INCOMING_ROSTER_JSON)['files']
try:
    for relative, record in expected.items():
        path='/' + relative
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            info=os.fstat(fd)
            assert (stat.S_ISREG(info.st_mode) and info.st_uid==info.st_gid==0 and
                    info.st_nlink==1 and info.st_size<=512*1024*1024 and
                    stat.S_IMODE(info.st_mode)==record['mode'])
            value=hashlib.sha256()
            while chunk:=os.read(fd,65536): value.update(chunk)
            assert value.hexdigest()==record['sha256']
        finally:
            os.close(fd)
except Exception:
    print('AEGIS client package installed custody refused',file=sys.stderr)
    sys.exit(1)
PY_AUTO_PACKAGE_READBACK
else
  command -v systemd-tmpfiles >/dev/null 2>&1
  systemd-tmpfiles --create /usr/lib/tmpfiles.d/aegis-client.conf
  # B-14: create the dedicated, locked LAN gateway data account (inert until
  # an explicit gateway opt-in; apply refuses without it).
  if [ -f /usr/local/lib/aegis/helpers/lib/aegis-gateway.sysusers.conf ]; then
    command -v systemd-sysusers >/dev/null 2>&1
    systemd-sysusers /usr/local/lib/aegis/helpers/lib/aegis-gateway.sysusers.conf
  fi
# Phase 5.0.B: backwards-compat self-heal for the canonical config name.
# `aegis-client.service` reads `/etc/aegis/client/aegis.toml`. Server-
# rendered client bundles ship `aegis-client.toml`. When a user installs
# this .deb and drops the bundle file in directly (without running the
# install.sh `client --bundle ...` rename), make sure the canonical
# path resolves to the bundle file so the service does not restart-
# loop with "config not found".
CLIENT_CONFIG_DIR="/etc/aegis/client"
if [ -d "${CLIENT_CONFIG_DIR}" ] \
   && [ ! -e "${CLIENT_CONFIG_DIR}/aegis.toml" ] \
   && [ ! -L "${CLIENT_CONFIG_DIR}/aegis.toml" ] \
   && [ -f "${CLIENT_CONFIG_DIR}/aegis-client.toml" ]; then
  ln -s aegis-client.toml "${CLIENT_CONFIG_DIR}/aegis.toml"
fi
fi
EOF
  fi

  cat >> "${path}" <<'EOF'
# A chroot with a bind-mounted /run must not reconfigure host units.
aegis_live_systemd() {
  [ -d /run/systemd/system ] || return 1
  [ -e /proc/1/root ] || return 1
  current_root=$(stat -Lc %d:%i /) || return 1
  init_root=$(stat -Lc %d:%i /proc/1/root) || return 1
  [ "$current_root" = "$init_root" ]
}

if aegis_live_systemd; then
  command -v systemctl >/dev/null 2>&1
  systemctl daemon-reload
  # Reapplying a package must preserve administrator enablement choices.
  if [ "${1:-}" = configure ] && [ -z "${2:-}" ]; then
EOF

  if [[ "${package_name}" == "aegis-server" ]]; then
    cat >> "${path}" <<'EOF'
    systemctl preset --preset-mode=enable-only aegis-server.service
EOF
  else
    cat >> "${path}" <<'EOF'
    systemctl preset --preset-mode=enable-only aegis-client.service
EOF
  fi

  cat >> "${path}" <<'EOF'
  fi
fi
EOF
  if [[ "${package_name}" == "aegis-server" ]]; then
    cat >> "${path}" <<'EOF'
# F20: an upgraded relay keeps its running sandbox until its next restart; this
# configure never restarts it. Name the new filter and the separate rollback.
if aegis_live_systemd && [ "${1:-}" = configure ] && [ -n "${2:-}" ] &&
   systemctl is-active --quiet aegis-server.service; then
    echo 'aegis-server: the packaged unit now applies a syscall allowlist (SystemCallFilter=@system-service) from the next restart; independent rollback: /usr/share/doc/aegis/README.server.Debian' >&2
fi
EOF
  fi
  if [[ "${package_name}" == "aegis-client" ]]; then
    cat >> "${path}" <<'EOF'
if [ "${1:-}" = configure ]; then
  sums=""
  if command -v dpkg-query >/dev/null 2>&1; then
    sums=$(dpkg-query --control-path frivane-client md5sums 2>/dev/null || true)
  fi
  if [ -n "${sums}" ] && [ -f "${sums}" ] && [ ! -L "${sums}" ]; then
    set +e
    /usr/bin/python3 -I -B - "${sums}" <<'PY'
# AEGIS_PACKAGE_PAYLOAD_PY_BEGIN
import base64, hashlib, json, os, re, stat, sys, subprocess, tempfile

class Refuse(Exception):
    pass

SCHEMA = "aegis_enrolled_package_residue_v1"
DEVICE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
BUNDLE = ("bundle.json", "outer-ca.pem", "inner-ca.pem", "device-ca.pem")
RESIDUE = {
    "bundle.json": "residue-bundle.json",
    "outer-ca.pem": "residue-outer-ca.pem",
    "inner-ca.pem": "residue-inner-ca.pem",
    "device-ca.pem": "residue-device-ca.pem",
}

def skip_root():
    return os.environ.get("AEGIS_UNINSTALL_SKIP_ROOT_CHECK") == "1"

def owned(info):
    if skip_root():
        return info.st_uid == os.geteuid()
    return info.st_uid == 0 and info.st_gid == 0

def open_leaf(path):
    parts = [part for part in path.split("/") if part]
    if not path.startswith("/") or any(part in (".", "..") for part in parts):
        raise Refuse()
    start = len(parts) - 1
    for index, part in enumerate(parts):
        if part.startswith("aegis") or part == "systemd":
            start = index
            break
    prefix = "/" + "/".join(parts[:start])
    fd = os.open(prefix if prefix != "/" else "/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts[start:]:
            nxt = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except Exception:
        os.close(fd)
        raise

def read_regular(path, modes, limit):
    fd = open_leaf(path)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                stat.S_IMODE(info.st_mode) not in modes or not owned(info) or
                not 0 < info.st_size <= limit):
            raise Refuse()
        data = os.read(fd, info.st_size + 1)
        if len(data) != info.st_size:
            raise Refuse()
        return data
    finally:
        os.close(fd)

def directory_anchor(path):
    fd = open_leaf(path)
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o022 or not owned(info):
        raise Refuse()
    return info

# aegis-core writes Ed25519 device keys through rcgen/ring as PKCS#8 v2
# (RFC 5958 OneAsymmetricKey, version 1 with the [1] public key). OpenSSL 3.0
# cannot decode that form, so the same seed is re-encoded as PKCS#8 v1 for
# OpenSSL and the embedded public key is bound as well. Any other PKCS#8 v2
# encoding is refused; version 0 keeps OpenSSL's parser. The client loads
# device keys only as PEM, so a key without exact framing (raw DER too) is refused.
# PEM private keys require exact PRIVATE KEY framing, never a permissive
# OpenSSL fallback that could skip the version and embedded-key checks.
ED25519_PKCS8_V1 = bytes.fromhex("302e020100300506032b657004220420")
ED25519_PKCS8_V2_PUBLIC = bytes.fromhex("3051020101300506032b657004220420")
ED25519_PUBLIC_FIELD = bytes.fromhex("812100")
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")

def pem_der(data, label):
    lines = data.split(b"\n")
    if lines[-1:] == [b""]:
        lines.pop()
    if (len(lines) < 3 or lines[0] != b"-----BEGIN " + label + b"-----" or
            lines[-1] != b"-----END " + label + b"-----" or not all(lines[1:-1])):
        return None
    try:
        return base64.b64decode(b"".join(lines[1:-1]), validate=True)
    except ValueError:
        return None

def pkcs8_version(der):
    if len(der) < 2 or der[0] != 0x30:
        raise Refuse()
    offset = 2 + (der[1] & 0x7f if der[1] & 0x80 else 0)
    if der[offset:offset + 2] != b"\x02\x01" or len(der) <= offset + 2:
        raise Refuse()
    return der[offset + 2]

def device_public_key(key, scratch, openssl):
    with open(key, "rb") as handle:
        data = handle.read()
    der = pem_der(data, b"PRIVATE KEY")
    if der is None:
        raise Refuse()
    if pkcs8_version(der) == 0:
        return openssl("pkey", "-in", key, "-pubout")
    if (len(der) == 83 and der[:16] == ED25519_PKCS8_V2_PUBLIC and
            der[48:51] == ED25519_PUBLIC_FIELD):
        seed, embedded = der[16:48], der[51:]
    else:
        raise Refuse()
    fd = os.open(scratch, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(ED25519_PKCS8_V1 + seed)
    public = openssl("pkey", "-inform", "DER", "-in", scratch, "-pubout")
    spki = pem_der(public, b"PUBLIC KEY")
    if spki is None or len(spki) != 44 or spki[:12] != ED25519_SPKI:
        raise Refuse()
    if spki[12:] != embedded:
        raise Refuse()
    return public

def evaluate(identity, config):
    if not os.path.lexists(identity):
        return "absent"
    info = os.lstat(identity)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return "refused"
    names = set(os.listdir(identity))
    interesting = [name for name in names if name == "enrolled-residue.json" or name.startswith("residue-")]
    if not interesting:
        return "absent"
    anchor = directory_anchor(identity)
    if anchor.st_uid != (os.geteuid() if skip_root() else 0):
        raise Refuse()
    raw = read_regular(identity + "/enrolled-residue.json", (0o600,), 65536)
    seal = json.loads(raw.decode("utf-8"))
    fields = {
        "schema", "device_id", "installer_sha256", "config_sha256",
        "config_disarmed_sha256", "ca_sha256", "inner_ca_sha256",
        "device_key_sha256", "bundle_sha256",
    }
    if not isinstance(seal, dict) or set(seal) not in (fields, fields | {"device_pem_sha256"}) or seal.get("schema") != SCHEMA:
        raise Refuse()
    if not isinstance(seal.get("device_id"), str) or DEVICE_RE.fullmatch(seal["device_id"]) is None:
        raise Refuse()
    bundle = seal["bundle_sha256"]
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE):
        raise Refuse()
    for key in ("installer_sha256", "config_sha256", "config_disarmed_sha256",
                "ca_sha256", "inner_ca_sha256", "device_key_sha256"):
        if not isinstance(seal.get(key), str) or HEX64.fullmatch(seal[key]) is None:
            raise Refuse()
    for name in BUNDLE:
        if not isinstance(bundle.get(name), str) or HEX64.fullmatch(bundle[name]) is None:
            raise Refuse()
    live = (
        ("config_sha256", config + "/aegis.toml"),
        ("ca_sha256", config + "/ca.pem"),
        ("inner_ca_sha256", config + "/inner-ca.pem"),
        ("device_key_sha256", identity + "/device.key"),
    )
    for key, path in live:
        data = read_regular(path, (0o600,), 1 << 20)
        digest = hashlib.sha256(data).hexdigest()
        if key == "config_sha256":
            if digest != seal[key] and digest != seal["config_disarmed_sha256"]:
                raise Refuse()
        elif digest != seal[key]:
            raise Refuse()
    installer = read_regular(identity + "/residue-install.sh", (0o700,), 2 << 20)
    if hashlib.sha256(installer).hexdigest() != seal["installer_sha256"]:
        raise Refuse()
    for member, leaf in RESIDUE.items():
        data = read_regular(identity + "/" + leaf, (0o600,), 1 << 20)
        if hashlib.sha256(data).hexdigest() != bundle[member]:
            raise Refuse()
    with tempfile.TemporaryDirectory(prefix="aegis-residue-cert-") as tmp:
        for leaf, source in (("cert", "device.pem"), ("key", "device.key"), ("ca", "residue-device-ca.pem")):
            data = read_regular(identity + "/" + source, (0o600,), 1 << 20)
            fd = os.open(tmp + "/" + leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
        def openssl(*args):
            return subprocess.run(["/usr/bin/openssl", *args], check=True, capture_output=True, timeout=15).stdout
        openssl("verify", "-no_check_time", "-trusted", tmp + "/ca", tmp + "/cert")
        certificate_key = openssl("x509", "-in", tmp + "/cert", "-pubkey", "-noout")
        if certificate_key != device_public_key(tmp + "/key", tmp + "/key-v1.der", openssl):
            raise Refuse()
    return "match"

try:
    prefix = sys.argv[2] if len(sys.argv) > 2 else ""
    # configure on an installed/armed owner is not a remove/reinstall resume.
    if os.path.lexists(prefix + "/var/lib/aegis-install/client/device-guard.conf"):
        sys.exit(0)
    identity = prefix + "/var/lib/aegis-identity/client"
    config = prefix + "/etc/aegis/client"
    result = evaluate(identity, config)
    if result == "match":
        installer = read_regular(prefix + "/usr/share/aegis/install.sh", (0o755,), 2 << 20)
        if hashlib.sha256(installer).hexdigest() != AEGIS_RESUME_INSTALL_SHA256:
            raise Refuse()
except Exception:
    sys.exit(1)
sys.exit(0 if result == "absent" else 10 if result == "match" else 1)
# AEGIS_PACKAGE_PAYLOAD_PY_END
PY
    resume_rc=$?
    set -e
    if [ "${resume_rc}" -eq 10 ]; then
      if aegis_live_systemd; then
        AEGIS_INSTALL_NONINTERACTIVE=1 AEGIS_RESUME_TMP=/usr/local/lib/aegis /usr/share/aegis/install.sh client --profile full-wide-tun --resume-enrolled-residue
      fi
    elif [ "${resume_rc}" -ne 0 ]; then
      echo 'AEGIS enrolled residue does not match this package; configuration refused.' >&2
      exit "${resume_rc}"
    fi
  fi
  # An armed install does not re-run install.sh, so the packaged drop-in would
  # otherwise stay on the pre-CAP_NET_RAW hooks. Rewrite it before the client
  # is started again. A missing guard is a fresh configure and has nothing to
  # refresh.
  if [ -e /var/lib/aegis-install/client/device-guard.conf ] &&
     [ ! -L /var/lib/aegis-install/client/device-guard.conf ]; then
    /bin/bash /usr/local/lib/aegis/helpers/aegis-device-egress-guard.sh refresh-client-dropin
  elif [ -z "${2:-}" ] && aegis_live_systemd &&
       [ ! -e /var/lib/aegis-install/client/device-guard.conf ] &&
       [ ! -L /var/lib/aegis-install/client/device-guard.conf ] &&
       [ ! -e /var/lib/aegis-auto/control/v2-enabled ] &&
       [ ! -L /var/lib/aegis-auto/control/v2-enabled ] &&
       systemctl is-active --quiet aegis-client.service; then
    # A renamed package gets no previous version. Replace the old process
    # only if running. A new or deliberately stopped client stays stopped.
    systemctl try-restart aegis-client.service
  fi
  # The boot policy copy is the dracut source of truth. aegis-debian13 is the
  # policy program, not a helpers/lib duplicate. A packaged helper that
  # differs, or cannot be compared, is reported; configure does not fail on it.
  if [ -d /usr/lib/aegis/initrd-policy ] && [ ! -L /usr/lib/aegis/initrd-policy ]; then
    for helper in /usr/lib/aegis/initrd-policy/*; do
      [ ! -e "${helper}" ] || [ "${helper##*/}" = aegis-debian13 ] && continue
      same=0
      cmp -s -- "${helper}" "/usr/local/lib/aegis/helpers/lib/${helper##*/}" || same=$?
      if [ "${same}" -ne 0 ]; then
        echo "initrd_policy_helper_diverged: ${helper##*/} (cmp ${same}: 1 differs, 2 not comparable). The policy copy stays the boot source of truth; no initrd was rebuilt. Moving an applied boot policy to other helper files is not supported in this version: initrd-policy apply, uninstall, rollback and verify --boot from a bundle with other helper files refuse. Keep the bundle the policy was applied from; see Update and version rollback in docs/users/linux/install.md." >&2
      fi
    done
  fi
fi

EOF
  fi
  cat >> "${path}" <<'EOF'
exit 0
EOF
  chmod 0755 "${path}"
}

write_prerm() {
  local path="$1"
  local package_name="$2"
  if [[ "$package_name" == aegis-client ]]; then
    write_client_removal_hook "$path" prerm
    return
  fi
  cat > "${path}" <<'EOF'
#!/bin/sh
set -e

case "${1:-}" in
  remove|deconfigure)
    if command -v systemctl >/dev/null 2>&1; then
      systemctl --no-reload disable --now aegis-server.service >/dev/null 2>&1 || true
    fi
    ;;
esac

exit 0
EOF
  chmod 0755 "${path}"
}

write_postrm() {
  local path="$1"
  local package_name="$2"
  if [[ "$package_name" == aegis-client ]]; then
    write_client_removal_hook "$path" postrm
    return
  fi
  cat > "${path}" <<'EOF'
#!/bin/sh
set -e

EOF
  write_created_parents_remover "${path}" "${package_name}"
  if [[ "${package_name}" == "aegis-server" ]]; then
    write_server_purge_state "${path}"
  fi
  cat >> "${path}" <<'EOF'

case "${1:-}" in
  abort-install)
    aegis_remove_created_parents
    ;;
  purge)
EOF

  if [[ "${package_name}" == "aegis-server" ]]; then
    cat >> "${path}" <<'EOF'
    if command -v systemd-tmpfiles >/dev/null 2>&1; then
      systemd-tmpfiles --remove /usr/lib/tmpfiles.d/aegis-server.conf >/dev/null 2>&1 || true
    fi
    aegis_server_purge_state
    aegis_remove_created_parents
EOF
  else
    cat >> "${path}" <<'EOF'
    if command -v systemd-tmpfiles >/dev/null 2>&1; then
      systemd-tmpfiles --remove /usr/lib/tmpfiles.d/aegis-client.conf >/dev/null 2>&1 || true
    fi
EOF
  fi

  cat >> "${path}" <<'EOF'
    ;;
esac

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
fi

exit 0
EOF
  chmod 0755 "${path}"
}

# CHG-2026-11-14-21 (D3): Debian purge removes the relay's configuration and
# state. dpkg deletes /usr/lib/tmpfiles.d/aegis-server.conf before postrm purge
# and `systemd-tmpfiles --remove` never removes 'd' directories, so the purge
# used to keep /etc/aegis/server and /var/lib/aegis-server. The same rule as
# purge-installed-aegis.sh purge_server_role: config, state, the bundle-token
# store, and the shared `aegis` system account only while no client role
# remains (a redirect-family client may run as `aegis`).
# Round 3 (Reviewer_a re-review, 14 Nov): fail closed. Every tree is inspected
# before the first deletion; links, other devices and mount points at or below
# a tree refuse with exit 1, delete nothing and keep the account.
# CHG-2026-11-14-30 (Reviewer_a P1, 12:08Z): the mount table is read to its end
# under a 16 MiB cap; a larger, incomplete or unparsable table refuses. The
# routine is shared byte for byte with the release purge and the uninstall.
write_server_purge_state() {
  local path="$1"
  cat >> "${path}" <<'EOF'
aegis_server_purge_state() {
  aegis_root="${DPKG_ROOT:-}"
  aegis_client_present=
  if [ -e "${aegis_root}/etc/aegis/client" ] || [ -L "${aegis_root}/etc/aegis/client" ] ||
      [ -f "${aegis_root}/var/lib/dpkg/info/frivane-client.list" ] ||
      [ -f "${aegis_root}/var/lib/dpkg/info/frivane.list" ]; then
    aegis_client_present=1
  fi
  /usr/bin/python3 -I -B - "${aegis_root:-/}" "${aegis_client_present}" <<'AEGIS_SERVER_PURGE_PY'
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

root, client = sys.argv[1], sys.argv[2] == '1'
trees = ['etc/aegis/server', 'var/lib/aegis-server', 'var/lib/aegis-install/server']
if not client:
    # Bundle-token store and prebuilt client bundles (relay credentials).
    trees.append('var/lib/aegis')
plans = []
deleting = False
try:
    points = mount_points()
    real_root = os.path.realpath(root)
    for relative in trees:
        plan = inspect(root, relative, points, real_root)
        if plan is not None:
            plans.append(plan)
    deleting = True
    for plan in plans:
        erase(*plan)
    for relative in ('etc/aegis', 'var/lib/aegis-install'):
        opened = open_parent(root, relative)
        if opened is not None:
            try:
                os.rmdir(opened[1], dir_fd=opened[0])
            except OSError:
                pass
            finally:
                os.close(opened[0])
                os.close(opened[2])
except (Refused, OSError, RecursionError) as error:
    print('AEGIS server purge refused: %s. %s' % (
        error, 'Deletion stopped; repeat the purge after fixing it.' if deleting else
        'Nothing was deleted; the aegis account was kept.'), file=sys.stderr)
    sys.exit(1)
finally:
    for plan in plans:
        release(plan)
AEGIS_SERVER_PURGE_PY
  if [ -z "${aegis_root}" ] && [ -z "${aegis_client_present}" ]; then
    aegis_uid="$(id -u aegis 2>/dev/null || true)"
    aegis_home="$(getent passwd aegis 2>/dev/null | cut -d: -f6,7 || true)"
    if [ -n "${aegis_uid}" ] && [ "${aegis_uid}" -lt 1000 ] &&
        [ "${aegis_home}" = "/var/lib/aegis-server:/usr/sbin/nologin" ]; then
      userdel aegis >/dev/null 2>&1 ||
        echo 'aegis-server purge kept the aegis system account: userdel failed' >&2
      if getent group aegis >/dev/null 2>&1; then
        groupdel aegis >/dev/null 2>&1 ||
          echo 'aegis-server purge kept the aegis group: groupdel failed' >&2
      fi
    fi
  fi
}
EOF
}

write_md5sums() {
  local stage_dir="$1"
  local debian_dir="$2"
  cargo run --locked -q -p aegis-measure -- write-deb-md5-sums \
    --stage-dir "${stage_dir}" \
    --debian-dir "${debian_dir}"
}

# Every AEGIS package that records the shared parents its preinst created:
# both split packages and the combined `aegis` DEB (build-deb-package.sh).
AEGIS_CREATED_PARENT_PACKAGES="aegis aegis-server aegis-client"

# Append the shell postrm half of the created-parent record for one package.
# A recorded parent goes while it is empty. One that another AEGIS package
# still fills (S1: the server's preinst created /usr/local/bin, the client
# binary is in it) is handed to the record of the first other AEGIS package
# dpkg still knows, whose own purge removes it once it is empty.
write_created_parents_remover() {
  local path="$1" package_name="$2" heirs="" other
  for other in ${AEGIS_CREATED_PARENT_PACKAGES}; do
    if [[ "${other}" != "${package_name}" ]]; then
      heirs="${heirs:+${heirs} }${other}"
    fi
  done
  sed -e "s/AEGIS_RECORD_PACKAGE/${package_name}/g" -e "s/AEGIS_RECORD_HEIRS/${heirs}/g" \
    >> "${path}" <<'EOF'
# Remove a shared parent only if this package's preinst created it and it is
# still empty. dpkg lists none of them; every other directory stays. A parent
# another AEGIS package still fills goes to that package's record.
aegis_remove_created_parents() {
  record_dir="${DPKG_ROOT:-}/var/lib/aegis-package"
  record="${record_dir}/AEGIS_RECORD_PACKAGE.created-dirs"
  if [ -f "${record}" ] && [ ! -L "${record}" ] && [ ! -L "${record_dir}" ]; then
    heir=
    for other in AEGIS_RECORD_HEIRS; do
      if [ -f "${DPKG_ROOT:-}/var/lib/dpkg/info/frivane${other#aegis}.postrm" ] ||
          [ -f "${DPKG_ROOT:-}/var/lib/dpkg/info/${other}.postrm" ]; then
        heir="${record_dir}/${other}.created-dirs"
        break
      fi
    done
    set -f
    for dir in $(sort -r -u "${record}"); do
      case " AEGIS_SHARED_PARENTS_SH " in
        *" ${dir} "*)
          if [ -d "${DPKG_ROOT:-}${dir}" ] && [ ! -L "${DPKG_ROOT:-}${dir}" ] &&
              ! rmdir "${DPKG_ROOT:-}${dir}" 2>/dev/null &&
              [ -n "${heir}" ] && [ ! -L "${heir}" ]; then
            (umask 077 && printf '%s\n' "${dir}" >> "${heir}") || true
          fi
          ;;
      esac
    done
    set +f
    rm -f "${record}"
  fi
  if [ -d "${record_dir}" ] && [ ! -L "${record_dir}" ]; then
    rmdir "${record_dir}" 2>/dev/null || true
  fi
}
EOF
}

# Print the staged shared parents as a JSON list of absolute paths, parents
# first. Every other staged directory is AEGIS-named and stays dpkg-owned.
package_shared_parents() {
  local stage_dir="$1"
  python3 -I -B - "${stage_dir}" "${PACKAGE_SHARED_PARENT_DIRS[@]}" <<'PY_SHARED_PARENTS'
import json
import os
import sys

stage, allowed = sys.argv[1], set(sys.argv[2:])
shared = []
for current, dirnames, _filenames in os.walk(stage):
    relative = os.path.relpath(current, stage)
    if relative == '.':
        dirnames[:] = [name for name in dirnames if name != 'DEBIAN']
        continue
    if any(part == 'aegis' or part.startswith('aegis-') for part in relative.split(os.sep)):
        continue
    if relative not in allowed:
        raise SystemExit('shared directory outside PACKAGE_SHARED_PARENT_DIRS: ' + relative)
    shared.append('/' + relative)
print(json.dumps(sorted(shared)))
PY_SHARED_PARENTS
}

# Bind the shared parents into the generated hooks: the Python hooks read a
# JSON literal, the shell hooks a word list. No placeholder may remain.
write_shared_parents() {
  local debian_dir="$1" parents="$2"
  python3 -I -B - "${debian_dir}" "${parents}" <<'PY_SHARED_HOOKS'
import json
import pathlib
import re
import sys

debian, parents = pathlib.Path(sys.argv[1]), json.loads(sys.argv[2])
assert type(parents) is list and parents == sorted(set(parents))
assert all(type(name) is str and re.fullmatch(r'(/[a-z0-9._-]+)+', name) for name in parents)
for name in ('preinst', 'postinst', 'prerm', 'postrm'):
    path = debian / name
    if not path.exists():
        continue
    body = path.read_text()
    # repr(compact canonical JSON), the form the release contract admits.
    body = body.replace('AEGIS_SHARED_PARENTS_JSON',
                        repr(json.dumps(parents, separators=(',', ':'))))
    body = body.replace('AEGIS_SHARED_PARENTS_SH', ' '.join(parents))
    assert 'AEGIS_SHARED_PARENTS' not in body, name
    path.write_text(body)
PY_SHARED_HOOKS
}

# dpkg-deb lists every staged directory. Drop exactly the shared parents (and
# the archive root) from data.tar, keep every other member's name, owner,
# mode, mtime and content in order, and reassemble the ar archive with the
# original member headers.
drop_shared_parent_entries() {
  local deb="$1" parents="$2"
  python3 -I -B - "${deb}" "${parents}" <<'PY_DROP_SHARED'
import io
import json
import lzma
import os
import sys
import tarfile

path, parents = sys.argv[1], json.loads(sys.argv[2])
drop = {'.'} | {name.lstrip('/') for name in parents}
with open(path, 'rb') as stream:
    raw = stream.read()
assert raw[:8] == b'!<arch>\n'
members, offset = [], 8
while offset < len(raw):
    header = raw[offset:offset + 60]
    assert len(header) == 60 and header[58:] == b'`\n'
    size = int(header[48:58].decode('ascii'))
    members.append([header, raw[offset + 60:offset + 60 + size]])
    offset += 60 + size + size % 2
names = [header[:16].decode('ascii').strip().rstrip('/') for header, _body in members]
assert names == ['debian-binary', 'control.tar.xz', 'data.tar.xz'], names
source = tarfile.open(fileobj=io.BytesIO(lzma.decompress(members[2][1], format=lzma.FORMAT_XZ)),
                      mode='r:')
output = io.BytesIO()
dropped = set()
with tarfile.open(fileobj=output, mode='w:', format=tarfile.GNU_FORMAT) as target:
    for member in source:
        relative = os.path.normpath(member.name)
        if member.isdir() and relative in drop:
            dropped.add(relative)
            continue
        parts = relative.split('/')
        assert relative != '.' and parts[0] != '..', member.name
        if member.isdir():
            assert any(part == 'aegis' or part.startswith('aegis-') for part in parts), relative
        target.addfile(member, source.extractfile(member) if member.isreg() else None)
assert dropped == drop, sorted(drop ^ dropped)
data = lzma.compress(output.getvalue(), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64, preset=6)
size = str(len(data)).encode('ascii')
assert len(size) <= 10
members[2] = [members[2][0][:48] + size.ljust(10) + members[2][0][58:], data]
temporary = path + '.shared-parents'
with open(temporary, 'wb') as stream:
    stream.write(b'!<arch>\n')
    for header, body in members:
        stream.write(header + body + (b'\n' if len(body) % 2 else b''))
os.replace(temporary, path)
PY_DROP_SHARED
}

# The server has no other pre-unpack work: create an absent shared parent for
# the unpack and record it. DPKG_ROOT is empty except in a chrootless run.
# The combined `aegis` DEB uses the same preinst under its own record name.
write_server_preinst() {
  local path="$1" package_name="${2:-aegis-server}"
  sed -e "s/AEGIS_RECORD_PACKAGE/${package_name}/g" > "${path}" <<'EOF'
#!/bin/sh
set -e

case "${1:-}" in
  install|upgrade)
    record_dir="${DPKG_ROOT:-}/var/lib/aegis-package"
    if [ -L "${record_dir}" ]; then
      echo 'AEGIS created-directory record is a link; install refused' >&2
      exit 1
    fi
    for dir in AEGIS_SHARED_PARENTS_SH; do
      if [ ! -e "${DPKG_ROOT:-}${dir}" ] && [ ! -L "${DPKG_ROOT:-}${dir}" ]; then
        mkdir -m 0755 "${DPKG_ROOT:-}${dir}"
        if [ ! -d "${record_dir}" ]; then
          mkdir -m 0700 "${record_dir}"
        fi
        (umask 077 && printf '%s\n' "${dir}" >> "${record_dir}/AEGIS_RECORD_PACKAGE.created-dirs")
      fi
    done
    ;;
esac

exit 0
EOF
  chmod 0755 "${path}"
}

build_package() {
  local package_name="$1"
  local package_title="$2"
  local stage_dir="${TMP_DIR}/${package_name}-stage"
  local debian_dir="${stage_dir}/DEBIAN"
  shift 2

  rm -rf "${stage_dir}"
  mkdir -p "${debian_dir}"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      usr/share/doc/aegis/LICENSE-MIT|usr/share/doc/aegis/LICENSE-APACHE|usr/share/doc/aegis/NOTICE|usr/share/doc/aegis/THIRD-PARTY-NOTICES)
        copy_rootfs_file "$1" "${stage_dir}" "usr/share/doc/${package_name}/${1##*/}"
        ;;
      usr/share/doc/aegis/third-party/h2/LICENSE|usr/share/doc/aegis/third-party/tungstenite/LICENSE-MIT|usr/share/doc/aegis/third-party/tungstenite/LICENSE-APACHE|usr/share/doc/aegis/third-party/quinn-proto/LICENSE-MIT|usr/share/doc/aegis/third-party/quinn-proto/LICENSE-APACHE|usr/share/doc/aegis/third-party/tomli/LICENSE|usr/share/doc/aegis/third-party/tomli/tomli-2.3.1.cdx.json)
        copy_rootfs_file "$1" "${stage_dir}" "usr/share/doc/${package_name}/${1#usr/share/doc/aegis/}"
        ;;
      *) copy_rootfs_file "$1" "${stage_dir}" ;;
    esac
    shift
  done

  copy_release_sfu_documents "${ROOTFS_DIR}" "${stage_dir}" "${package_name}"
  python3 -I -B - "${ROOT}/scripts/lib/package-license-metadata.py" \
    8bb866d163f46a4b3b962e5f61332237b34868adbedbbdc76b4da3f31e933f07 dep5 \
    --package "${package_name}" --license-dir "${stage_dir}/usr/share/doc/${package_name}" \
    --output "${stage_dir}/usr/share/doc/${package_name}/copyright" <<'PY_LICENSE_HELPER'
import hashlib, os, stat, sys
path, expected, *arguments = sys.argv[1:]
fd = None
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 65536:
        raise ValueError
    data = bytearray()
    while len(data) <= 65536:
        chunk = os.read(fd, min(65536, 65537 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
    after = os.fstat(fd)
    if (len(data) != before.st_size or (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
            (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) or hashlib.sha256(data).hexdigest() != expected):
        raise ValueError
except (OSError, ValueError, AttributeError):
    raise SystemExit('License helper source rejected') from None
finally:
    if fd is not None:
        os.close(fd)
sys.argv = [path, *arguments]
exec(compile(bytes(data), path, 'exec'), {'__name__': '__main__', '__file__': path})
PY_LICENSE_HELPER

  if [[ "${package_name}" == "aegis-client" ]]; then
    # BSD install(1) (used by the packaging contracts on macOS) has no GNU
    # -D semantics. Create each parent explicitly so the exact same builder is
    # portable to both the review host and the Linux package host.
    install -d -m 0755 "${stage_dir}/usr/share/aegis"
    install -m 0755 "${ROOT}/install.sh" "${stage_dir}/usr/share/aegis/install.sh"
    local rel
    for rel in "${CLIENT_INSTALLER_TOML_PATHS[@]}"; do
      local installer_destination="${stage_dir}/usr/share/aegis/scripts/lib/${rel}"
      install -d -m 0755 "$(dirname "${installer_destination}")"
      install -m 0500 "${ROOT}/scripts/lib/${rel}" "${installer_destination}"
    done
    for rel in "${CLIENT_AUTO_UNIT_PATHS[@]}"; do
      local payload_destination="${stage_dir}/usr/share/aegis/package-payload/${rel}"
      install -d -m 0755 "$(dirname "${payload_destination}")"
      install -m 0644 "${stage_dir}/${rel}" "${payload_destination}"
    done
  fi

  ln -s "${package_name}" "${stage_dir}/usr/local/bin/${package_name/aegis/frivane}"
  if [[ "${package_name}" == "aegis-client" ]]; then
    ln -s aegis-debian13 "${stage_dir}/usr/local/bin/frivane-debian13"
  fi
  write_control "${debian_dir}/control" "${package_name}" "${package_title}"
  if [[ "${package_name}" == "aegis-client" ]]; then
    write_client_preinst "${debian_dir}/preinst"
  else
    write_server_preinst "${debian_dir}/preinst"
  fi
  write_postinst "${debian_dir}/postinst" "${package_name}"
  write_prerm "${debian_dir}/prerm" "${package_name}"
  write_postrm "${debian_dir}/postrm" "${package_name}"
  if [[ "${package_name}" == "aegis-client" ]]; then
    write_client_upgrade_roster "${stage_dir}" "${debian_dir}"
  fi
  local shared_parents
  shared_parents="$(package_shared_parents "${stage_dir}")"
  write_shared_parents "${debian_dir}" "${shared_parents}"

  if [[ "${package_name}" == "aegis-server" ]]; then
    cat > "${debian_dir}/conffiles" <<'EOF'
/etc/default/aegis-server
EOF
  else
    cat > "${debian_dir}/conffiles" <<'EOF'
/etc/default/aegis-client
EOF
  fi

  write_md5sums "${stage_dir}" "${debian_dir}"

  local deb_name="${package_name/aegis/frivane}_${VERSION}_${DEB_ARCH}.deb"
  local unverified_deb="${UNVERIFIED_DIR}/${deb_name}"
  release_dpkg_deb --root-owner-group --build -Zxz "${stage_dir}" "${unverified_deb}" >/dev/null
  drop_shared_parent_entries "${unverified_deb}" "${shared_parents}"
  bash "${ROOT}/scripts/verify-deb-archive-ownership" "${unverified_deb}" >/dev/null

  cargo run --locked -q -p aegis-measure -- write-archive-sha256 \
    --archive "${unverified_deb}" \
    --sha256-path "${unverified_deb}.sha256"
}

build_package \
  "aegis-server" \
  "Frivane relay server" \
  "usr/local/bin/aegis-server" \
  "usr/lib/systemd/system/aegis-server.service" \
  "usr/lib/sysusers.d/aegis-server.conf" \
  "usr/lib/tmpfiles.d/aegis-server.conf" \
  "etc/default/aegis-server" \
  "usr/share/aegis/examples/aegis-server.toml.example" \
  "${SERVER_HELPER_PATHS[@]}" \
  "usr/lib/systemd/system-preset/90-aegis-server.preset" \
  "usr/share/doc/aegis/README.server.Debian" \
  "usr/share/doc/aegis/README.md" \
  "${PROJECT_LICENSE_PATHS[@]}" \
  "${H2_LICENSE_PATH}" \
  "${TUNGSTENITE_LICENSE_PATHS[@]}" \
  "${QUINN_PROTO_LICENSE_PATHS[@]}" \
  "${TOMLI_DOCUMENT_PATHS[@]}"

build_package \
  "aegis-client" \
  "Frivane Linux client" \
  "usr/local/bin/aegis-client" \
  "usr/local/bin/aegis-debian13" \
  "usr/lib/systemd/system/aegis-client.service" \
  "usr/lib/tmpfiles.d/aegis-client.conf" \
  "usr/lib/systemd/system-preset/90-aegis-client.preset" \
  "usr/share/doc/aegis/README.client.Debian" \
  "etc/default/aegis-client" \
  "usr/share/aegis/examples/config.example.toml" \
  "usr/local/lib/aegis/helpers/lib/aegis-gateway.sysusers.conf" \
  "${CLIENT_PROTECTED_HELPER_PATHS[@]}" \
  "${CLIENT_AUTO_UNIT_PATHS[@]}" \
  "${PROJECT_LICENSE_PATHS[@]}" \
  "${H2_LICENSE_PATH}" \
  "${TUNGSTENITE_LICENSE_PATHS[@]}" \
  "${QUINN_PROTO_LICENSE_PATHS[@]}" \
  "${TOMLI_DOCUMENT_PATHS[@]}"

cargo run --locked -q -p aegis-measure -- build-split-deb-manifest \
  --output-dir "${UNVERIFIED_DIR}" \
  --version "${VERSION}" \
  --deb-arch "${DEB_ARCH}"
"${ROOT}/scripts/verify-split-deb-package-set" \
  "${UNVERIFIED_DIR}" --arch "${DEB_ARCH}" --version "${VERSION}" >/dev/null
# The packaged ELFs, not only the build tree: right e_machine, no GLIBC_PRIVATE,
# and libm from DT_NEEDED libm.so.6 (arm64 r1178 shipped static libm).
python3 -I -B "${ROOT}/scripts/check-linux-elf-imports.py" \
  --arch "${DEB_ARCH}" --require-needed libm.so.6 \
  --deb-member "${UNVERIFIED_DIR}/frivane-server_${VERSION}_${DEB_ARCH}.deb" usr/local/bin/aegis-server \
  --deb-member "${UNVERIFIED_DIR}/frivane-client_${VERSION}_${DEB_ARCH}.deb" usr/local/bin/aegis-client >&2

python3 -I -B "${ROOT}/scripts/check-linux-elf-imports.py" --arch "${DEB_ARCH}" \
  --deb-member "${UNVERIFIED_DIR}/frivane-client_${VERSION}_${DEB_ARCH}.deb" usr/local/bin/aegis-debian13 >&2
verify_release_host_paths "${UNVERIFIED_DIR}"/frivane-*.deb

# A reused output directory must not retain a different same-arch version that
# could be selected by a downstream glob after the new marker appears.
shopt -s nullglob
for existing in "${OUTPUT_DIR}"/frivane-*"_${DEB_ARCH}.deb" \
                "${OUTPUT_DIR}"/frivane-*"_${DEB_ARCH}.deb.sha256"; do
  existing_name="$(basename "${existing}")"
  case "${existing_name}" in
    "frivane-server_${VERSION}_${DEB_ARCH}.deb"|"frivane-client_${VERSION}_${DEB_ARCH}.deb"|\
    "frivane-server_${VERSION}_${DEB_ARCH}.deb.sha256"|"frivane-client_${VERSION}_${DEB_ARCH}.deb.sha256") ;;
    *) echo "stale same-arch split DEB output: ${existing}" >&2; exit 1 ;;
  esac
done
shopt -u nullglob

# Keep the previous complete set until both packages and metadata pass. The
# manifest is removed first and restored last as the publication marker.
rm -f "${OUTPUT_DIR}/split-deb-packages.manifest.json"
for name in "frivane-server_${VERSION}_${DEB_ARCH}.deb" "frivane-client_${VERSION}_${DEB_ARCH}.deb"; do
  mv "${UNVERIFIED_DIR}/${name}" "${OUTPUT_DIR}/${name}"
  mv "${UNVERIFIED_DIR}/${name}.sha256" "${OUTPUT_DIR}/${name}.sha256"
done
mv "${UNVERIFIED_DIR}/split-deb-packages.manifest.json" "${OUTPUT_DIR}/split-deb-packages.manifest.json"

cat <<EOF
Split Debian packages created
-----------------------------
Server package:
  ${OUTPUT_DIR}/frivane-server_${VERSION}_${DEB_ARCH}.deb

Client package:
  ${OUTPUT_DIR}/frivane-client_${VERSION}_${DEB_ARCH}.deb

Manifest:
  ${OUTPUT_DIR}/split-deb-packages.manifest.json
EOF
