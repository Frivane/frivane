#!/usr/bin/python3 -I
"""Install the exact PowerShell runtime required by the Linux CI contracts.

The operator downloads ASSET_URL separately, then supplies that local archive.
This installer never trusts its filename: size, SHA-256 and archive shape are
checked before a root-owned immutable-version directory is admitted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

VERSION = '7.7.0'
ASSET_URL = ('https://github.com/PowerShell/PowerShell/releases/download/'
             'v7.7.0/powershell-7.7.0-linux-x64.tar.gz')
ASSET_SIZE = 76_881_682
ASSET_SHA256 = 'c89d9c682d2c403dfe726f3df948e359675235a5bd6fab535776de69729ca0cb'
ROOT = Path('/opt/aegis-runner-tools')
TARGET = ROOT / ('powershell-' + VERSION)
LINK = Path('/usr/local/bin/pwsh')
RECEIPT = '.aegis-pinned-powershell.json'
MAX_MEMBERS = 2_000
MAX_EXPANDED_BYTES = 1 << 30


class Refused(RuntimeError):
    pass


def need(condition: bool, reason: str) -> None:
    if not condition:
        raise Refused(reason)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def verify_archive(path: Path, expected_size: int = ASSET_SIZE,
                   expected_sha256: str = ASSET_SHA256) -> None:
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink() and
         info.st_nlink == 1, 'archive_not_unique_regular_file')
    need(info.st_size == expected_size, 'archive_size_mismatch')
    need(sha256(path) == expected_sha256, 'archive_sha256_mismatch')


def copy_verified_archive(source: Path, destination: Path,
                          expected_size: int = ASSET_SIZE,
                          expected_sha256: str = ASSET_SHA256) -> None:
    """Copy from one pinned source fd into root-private staging and verify it."""
    before = source.lstat()
    need(stat.S_ISREG(before.st_mode) and not source.is_symlink() and
         before.st_nlink == 1, 'archive_not_unique_regular_file')
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        opened = os.fstat(source_fd)
        need((opened.st_dev, opened.st_ino, opened.st_size, opened.st_nlink) ==
             (before.st_dev, before.st_ino, before.st_size, before.st_nlink) and
             stat.S_ISREG(opened.st_mode), 'archive_changed_before_copy')
        output_fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                            os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        digest = hashlib.sha256()
        total = 0
        try:
            while chunk := os.read(source_fd, 1 << 20):
                total += len(chunk)
                need(total <= expected_size, 'archive_size_mismatch')
                digest.update(chunk)
                view = memoryview(chunk)
                while view:
                    written = os.write(output_fd, view)
                    need(written > 0, 'archive_copy_short_write')
                    view = view[written:]
            os.fsync(output_fd)
        finally:
            os.close(output_fd)
    finally:
        os.close(source_fd)
    need(total == expected_size, 'archive_size_mismatch')
    need(digest.hexdigest() == expected_sha256, 'archive_sha256_mismatch')


def safe_extract(archive: Path, destination: Path, owner: int = 0,
                 group: int = 0) -> None:
    with tarfile.open(archive, mode='r:gz') as bundle:
        members = bundle.getmembers()
        need(0 < len(members) <= MAX_MEMBERS, 'archive_member_bound')
        names: set[str] = set()
        expanded = 0
        for member in members:
            name = PurePosixPath(member.name)
            need(member.name not in names, 'archive_duplicate_member')
            names.add(member.name)
            need(member.name and not name.is_absolute() and '..' not in name.parts,
                 'archive_unsafe_path')
            need(member.isdir() or member.isreg(), 'archive_unsupported_member')
            if member.isreg():
                expanded += member.size
                need(expanded <= MAX_EXPANDED_BYTES, 'archive_expanded_bound')
        bundle.extractall(destination, members=members, filter='data')

    count = 0
    for parent, directories, files in os.walk(destination, followlinks=False):
        for name in directories + files:
            count += 1
            need(count <= MAX_MEMBERS, 'extracted_member_bound')
            path = Path(parent) / name
            info = path.lstat()
            need((stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)) and
                 not path.is_symlink(), 'extracted_unsafe_member')
            os.chown(path, owner, group, follow_symlinks=False)
            os.chmod(path, stat.S_IMODE(info.st_mode) & ~0o022,
                     follow_symlinks=False)


def expected_receipt() -> dict[str, object]:
    return {'schema': 'aegis_runner_pinned_powershell_v1',
            'version': VERSION, 'asset_url': ASSET_URL,
            'asset_size': ASSET_SIZE, 'asset_sha256': ASSET_SHA256}


def write_receipt(root: Path) -> None:
    raw = (json.dumps(expected_receipt(), sort_keys=True,
                      separators=(',', ':')) + '\n').encode()
    fd = os.open(root / RECEIPT, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
    with os.fdopen(fd, 'wb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


def validate_tree(root: Path = TARGET, run_binary: bool = True) -> None:
    info = root.lstat()
    need(stat.S_ISDIR(info.st_mode) and not root.is_symlink() and
         info.st_uid == 0 and info.st_gid == 0 and
         not (stat.S_IMODE(info.st_mode) & 0o022), 'unsafe_install_root')
    receipt_path = root / RECEIPT
    receipt_info = receipt_path.lstat()
    need(stat.S_ISREG(receipt_info.st_mode) and not receipt_path.is_symlink() and
         receipt_info.st_uid == 0 and receipt_info.st_gid == 0 and
         receipt_info.st_nlink == 1, 'unsafe_install_receipt')
    need(json.loads(receipt_path.read_text(encoding='utf-8')) == expected_receipt(),
         'install_receipt_mismatch')
    binary = root / 'pwsh'
    binary_info = binary.lstat()
    need(stat.S_ISREG(binary_info.st_mode) and not binary.is_symlink() and
         binary_info.st_uid == 0 and binary_info.st_gid == 0 and
         binary_info.st_nlink == 1 and
         stat.S_IMODE(binary_info.st_mode) & 0o111,
         'unsafe_powershell_binary')
    if run_binary:
        result = subprocess.run(
            [str(binary), '-NoLogo', '-NoProfile', '-NonInteractive',
             '-Command', '[Console]::Out.Write($PSVersionTable.PSVersion.ToString())'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            timeout=30, check=False)
        need(result.returncode == 0 and result.stdout == VERSION,
             'powershell_runtime_mismatch')


def ensure_link(root: Path = TARGET, link: Path = LINK) -> None:
    parent = link.parent.lstat()
    need(stat.S_ISDIR(parent.st_mode) and not link.parent.is_symlink() and
         parent.st_uid == 0 and parent.st_gid == 0 and
         not (stat.S_IMODE(parent.st_mode) & 0o022), 'unsafe_link_parent')
    expected = str(root / 'pwsh')
    if link.is_symlink():
        need(os.readlink(link) == expected, 'existing_powershell_link_refused')
    elif link.exists():
        raise Refused('existing_powershell_link_refused')
    else:
        os.symlink(expected, link)


def validate_install(root: Path = TARGET, link: Path = LINK,
                     run_binary: bool = True) -> None:
    validate_tree(root, run_binary)
    need(link.is_symlink() and os.readlink(link) == str(root / 'pwsh'),
         'powershell_link_mismatch')


def immutable_target_present(root: Path = TARGET) -> bool:
    try:
        info = root.lstat()
    except FileNotFoundError:
        return False
    need(stat.S_ISDIR(info.st_mode) and not root.is_symlink(),
         'unsafe_install_root')
    return True


def install(archive: Path) -> None:
    need(os.geteuid() == 0, 'root_required')
    need(sys.platform == 'linux' and os.uname().machine == 'x86_64',
         'linux_x86_64_required')
    ROOT.mkdir(mode=0o755, parents=False, exist_ok=True)
    root_info = ROOT.lstat()
    need(stat.S_ISDIR(root_info.st_mode) and not ROOT.is_symlink() and
         root_info.st_uid == 0 and root_info.st_gid == 0 and
         stat.S_IMODE(root_info.st_mode) == 0o755, 'unsafe_tools_root')
    # Refuse an unrelated command path before publishing any new tree.  An
    # exact dangling link is admitted so an interrupted prior install remains
    # recoverable on the next invocation.
    expected_link = str(TARGET / 'pwsh')
    if LINK.is_symlink():
        need(os.readlink(LINK) == expected_link,
             'existing_powershell_link_refused')
    elif LINK.exists():
        raise Refused('existing_powershell_link_refused')
    # lstat, unlike Path.exists(), also sees a dangling symlink.  Never let
    # rename replace any pre-existing object at the immutable target name.
    if immutable_target_present():
        validate_tree()
        ensure_link()
        validate_install()
        return
    stage = Path(tempfile.mkdtemp(prefix='.powershell-' + VERSION + '-', dir=ROOT))
    payload = stage / 'payload'
    private_archive = stage / 'asset.tar.gz'
    try:
        payload.mkdir(mode=0o700)
        copy_verified_archive(archive, private_archive)
        safe_extract(private_archive, payload)
        binary = payload / 'pwsh'
        binary_info = binary.lstat()
        need(stat.S_ISREG(binary_info.st_mode) and not binary.is_symlink(),
             'archive_missing_powershell')
        os.chmod(binary, stat.S_IMODE(binary_info.st_mode) | 0o755)
        write_receipt(payload)
        os.chmod(payload, 0o755)
        os.rename(payload, TARGET)
        ensure_link()
        validate_install()
    except Exception:
        raise
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--archive', type=Path, required=True)
    args = parser.parse_args()
    try:
        need(args.archive.is_absolute(), 'absolute_archive_path_required')
        install(args.archive)
    except (OSError, ValueError, Refused, subprocess.SubprocessError) as error:
        detail = str(error) if isinstance(error, Refused) else type(error).__name__
        print('pinned PowerShell install refused: ' + detail, file=sys.stderr)
        return 1
    print('pinned PowerShell ' + VERSION + ': PASS')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
