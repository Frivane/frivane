#!/usr/bin/python3 -I
"""Preserve a broken dedicated x64 runner checkout before actions/checkout.

Install this exact file as /usr/local/libexec/aegis-runner-workspace-guard.py.
It takes no arguments. The only write target is the dedicated runner checkout.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import sys
import time

WORKSPACE = Path('/var/lib/aegis-runner/aegis/aegis')
QUARANTINE = Path('/var/lib/aegis-runner-workspace-quarantine')
RUNNER_USER = 'runner'
MAX_ENTRIES = 200_000
MAX_SCAN_SECONDS = 30
MAX_ALLOCATED_BYTES = 256 << 30
MAX_RECEIPT_BYTES = 4096


class Refused(RuntimeError):
    pass


def need(ok: bool, reason: str) -> None:
    if not ok:
        raise Refused(reason)


def directory(path: Path, uid: int, gid: int | None = None,
              mode: int | None = None) -> os.stat_result:
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and not path.is_symlink() and
         info.st_uid == uid and info.st_nlink >= 2 and
         (gid is None or info.st_gid == gid) and
         not (stat.S_IMODE(info.st_mode) & 0o022) and
         (mode is None or stat.S_IMODE(info.st_mode) == mode), 'unsafe_directory')
    return info


def decode_mountinfo_path(value: str) -> str:
    """Decode the four octal escapes permitted by proc(5) mountinfo."""
    escapes = {'040': ' ', '011': '\t', '012': '\n', '134': '\\'}
    result = []
    cursor = 0
    while cursor < len(value):
        if value[cursor] != '\\':
            result.append(value[cursor])
            cursor += 1
            continue
        code = value[cursor + 1:cursor + 4]
        need(len(code) == 3 and code in escapes, 'mountinfo_escape_malformed')
        result.append(escapes[code])
        cursor += 4
    return ''.join(result)


def mountpoints() -> set[str]:
    result = set()
    with open('/proc/self/mountinfo', 'r', encoding='ascii') as stream:
        for line in stream:
            fields = line.split()
            need(len(fields) >= 10, 'mountinfo_malformed')
            result.add(decode_mountinfo_path(fields[4]))
    return result


def scan(root: Path, owner: int, group: int, deadline: float) -> tuple[int, bool, str]:
    """Metadata-only scan; refuse hazards before any rename."""
    root_info = root.lstat()
    need(stat.S_ISDIR(root_info.st_mode) and not root.is_symlink() and
         root_info.st_uid == owner and root_info.st_nlink >= 2,
         'unsafe_workspace_root')
    root_dev = root_info.st_dev
    count = 0
    allocated = 0
    foreign = False
    # Cargo intentionally creates hard-linked aliases inside target/ (for
    # example build-script-build and build_script_build).  Retaining the
    # complete workspace preserves those links safely, but a link whose other
    # name is outside the workspace would make the retained tree share mutable
    # storage with an unretained path.  Count every regular-file inode and
    # admit it only when all of its names are present in this bounded scan.
    hardlinks: dict[tuple[int, int], list[int]] = {}
    stack = [root]
    while stack:
        need(time.monotonic() < deadline, 'workspace_scan_timeout')
        current = stack.pop()
        current_info = current.lstat()
        need(stat.S_ISDIR(current_info.st_mode) and not current.is_symlink() and
             current_info.st_dev == root_dev, 'directory_changed_during_scan')
        current_fd = os.open(current, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            opened = os.fstat(current_fd)
            need((opened.st_dev, opened.st_ino) ==
                 (current_info.st_dev, current_info.st_ino),
                 'directory_changed_during_scan')
            entries = os.scandir(current_fd)
        except Exception:
            os.close(current_fd)
            raise
        try:
            with entries:
                for entry in entries:
                    count += 1
                    need(count <= MAX_ENTRIES and time.monotonic() < deadline,
                         'workspace_scan_bound')
                    info = os.stat(entry.name, dir_fd=current_fd, follow_symlinks=False)
                    need(info.st_dev == root_dev, 'cross_device_entry')
                    need(not stat.S_ISLNK(info.st_mode), 'symlink_entry')
                    need(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode),
                         'special_entry')
                    if stat.S_ISREG(info.st_mode):
                        key = (info.st_dev, info.st_ino)
                        link = hardlinks.setdefault(key, [info.st_nlink, 0])
                        need(link[0] == info.st_nlink and info.st_nlink >= 1,
                             'hardlink_changed_during_scan')
                        if link[1] == 0:
                            allocated += info.st_blocks * 512
                        link[1] += 1
                    else:
                        allocated += info.st_blocks * 512
                    need(allocated <= MAX_ALLOCATED_BYTES, 'workspace_byte_bound')
                    foreign |= info.st_uid != owner or info.st_gid != group
                    if stat.S_ISDIR(info.st_mode):
                        stack.append(current / entry.name)
        finally:
            os.close(current_fd)
    need(all(expected == seen for expected, seen in hardlinks.values()),
         'hardlinked_entry')
    git_path = root / '.git'
    try:
        git_info = git_path.lstat()
        healthy_git = (stat.S_ISDIR(git_info.st_mode) and
                       git_info.st_uid == owner and git_info.st_gid == group)
        if healthy_git:
            git_fd = os.open(git_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                opened = os.fstat(git_fd)
                need((opened.st_dev, opened.st_ino) ==
                     (git_info.st_dev, git_info.st_ino), 'git_changed_during_scan')
                # A detached or truncated .git is not enough to admit checkout cleanup.
                for required in ('HEAD', 'config', 'objects', 'refs'):
                    required_info = os.stat(required, dir_fd=git_fd,
                                            follow_symlinks=False)
                    healthy_git &= (stat.S_ISDIR(required_info.st_mode) if required in
                                    ('objects', 'refs') else stat.S_ISREG(required_info.st_mode))
                if healthy_git:
                    head_fd = os.open('HEAD', os.O_RDONLY | os.O_NOFOLLOW,
                                      dir_fd=git_fd)
                    try:
                        head_info = os.fstat(head_fd)
                        healthy_git &= (stat.S_ISREG(head_info.st_mode) and
                                        head_info.st_nlink == 1 and
                                        0 < head_info.st_size <= 256)
                        if healthy_git:
                            value = os.read(head_fd, 257).strip()
                            healthy_git &= bool(re.fullmatch(
                                rb'(?:ref: refs/(?:heads|tags)/[A-Za-z0-9._/-]+|[0-9a-f]{40})',
                                value))
                    finally:
                        os.close(head_fd)
            finally:
                os.close(git_fd)
    except FileNotFoundError:
        healthy_git = False
    return count, foreign, 'foreign_owner' if foreign else 'missing_or_invalid_git' if not healthy_git else 'healthy'


def exclusive_json(path: Path, value: dict) -> None:
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()
    need(len(raw) <= MAX_RECEIPT_BYTES, 'receipt_too_large')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, 'wb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


def repair_at(workspace: Path, quarantine: Path, owner: int, group: int,
              mounts: set[str]) -> str:
    directory(quarantine, 0, 0, 0o700)
    directory(workspace.parent.parent, owner, group)
    directory(workspace.parent, owner, group)
    root = directory(workspace, owner, group)
    need(root.st_dev == quarantine.stat().st_dev, 'cross_device_quarantine')
    need(not any(path == str(workspace) or path.startswith(str(workspace) + '/')
                 for path in mounts), 'workspace_mountpoint')
    count, foreign, reason = scan(workspace, owner, group,
                                  time.monotonic() + MAX_SCAN_SECONDS)
    if count == 0 or not foreign and reason == 'healthy':
        return 'HEALTHY'
    nonce = secrets.token_hex(16)
    name = 'checkout-' + nonce
    source_fd = os.open(workspace.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    quarantine_fd = os.open(quarantine, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        before = os.stat(workspace.name, dir_fd=source_fd, follow_symlinks=False)
        need((before.st_dev, before.st_ino, before.st_uid, before.st_gid) ==
             (root.st_dev, root.st_ino, root.st_uid, root.st_gid),
             'workspace_changed_before_quarantine')
        intent = {'schema': 'aegis_runner_checkout_quarantine_v1',
                  'status': 'INTENT', 'entry_count': count, 'reason': reason,
                  'workspace_dev': root.st_dev, 'workspace_ino': root.st_ino,
                  'epoch': int(time.time()), 'quarantine_name': name}
        exclusive_json(quarantine / (name + '.intent.json'), intent)
        # Persist the intent's directory entry before moving the checkout.
        # File-level fsync alone does not make the name crash-durable.
        os.fsync(quarantine_fd)
        os.rename(workspace.name, name, src_dir_fd=source_fd,
                  dst_dir_fd=quarantine_fd)
        retained = os.stat(name, dir_fd=quarantine_fd, follow_symlinks=False)
        need((retained.st_dev, retained.st_ino, retained.st_uid, retained.st_gid) ==
             (root.st_dev, root.st_ino, root.st_uid, root.st_gid),
             'quarantined_workspace_mismatch')
        try:
            os.mkdir(workspace.name, 0o755, dir_fd=source_fd)
            new_fd = os.open(workspace.name,
                             os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                             dir_fd=source_fd)
            try:
                os.fchown(new_fd, owner, group)
                os.fchmod(new_fd, 0o755)
                os.fsync(new_fd)
            finally:
                os.close(new_fd)
        except Exception:
            try:
                os.rmdir(workspace.name, dir_fd=source_fd)
            except OSError:
                pass
            if not workspace.exists():
                os.rename(name, workspace.name, src_dir_fd=quarantine_fd,
                          dst_dir_fd=source_fd)
            raise
        os.fsync(source_fd)
        os.fsync(quarantine_fd)
        exclusive_json(quarantine / (name + '.complete.json'),
                       dict(intent, status='QUARANTINED'))
        os.fsync(quarantine_fd)
    finally:
        os.close(source_fd)
        os.close(quarantine_fd)
    return 'QUARANTINED'


def repair() -> str:
    need(os.geteuid() == 0 and not sys.argv[1:], 'root_no_arguments_required')
    account = pwd.getpwnam(RUNNER_USER)
    owner, group = account.pw_uid, account.pw_gid
    need(owner != 0 and group != 0, 'dedicated_runner_required')
    directory(Path('/var'), 0)
    directory(Path('/var/lib'), 0)
    return repair_at(WORKSPACE, QUARANTINE, owner, group, mountpoints())


if __name__ == '__main__':
    try:
        print(repair())
    except (OSError, Refused, KeyError) as error:
        print('runner workspace guard refused: ' + type(error).__name__,
              file=sys.stderr)
        raise SystemExit(1)
