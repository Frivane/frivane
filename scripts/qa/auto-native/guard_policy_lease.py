"""Read-only guardian-held guard-policy lock and reported nft snapshot.

Prerequisite only. It never emits a deny ACK, starts capture, sends to PID 1,
changes nft/routes or grants an AUTO phase. A future positive actor path needs
an installed guardian, protected expected policy, packet-specific native trace,
external oracle and a lease that remains held through each effect.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import selectors
import socket
import stat
import struct
import subprocess
import time
from pathlib import Path

from native_guard_readback import (MAX_JSON, _projection, _read,
                                   reported_terminal_drop_handles)

SOCKET_REQUEST = b"SNAPSHOT\n"
BRACKET_REQUEST = b"BRACKET\n"
BRACKET_DONE = b"DONE\n"
SCHEMA = "aegis_auto_guard_policy_diagnostic_v1"
BRACKET_SCHEMA = "aegis_auto_guard_policy_bracket_diagnostic_v1"
LOCK_WAIT_SECONDS = 2.0
NFT_SECONDS = 3.0
CLIENT_LEASE_SECONDS = 5.0
BRACKET_SECONDS = 8.0
NFT_STDERR_LIMIT = 4096


class Refused(Exception):
    pass


def _need(value: bool, message: str) -> None:
    if not value:
        raise Refused(message)


def _trusted_parent(path: Path, uid: int) -> None:
    parent = path.parent.lstat()
    _need(stat.S_ISDIR(parent.st_mode) and parent.st_uid == uid and
          parent.st_mode & 0o022 == 0, "untrusted parent directory")


def _owned_file(path: Path, uid: int) -> int:
    _trusted_parent(path, uid)
    fd = os.open(path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        actual = os.fstat(fd)
        named = path.lstat()
        _need(stat.S_ISREG(actual.st_mode) and actual.st_uid == uid and actual.st_nlink == 1,
              "guard lock is not an owned regular file")
        _need(stat.S_IMODE(actual.st_mode) & 0o077 == 0,
              "guard lock has broad permissions")
        _need((actual.st_dev, actual.st_ino) == (named.st_dev, named.st_ino),
              "guard lock path changed")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _revalidate_lock(fd: int, path: Path, uid: int) -> None:
    actual = os.fstat(fd)
    named = path.lstat()
    _need(stat.S_ISREG(actual.st_mode) and actual.st_uid == uid and actual.st_nlink == 1,
          "held guard lock changed")
    _need(stat.S_IMODE(actual.st_mode) & 0o077 == 0 and
          (actual.st_dev, actual.st_ino) == (named.st_dev, named.st_ino),
          "guard lock path substituted")


def _require_no_split_marker(lock: Path, uid: int) -> None:
    """Refuse while the guard helper has released this flock for recovery.

    Existence is enough to revoke a diagnostic bracket. The marker is written
    and fsynced under the same lock before the helper unlocks; only completed
    explicit recovery may remove it. It is not positive native authority.
    """
    _trusted_parent(lock, uid)
    marker = lock.with_name(lock.name.removesuffix(".lock") + ".auto-lease-split")
    try:
        marker.lstat()
    except FileNotFoundError:
        return
    raise Refused("guard-policy lease split or recovery pending")


def _flock_bounded(fd: int) -> None:
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise Refused("guard-policy lock busy") from None
            time.sleep(0.01)


def _spawn_pinned(fd: int, path: Path) -> subprocess.Popen:
    _need(Path("/proc/self/fd").is_dir(), "Linux fd exec is unavailable")
    return subprocess.Popen(
        [str(path), "--json", "list", "table", "inet", "aegis_device_guard"],
        executable=f"/proc/self/fd/{fd}", pass_fds=(fd,),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
        env={"PATH": "/usr/sbin:/usr/bin", "LANG": "C", "LC_ALL": "C"},
    )


def _nft_bounded(path: Path, uid: int) -> bytes:
    # Production entry fixes the executable path; hold the verified inode
    # through exec so a pathname swap cannot substitute diagnostic readback.
    _trusted_parent(path, uid)
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        executable = os.fstat(fd)
        named = path.lstat()
        _need(stat.S_ISREG(executable.st_mode) and executable.st_uid == uid and
              executable.st_nlink == 1 and executable.st_mode & 0o022 == 0 and
              executable.st_mode & 0o111 != 0 and
              (executable.st_dev, executable.st_ino) == (named.st_dev, named.st_ino),
              "untrusted nft executable")
        proc = _spawn_pinned(fd, path)
    finally:
        os.close(fd)
    selector = selectors.DefaultSelector()
    output = bytearray()
    errors = bytearray()
    try:
        selector.register(proc.stdout, selectors.EVENT_READ, output)
        selector.register(proc.stderr, selectors.EVENT_READ, errors)
        deadline = time.monotonic() + NFT_SECONDS
        while selector.get_map():
            remaining = deadline - time.monotonic()
            _need(remaining > 0, "nft readback timed out")
            for key, _ in selector.select(remaining):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                key.data.extend(chunk)
                _need(len(output) <= MAX_JSON and len(errors) <= NFT_STDERR_LIMIT,
                      "nft readback exceeded bound")
        _need(proc.wait(timeout=max(0.001, deadline - time.monotonic())) == 0,
              "nft readback failed")
        return bytes(output)
    except BaseException:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        proc.wait(timeout=2)
        raise
    finally:
        selector.close()
        proc.stdout.close()
        proc.stderr.close()


def _boot() -> str:
    with open("/proc/sys/kernel/random/boot_id", "rb") as stream:
        value = stream.read(80).strip().decode("ascii")
    _need(len(value) == 36 and value.count("-") == 4 and
          all(c in "0123456789abcdef-" for c in value), "invalid boot ID")
    return value


def _netns_inode() -> int:
    value = os.stat("/proc/self/ns/net").st_ino
    _need(type(value) is int and value > 0, "invalid network namespace")
    return value


def _snapshot(nft: Path, uid: int) -> dict:
    raw = _nft_bounded(nft, uid)
    projected, counters = _projection(_read(raw))
    handles = reported_terminal_drop_handles(raw)
    # The FD pins the executable inode across exec, but no installed binary
    # digest is trusted here. Its JSON is a diagnostic claim, never a native
    # kernel witness or transaction-bound ACK.
    return {
        "schema": SCHEMA,
        "diagnostic_only": True,
        "ack": False,
        "binary_provenance_verified": False,
        "boot_id": _boot(),
        "netns_ino": _netns_inode(),
        "nft_reported_policy_sha256": hashlib.sha256(projected).hexdigest(),
        "nft_reported_output_drop_packets": counters["output"][0],
        "nft_reported_forward_drop_packets": counters["forward"][0],
        "nft_reported_output_drop_handle": handles.output,
        "nft_reported_forward_drop_handle": handles.forward,
    }


def _compare_diagnostic_bracket(before: dict, after: dict) -> dict:
    """Compare guardian observations; never turn them into an effect grant.

    Neither JSON readback is authenticated to the kernel. A positive delta is
    deliberately not required: an unrelated packet could change a counter,
    and a real challenged packet needs its own native trace and sink oracle.
    """
    stable = ("schema", "diagnostic_only", "ack", "binary_provenance_verified",
              "boot_id", "netns_ino", "nft_reported_policy_sha256",
              "nft_reported_output_drop_handle", "nft_reported_forward_drop_handle")
    required = set(stable) | {"nft_reported_output_drop_packets",
                              "nft_reported_forward_drop_packets"}
    if (type(before) is not dict or type(after) is not dict or
            set(before) != required or set(after) != required or
            any(before.get(k) != after.get(k) for k in stable) or
            before.get("schema") != SCHEMA or before.get("diagnostic_only") is not True or
            before.get("ack") is not False or
            before.get("binary_provenance_verified") is not False or
            type(before.get("boot_id")) is not str or
            type(before.get("netns_ino")) is not int or
            type(before.get("nft_reported_policy_sha256")) is not str or
            any(type(before.get(k)) is not int for k in
                ("nft_reported_output_drop_handle", "nft_reported_forward_drop_handle"))):
        raise Refused("guard diagnostic identity changed")
    deltas = {}
    for chain in ("output", "forward"):
        key = f"nft_reported_{chain}_drop_packets"
        a, b = before.get(key), after.get(key)
        if type(a) is not int or type(b) is not int or a < 0 or b < a:
            raise Refused("guard diagnostic counter reset")
        deltas[chain] = b - a
    return {
        "schema": BRACKET_SCHEMA,
        "diagnostic_only": True,
        "ack": False,
        "binary_provenance_verified": False,
        "boot_id": before["boot_id"],
        "netns_ino": before["netns_ino"],
        "nft_reported_policy_sha256": before["nft_reported_policy_sha256"],
        "nft_reported_output_drop_handle": before["nft_reported_output_drop_handle"],
        "nft_reported_forward_drop_handle": before["nft_reported_forward_drop_handle"],
        "nft_reported_output_drop_delta": deltas["output"],
        "nft_reported_forward_drop_delta": deltas["forward"],
    }


class Guardian:
    def __init__(self, lock: Path, socket_dir: Path, nft: Path,
                 *, uid: int = 0):
        self.lock = lock
        self.socket_dir = socket_dir
        self.nft = nft
        self.uid = uid
        self.sock_path = socket_dir / "policy.sock"
        self.singleton_path = socket_dir / "guardian.lock"
        self.singleton_fd: int | None = None
        self.server: socket.socket | None = None
        self.socket_identity: tuple[int, int] | None = None

    def open(self) -> None:
        _need(self.server is None and self.singleton_fd is None,
              "guardian already opened")
        directory = self.socket_dir.lstat()
        _need(stat.S_ISDIR(directory.st_mode) and directory.st_uid == self.uid and
              stat.S_IMODE(directory.st_mode) == 0o700, "untrusted runtime directory")
        # A process-lifetime flock distinguishes a stale socket after SIGKILL
        # from a live peer in the bind/listen interval. Keep the lock file;
        # deleting it would allow two processes to lock different inodes.
        try:
            created = os.open(self.singleton_path,
                              os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                              0o600)
        except FileExistsError:
            pass
        else:
            os.close(created)
        fd = _owned_file(self.singleton_path, self.uid)
        try:
            _flock_bounded(fd)
            _revalidate_lock(fd, self.singleton_path, self.uid)
            try:
                old = self.sock_path.lstat()
            except FileNotFoundError:
                pass
            else:
                _need(stat.S_ISSOCK(old.st_mode) and old.st_uid == self.uid and
                      stat.S_IMODE(old.st_mode) == 0o600 and old.st_nlink == 1,
                      "untrusted socket path")
                self.sock_path.unlink()
            server = socket.socket(socket.AF_UNIX,
                                   socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
            try:
                server.bind(str(self.sock_path))
                os.chmod(self.sock_path, 0o600)
                named = self.sock_path.lstat()
                _need(stat.S_ISSOCK(named.st_mode) and named.st_uid == self.uid and
                      stat.S_IMODE(named.st_mode) == 0o600,
                      "untrusted bound socket")
                server.listen(4)
                self.server = server
                self.socket_identity = (named.st_dev, named.st_ino)
                self.singleton_fd = fd
            except BaseException:
                server.close()
                raise
        except BaseException:
            os.close(fd)
            raise

    def close(self) -> None:
        try:
            if self.server is not None:
                self.server.close()
                self.server = None
            try:
                named = self.sock_path.lstat()
            except FileNotFoundError:
                pass
            else:
                if self.socket_identity == (named.st_dev, named.st_ino) and stat.S_ISSOCK(named.st_mode):
                    self.sock_path.unlink()
        finally:
            self.socket_identity = None
            if self.singleton_fd is not None:
                os.close(self.singleton_fd)
                self.singleton_fd = None

    def serve_one(self) -> None:
        _need(self.server is not None, "guardian not opened")
        client, _ = self.server.accept()
        try:
            client.settimeout(CLIENT_LEASE_SECONDS)
            credentials = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            pid, uid, gid = struct.unpack("3i", credentials)
            _need(pid > 1 and uid == self.uid and gid >= 0,
                  "foreign guardian peer")
            request = client.recv(64)
            _need(request in (SOCKET_REQUEST, BRACKET_REQUEST), "invalid diagnostic request")
            fd = _owned_file(self.lock, self.uid)
            try:
                _flock_bounded(fd)
                _revalidate_lock(fd, self.lock, self.uid)
                if request == BRACKET_REQUEST:
                    _require_no_split_marker(self.lock, self.uid)
                snapshot = _snapshot(self.nft, self.uid)
                _revalidate_lock(fd, self.lock, self.uid)
                client.sendall(json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode() + b"\n")
                if request == BRACKET_REQUEST:
                    # The client performs only an independently reviewed effect
                    # while this exact flock remains held. This diagnostic
                    # protocol itself cannot authorize that effect.
                    deadline = time.monotonic() + BRACKET_SECONDS
                    client.settimeout(max(0.001, deadline - time.monotonic()))
                    _need(client.recv(64) == BRACKET_DONE,
                          "missing or malformed bracket completion")
                    _need(time.monotonic() < deadline, "bracket deadline expired")
                    _revalidate_lock(fd, self.lock, self.uid)
                    _require_no_split_marker(self.lock, self.uid)
                    after = _snapshot(self.nft, self.uid)
                    _need(time.monotonic() < deadline, "bracket deadline expired")
                    _revalidate_lock(fd, self.lock, self.uid)
                    result = _compare_diagnostic_bracket(snapshot, after)
                    client.sendall(json.dumps(result, sort_keys=True,
                                              separators=(",", ":")).encode() + b"\n")
                    _need(time.monotonic() < deadline, "bracket deadline expired")
                    client.settimeout(max(0.001, deadline - time.monotonic()))
                # Hold the same flock until the client closes, with a hard bound.
                # This is a short diagnostic lease, not an effect grant.
                _need(client.recv(1) == b"", "unexpected lease payload")
                _revalidate_lock(fd, self.lock, self.uid)
            finally:
                os.close(fd)  # OS releases flock even on process death.
        finally:
            client.close()

    def serve_forever(self) -> None:
        self.open()
        try:
            while True:
                try:
                    self.serve_one()
                except (Refused, OSError, ValueError, TimeoutError):
                    # Per-request refusal is fail-closed. No kernel mutation or
                    # positive ACK exists, and the next request is fresh.
                    continue
        finally:
            self.close()


def main() -> None:
    _need(os.name == "posix" and os.geteuid() == 0 and hasattr(socket, "SO_PEERCRED"),
          "installed Linux root guardian required")
    # Fixed installed paths: no caller-controlled path or environment override.
    guardian = Guardian(
        Path("/var/lib/aegis-install/client/device-guard.conf.lock"),
        Path("/run/aegis-auto-guard"), Path("/usr/sbin/nft"),
    )
    guardian.serve_forever()


if __name__ == "__main__":
    main()
