import fcntl
import json
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import guard_policy_lease as lease
from test_native_guard_readback import table


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-guard-lease-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.root.chmod(0o700)
        self.lock = self.root / "guard.lock"
        self.lock.write_bytes(b"")
        self.lock.chmod(0o600)
        self.nft = self.root / "nft"
        self.set_nft(json.dumps(table(4, 2)))
        # macOS cannot exec a /proc/self/fd pinned Linux binary. Keep the
        # native readback/boundary tests local, and test pinned argv separately.
        self.spawn_patch = mock.patch.object(lease, "_spawn_pinned", side_effect=self.run_fake_nft)
        self.spawn_patch.start()
        self.addCleanup(self.spawn_patch.stop)

    def set_nft(self, data):
        self.nft.write_text("#!/bin/sh\n/bin/cat <<'END'\n" + data + "\nEND\n")
        self.nft.chmod(0o700)

    def run_fake_nft(self, _fd, path):
        return subprocess.Popen([str(path), "--json", "list", "table", "inet",
                                 "aegis_device_guard"], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env={"PATH": "/usr/sbin:/usr/bin"})

    def test_linux_spawn_executes_held_fd_not_pathname(self):
        self.spawn_patch.stop()
        try:
            with mock.patch.object(Path, "is_dir", return_value=True), \
                 mock.patch.object(lease.subprocess, "Popen") as spawn:
                lease._spawn_pinned(17, self.nft)
            args, kwargs = spawn.call_args
            self.assertEqual(args[0][0], str(self.nft))
            self.assertEqual(kwargs["executable"], "/proc/self/fd/17")
            self.assertEqual(kwargs["pass_fds"], (17,))
        finally:
            self.spawn_patch.start()

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED") and Path("/proc/self/fd").exists(),
                         "Linux pinned executable path required")
    def test_live_linux_pinned_exec_survives_path_replacement(self):
        self.spawn_patch.stop()
        try:
            replacement = self.root / "replacement-nft"
            replacement.write_text("#!/bin/sh\n/bin/cat <<'END'\n" +
                                   json.dumps(table(99, 99)) + "\nEND\n")
            replacement.chmod(0o700)
            real_spawn = lease._spawn_pinned

            def replace_path_after_fd_open(fd, path):
                os.replace(replacement, path)
                return real_spawn(fd, path)

            with mock.patch.object(lease, "_spawn_pinned", side_effect=replace_path_after_fd_open):
                raw = lease._nft_bounded(self.nft, os.getuid())
            self.assertIn(b'"packets": 4', raw)
            self.assertNotIn(b'"packets": 99', raw)
        finally:
            self.spawn_patch.start()

    def test_snapshot_is_explicit_diagnostic_only(self):
        with mock.patch.object(lease, "_boot", return_value="00000000-0000-0000-0000-000000000001"), \
             mock.patch.object(lease, "_netns_inode", return_value=42):
            observed = lease._snapshot(self.nft, os.getuid())
        self.assertEqual(observed["schema"], lease.SCHEMA)
        self.assertEqual(observed["diagnostic_only"], True)
        self.assertEqual(observed["ack"], False)
        self.assertEqual(observed["binary_provenance_verified"], False)
        self.assertEqual(observed["nft_reported_output_drop_packets"], 4)
        self.assertEqual(observed["nft_reported_output_drop_handle"], 6)
        self.assertEqual(observed["nft_reported_forward_drop_handle"], 7)
        self.assertNotIn("policy_sha256", observed)
        self.assertNotIn("grant", observed)

    def test_oversize_nft_readback_is_bounded_and_refused(self):
        self.set_nft("X" * (lease.MAX_JSON + 1))
        with self.assertRaises(lease.Refused):
            lease._nft_bounded(self.nft, os.getuid())

    def test_malformed_native_table_is_refused(self):
        self.set_nft('{"nftables":[] }')
        with mock.patch.object(lease, "_boot", return_value="00000000-0000-0000-0000-000000000001"), \
             mock.patch.object(lease, "_netns_inode", return_value=42):
            with self.assertRaises(ValueError):
                lease._snapshot(self.nft, os.getuid())

    def test_lock_is_exclusive_and_released_on_fd_close(self):
        first = lease._owned_file(self.lock, os.getuid())
        second = lease._owned_file(self.lock, os.getuid())
        try:
            lease._flock_bounded(first)
            with mock.patch.object(lease, "LOCK_WAIT_SECONDS", 0.02):
                with self.assertRaises(lease.Refused):
                    lease._flock_bounded(second)
        finally:
            os.close(first)
        try:
            lease._flock_bounded(second)
            lease._revalidate_lock(second, self.lock, os.getuid())
        finally:
            os.close(second)

    def test_symlink_and_replaced_lock_refused(self):
        symlink = self.root / "alias.lock"
        symlink.symlink_to(self.lock)
        with self.assertRaises(OSError):
            lease._owned_file(symlink, os.getuid())
        fd = lease._owned_file(self.lock, os.getuid())
        try:
            replacement = self.root / "replacement.lock"
            replacement.write_bytes(b"")
            replacement.chmod(0o600)
            os.replace(replacement, self.lock)
            with self.assertRaises(lease.Refused):
                lease._revalidate_lock(fd, self.lock, os.getuid())
        finally:
            os.close(fd)

    def test_broad_lock_permissions_refused(self):
        self.lock.chmod(0o666)
        with self.assertRaises(lease.Refused):
            lease._owned_file(self.lock, os.getuid())

    def test_broad_parent_permissions_refused(self):
        self.root.chmod(0o777)
        with self.assertRaises(lease.Refused):
            lease._owned_file(self.lock, os.getuid())

    def test_untrusted_nft_executable_refused(self):
        self.nft.chmod(0o777)
        with self.assertRaises(lease.Refused):
            lease._nft_bounded(self.nft, os.getuid())
        self.nft.unlink()
        self.nft.symlink_to("/bin/echo")
        with self.assertRaises((lease.Refused, OSError)):
            lease._nft_bounded(self.nft, os.getuid())

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED") and Path("/proc/self/ns/net").exists(),
                         "Linux Unix socket lifecycle required")
    def test_singleton_lock_refuses_live_peer_then_recovers_stale_socket(self):
        first = lease.Guardian(self.lock, self.root, self.nft, uid=os.getuid())
        second = lease.Guardian(self.lock, self.root, self.nft, uid=os.getuid())
        first.open()
        try:
            with mock.patch.object(lease, "LOCK_WAIT_SECONDS", 0.02):
                with self.assertRaises(lease.Refused):
                    second.open()
            self.assertIsNone(second.singleton_fd)
            # Simulate SIGKILL: kernel closes descriptors; pathname stays.
            first.server.close()
            first.server = None
            os.close(first.singleton_fd)
            first.singleton_fd = None
            first.socket_identity = None
            self.assertTrue(first.sock_path.exists())
            second.open()
            self.assertTrue(second.sock_path.exists())
        finally:
            second.close()
            first.close()

    def test_guardian_diagnostic_response_keeps_competing_mutator_out(self):
        observed = {}

        class Client:
            def settimeout(self, value):
                observed["timeout"] = value

            def getsockopt(self, *_):
                return struct.pack("3i", os.getpid(), os.getuid(), os.getgid())

            def recv(self, _):
                return lease.SOCKET_REQUEST if "requested" not in observed else b""

            def sendall(self, payload):
                observed["requested"] = True
                observed["response"] = json.loads(payload)
                rival = lease._owned_file(self_lock, os.getuid())
                try:
                    with mock.patch.object(lease, "LOCK_WAIT_SECONDS", 0.02):
                        with self_assert_raises(lease.Refused):
                            lease._flock_bounded(rival)
                finally:
                    os.close(rival)

            def close(self):
                observed["closed"] = True

        class Server:
            def accept(self):
                return Client(), None

        self_lock = self.lock
        self_assert_raises = self.assertRaises
        guard = lease.Guardian(self.lock, self.root, self.nft, uid=os.getuid())
        guard.server = Server()
        with mock.patch.object(lease.socket, "SO_PEERCRED", 17, create=True), \
             mock.patch.object(lease, "_snapshot", return_value={"diagnostic_only": True, "ack": False}):
            guard.serve_one()
        self.assertEqual(observed["timeout"], lease.CLIENT_LEASE_SECONDS)
        self.assertEqual(observed["response"]["ack"], False)
        self.assertTrue(observed["closed"])
        rival = lease._owned_file(self.lock, os.getuid())
        try:
            lease._flock_bounded(rival)
        finally:
            os.close(rival)

    def test_guardian_refuses_foreign_peer_before_lock_or_snapshot(self):
        class Client:
            def settimeout(self, _):
                pass

            def getsockopt(self, *_):
                return struct.pack("3i", os.getpid(), os.getuid() + 1, os.getgid())

            def close(self):
                pass

        class Server:
            def accept(self):
                return Client(), None

        guard = lease.Guardian(self.lock, self.root, self.nft, uid=os.getuid())
        guard.server = Server()
        with mock.patch.object(lease.socket, "SO_PEERCRED", 17, create=True), \
             mock.patch.object(lease, "_snapshot") as snapshot:
            with self.assertRaises(lease.Refused):
                guard.serve_one()
            snapshot.assert_not_called()

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED") and Path("/proc/self/ns/net").exists(),
                         "Linux peer credentials and procfs required")
    def test_live_socket_holds_lock_until_client_disconnect(self):
        guard = lease.Guardian(self.lock, self.root, self.nft, uid=os.getuid())
        guard.open()
        self.addCleanup(guard.close)
        with mock.patch.object(lease, "_boot", return_value="00000000-0000-0000-0000-000000000001"):
            worker = threading.Thread(target=guard.serve_one)
            worker.start()
            client = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            try:
                client.connect(str(guard.sock_path))
                client.sendall(lease.SOCKET_REQUEST)
                response = json.loads(client.recv(4096))
                self.assertFalse(response["ack"])
                rival = lease._owned_file(self.lock, os.getuid())
                try:
                    with mock.patch.object(lease, "LOCK_WAIT_SECONDS", 0.02):
                        with self.assertRaises(lease.Refused):
                            lease._flock_bounded(rival)
                finally:
                    os.close(rival)
            finally:
                client.close()
            worker.join(timeout=2)
            self.assertFalse(worker.is_alive())
            rival = lease._owned_file(self.lock, os.getuid())
            try:
                lease._flock_bounded(rival)
            finally:
                os.close(rival)


if __name__ == "__main__":
    unittest.main()
