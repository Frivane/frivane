"""Unexpected worker failures must not masquerade as a healthy service/probe."""

import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[2]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


guardian = load("g5_guardian", "scripts/lib/aegis_auto_guardian.py")
chrome = load("g5_chrome", "scripts/refresh-chrome-profile.py")


class WorkerFailureTests(unittest.TestCase):
    def test_unclassified_request_failure_terminates_the_guardian(self):
        for kind in (KeyError, TypeError, LookupError):
            with self.subTest(kind=kind):
                daemon, peer = guardian.Guardian(), Mock()
                daemon.serve_one = Mock(side_effect=kind("private failure data"))
                with patch.object(guardian.os, "_exit", side_effect=SystemExit(1)) as exit_, \
                        redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        daemon._serve_worker(peer)
                exit_.assert_called_once_with(1)

    def test_expected_refusal_closes_before_diagnostics_even_with_broken_stderr(self):
        for error in (OSError("closed"), ValueError("closed")):
            with self.subTest(kind=type(error)):
                daemon, peer, stream = guardian.Guardian(), Mock(), Mock()
                daemon.serve_one = Mock(side_effect=guardian.Refused("request_refused"))

                def write(_text):
                    peer.close.assert_called_once()
                    raise error

                stream.write.side_effect = write
                with redirect_stderr(stream):
                    daemon._serve_worker(peer)
                peer.close.assert_called_once()

    def test_failed_request_channel_close_terminates_the_guardian(self):
        daemon, peer = guardian.Guardian(), Mock()
        daemon.serve_one = Mock(side_effect=guardian.Refused("request_refused"))
        peer.close.side_effect = OSError("close failed")
        with patch.object(guardian.os, "_exit", side_effect=SystemExit(1)) as exit_, \
                redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                daemon._serve_worker(peer)
        exit_.assert_called_once_with(1)

    def test_actual_daemon_thread_failure_exits_process_not_just_thread(self):
        code = f"""
import importlib.util, threading
from unittest.mock import Mock
spec = importlib.util.spec_from_file_location('guardian', {str(ROOT / 'scripts/lib/aegis_auto_guardian.py')!r})
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
daemon = module.Guardian()
daemon.serve_one = Mock(side_effect=LookupError('private failure data'))
worker = threading.Thread(target=daemon._serve_worker, args=(Mock(),), daemon=True)
worker.start()
worker.join(3)
raise SystemExit(42)
"""
        result = subprocess.run([sys.executable, "-I", "-B", "-c", code],
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(b"private failure data", result.stderr)


class QuicCaptureFailureTests(unittest.TestCase):
    def test_completed_empty_listener_still_reports_no_quic(self):
        sock = Mock()
        sock.getsockname.return_value = ("127.0.0.1", 12345)
        with patch.object(chrome.socket, "socket", return_value=sock), \
                patch.object(chrome.time, "time", side_effect=[0, 20]), \
                patch.object(chrome, "launch_chrome"):
            self.assertIsNone(chrome.capture_quic("chrome", "unused"))
        sock.close.assert_called_once()

    def test_unexpected_listener_failure_is_not_a_missing_quic_capture(self):
        sock = Mock()
        sock.getsockname.return_value = ("127.0.0.1", 12345)
        sock.recvfrom.return_value = (b"initial", ("127.0.0.1", 23456))
        caught = []
        with patch.object(chrome.socket, "socket", return_value=sock), \
                patch.object(chrome, "launch_chrome"), \
                patch.object(chrome, "quic_initial_connection_ids", return_value=(b"a", b"b")), \
                patch.object(chrome, "decrypt_quic_initial", side_effect=LookupError("private failure data")), \
                patch.object(threading, "excepthook", side_effect=lambda args: caught.append(args.exc_type)):
            with self.assertRaisesRegex(RuntimeError, "^chrome_quic_capture_worker_failed$"):
                chrome.capture_quic("chrome", "unused")
        self.assertEqual(caught, [])
        sock.close.assert_called_once()

    def test_inflight_listener_cannot_publish_partial_capture(self):
        sock, worker = Mock(), Mock()
        sock.getsockname.return_value = ("127.0.0.1", 12345)
        worker.is_alive.return_value = True
        with patch.object(chrome.socket, "socket", return_value=sock), \
                patch.object(chrome.threading, "Thread", return_value=worker), \
                patch.object(chrome, "launch_chrome"):
            with self.assertRaisesRegex(RuntimeError, "^chrome_quic_capture_worker_unfinished$"):
                chrome.capture_quic("chrome", "unused")
        sock.close.assert_called_once()


class PartialCaptureFailureTests(unittest.TestCase):
    def test_reset_h2_probe_can_retry_and_publish_a_complete_result(self):
        server, tls, context = Mock(), Mock(), Mock()
        server.getsockname.return_value = ("127.0.0.1", 12345)
        server.accept.return_value = (Mock(), ("127.0.0.1", 23456))
        context.wrap_socket.side_effect = [OSError("probe reset"), tls]
        tls.recv.return_value = b"PRI * HTTP/2.0" + b"x" * 64
        tls.selected_alpn_protocol.return_value = "h2"
        with patch.object(chrome.socket, "socket", return_value=server), \
                patch.object(chrome.ssl, "SSLContext", return_value=context), \
                patch.object(chrome, "make_cert", return_value=("cert", "key")), \
                patch.object(chrome, "launch_chrome"), \
                patch.object(chrome, "parse_h2_frames", return_value=[]):
            self.assertEqual(chrome.capture_h2("chrome", "unused")["alpn"], "h2")
        self.assertEqual(context.wrap_socket.call_count, 2)

    def test_tls_record_is_not_published_before_tuple_validation(self):
        server, conn, bad_peer = Mock(), Mock(), Mock()
        server.getsockname.return_value = ("127.0.0.1", 12345)
        server.accept.return_value = (conn, bad_peer)
        bad_peer.__getitem__ = Mock(side_effect=LookupError("private failure data"))
        with patch.object(chrome.socket, "socket", return_value=server), \
                patch.object(chrome, "read_tls_record", return_value=b"complete record"), \
                patch.object(chrome, "launch_chrome"):
            with self.assertRaisesRegex(RuntimeError, "^chrome_tls_capture_worker_failed$"):
                chrome._capture_tls_record("chrome", "unused")
        server.close.assert_called_once()

    def test_h2_bytes_are_not_published_before_alpn_readback(self):
        clock = [0]
        server, tls, context = Mock(), Mock(), Mock()
        server.getsockname.return_value = ("127.0.0.1", 12345)
        server.accept.return_value = (Mock(), ("127.0.0.1", 23456))
        context.wrap_socket.return_value = tls
        tls.recv.return_value = b"PRI * HTTP/2.0" + b"x" * 64

        def failed_alpn():
            clock[0] = 20
            raise LookupError("private failure data")

        tls.selected_alpn_protocol.side_effect = failed_alpn
        with patch.object(chrome.socket, "socket", return_value=server), \
                patch.object(chrome.ssl, "SSLContext", return_value=context), \
                patch.object(chrome, "make_cert", return_value=("cert", "key")), \
                patch.object(chrome, "launch_chrome"), \
                patch.object(chrome, "parse_h2_frames", return_value=[]), \
                patch.object(chrome.time, "time", side_effect=lambda: clock[0]):
            with self.assertRaisesRegex(RuntimeError, "^chrome_h2_capture_worker_failed$"):
                chrome.capture_h2("chrome", "unused")

    def test_fetch_responses_are_not_published_before_tls_close(self):
        clock = [0]
        server, tls, context = Mock(), Mock(), Mock()
        server.getsockname.return_value = ("127.0.0.1", 12345)
        server.accept.return_value = (Mock(), ("127.0.0.1", 23456))
        context.wrap_socket.return_value = tls

        def failed_close():
            clock[0] = 20
            raise LookupError("private failure data")

        tls.close.side_effect = failed_close
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(chrome, "canonical_private_fetch_dir", return_value=Path(tmp)), \
                patch.object(chrome.socket, "socket", return_value=server), \
                patch.object(chrome.ssl, "SSLContext", return_value=context), \
                patch.object(chrome, "make_cert", return_value=("cert", "key")), \
                patch.object(chrome, "launch_chrome"), \
                patch.object(chrome, "accepted_fetch_socket_tuple", return_value={}), \
                patch.object(chrome, "serve_h2_fetch_probe", return_value=1), \
                patch.object(chrome, "read_private_netlog", return_value=b"{}") as netlog, \
                patch.object(chrome, "select_fetch_post_event", return_value={
                    "params": {"headers": ["content-type: text/plain"]}}), \
                patch.object(chrome.time, "time", side_effect=lambda: clock[0]):
            with self.assertRaisesRegex(RuntimeError, "^chrome_fetch_capture_worker_failed$"):
                chrome.capture_fetch_post("chrome", "unused")
        netlog.assert_not_called()


if __name__ == "__main__":
    unittest.main()
