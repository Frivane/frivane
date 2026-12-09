#!/usr/bin/env python3
"""The disposable relay certificate passes strict TLS validation, offline."""
import importlib.util
import os
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import unittest
from unittest import mock


class LocalRelayCertificates(unittest.TestCase):
    def test_strict_tls_chain_hostname_and_h2_alpn(self):
        path = Path(__file__).with_name('local-relay-fixture.py')
        spec = importlib.util.spec_from_file_location('checked_relay_fixture', path)
        fixture = importlib.util.module_from_spec(spec)
        with mock.patch.dict(os.environ, {'AEGIS_ANDROID_UDP_QUIC_DATAGRAM': '0'}):
            spec.loader.exec_module(fixture)
        with tempfile.TemporaryDirectory(prefix='relay-tls-test-') as name:
            fixture.ROOT = Path(name)
            ca, _, cert, key = fixture.tls_credentials()
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.minimum_version = ssl.TLSVersion.TLSv1_3
            server.load_cert_chain(cert, key)
            server.set_alpn_protocols(['h2'])
            client = ssl.create_default_context(cafile=str(ca))
            client.minimum_version = ssl.TLSVersion.TLSv1_3
            client.verify_flags |= ssl.VERIFY_X509_STRICT
            client.set_alpn_protocols(['h2'])
            errors = []
            negotiated = []
            with socket.socket() as listener:
                listener.bind(('127.0.0.1', 0))
                listener.listen(1)
                listener.settimeout(5)

                def accept():
                    try:
                        raw, _ = listener.accept()
                        with raw:
                            raw.settimeout(5)
                            with server.wrap_socket(raw, server_side=True) as tls:
                                negotiated.append(tls.selected_alpn_protocol())
                    except Exception as error:
                        errors.append(type(error).__name__)

                worker = threading.Thread(target=accept)
                worker.start()
                try:
                    with socket.create_connection(listener.getsockname(), timeout=5) as raw:
                        with client.wrap_socket(raw, server_hostname=fixture.SNI) as tls:
                            self.assertEqual(tls.selected_alpn_protocol(), 'h2')
                finally:
                    worker.join(timeout=6)
                self.assertFalse(worker.is_alive(), 'owned TLS worker did not finish')
            self.assertEqual(errors, [])
            self.assertEqual(negotiated, ['h2'])


if __name__ == '__main__':
    unittest.main()
