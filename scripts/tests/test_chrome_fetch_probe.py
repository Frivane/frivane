"""The local H2 server must complete a fetch POST before reading netlog order."""

import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "refresh_chrome_fetch_probe", ROOT / "scripts" / "refresh-chrome-profile.py"
)
assert SPEC and SPEC.loader
REFRESH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REFRESH)

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def frame(kind, flags, stream, payload=b""):
    return (len(payload).to_bytes(3, "big") + bytes((kind, flags))
            + stream.to_bytes(4, "big") + payload)


class FakeTls:
    def __init__(self, reads):
        self.reads = list(reads)
        self.writes = []

    def recv(self, _limit):
        return self.reads.pop(0) if self.reads else b""

    def sendall(self, data):
        self.writes.append(data)


class ChromeFetchProbe(unittest.TestCase):
    def test_netlog_selects_exact_post_after_options_preflight(self):
        def event(method, path="/aegis-header-probe", kind=17):
            return {
                "type": kind,
                "params": {
                    "weight": 220,
                    "exclusive": True,
                    "parent_stream_id": 0,
                    "headers": [
                        f":method: {method}",
                        ":authority: 127.0.0.1:8443",
                        ":scheme: https",
                        f":path: {path}",
                        "content-type: text/plain",
                    ],
                },
            }
        log = {
            "constants": {"logEventTypes": {"HTTP2_SESSION_SEND_HEADERS": 17}},
            "events": [event("OPTIONS"), event("POST", kind=99), event("POST")],
        }
        selected = REFRESH.select_fetch_post_headers(log, "127.0.0.1:8443")
        self.assertIn(":method: POST", selected["headers"])
        with self.assertRaisesRegex(RuntimeError, "ambiguous"):
            REFRESH.select_fetch_post_headers(
                {**log, "events": [event("POST"), event("POST")]},
                "127.0.0.1:8443",
            )
        with self.assertRaisesRegex(RuntimeError, "missing"):
            REFRESH.select_fetch_post_headers(
                {**log, "events": [event("OPTIONS"), event("POST", path="/wrong")]},
                "127.0.0.1:8443",
            )

    def test_local_h2_probe_sends_settings_and_cors_response(self):
        client = FakeTls([
            PREFACE + frame(4, 0, 0) + frame(1, 5, 1, b"\x82"),
        ])
        self.assertEqual(REFRESH.serve_h2_fetch_probe(client), 1)
        self.assertEqual(client.writes[0], frame(4, 0, 0))
        self.assertIn(frame(4, 1, 0), client.writes)
        response = next(blob for blob in client.writes if len(blob) >= 9 and blob[3] == 1)
        self.assertEqual(int.from_bytes(response[5:9], "big"), 1)
        self.assertIn(b"access-control-allow-origin", response)
        self.assertIn(b"access-control-allow-private-network", response)

    def test_local_h2_probe_refuses_malformed_preface(self):
        client = FakeTls([b"GET / HTTP/1.1\r\n"])
        with self.assertRaisesRegex(RuntimeError, "HTTP/2 preface"):
            REFRESH.serve_h2_fetch_probe(client)

    def test_local_h2_probe_records_exact_post_stream_priority(self):
        wire = []
        payload = b"\x00\x00\x00\x00\x48\x82"
        client = FakeTls([PREFACE + frame(4, 0, 0) + frame(1, 0x25, 3, payload)])
        self.assertEqual(REFRESH.serve_h2_fetch_probe(client, wire), 1)
        self.assertEqual(len(wire), 1)
        self.assertEqual(wire[0]["stream_id"], 3)
        self.assertEqual(wire[0]["priority"],
                         {"exclusive": False, "dependency": 0, "weight": 73})
        self.assertEqual(wire[0]["payload_len"], len(payload))

    def test_local_h2_probe_refuses_truncated_priority(self):
        client = FakeTls([PREFACE + frame(1, 0x24, 3, b"\x82")])
        with self.assertRaisesRegex(RuntimeError, "priority truncated"):
            REFRESH.serve_h2_fetch_probe(client, [])

    def test_local_h2_probe_refuses_padded_priority_before_misparse(self):
        client = FakeTls([PREFACE + frame(1, 0x2d, 3, b"\x01\x00\x00\x00\x00\x48\x82\x00")])
        with self.assertRaisesRegex(RuntimeError, "padded HEADERS refused"):
            REFRESH.serve_h2_fetch_probe(client, [])


if __name__ == "__main__":
    unittest.main()
