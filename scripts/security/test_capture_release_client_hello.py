#!/usr/bin/env python3
"""The guest capture: what it refuses, and the whole sequence with a stand-in program and tcpdump."""
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_release_client_hello as tool
import test_extract_client_hello as wire

# The wire fixtures use documentation addresses, which the capture itself never dials.
RELAY = wire.SERVER
STAND = tuple(map(ipaddress.ip_network, ("192.0.2.0/24", "10.0.0.0/8", "fe80::/10")))
# `ip netns exec NS CMD...` runs CMD; tcpdump writes the pcap a real one would see once the client has dialled.
IP = '#!/bin/sh\nshift 3\nexec "$@"\n'
TCPDUMP = """#!{python}
import os, shutil, sys, time
out = sys.argv[sys.argv.index("-w") + 1]
with open(out, "wb") as f: f.write(open({pcap!r}, "rb").read()[:24])
while not os.path.exists({dialled!r}): time.sleep(0.05)
with open(out, "ab") as f: f.write(open({pcap!r}, "rb").read()[24:])
time.sleep(60)
"""
PROGRAM = """#!{python}
import pathlib, sys, time, tomllib
if sys.argv[1:3] == ["device", "bundle-render"]:
    text = '[relay]\\nserver = "{relay}"\\nserver_name = "relay.lab"\\n[socks]\\nlisten = "127.0.0.1:1080"\\nauth_file = "/identity/socks-auth.json"\\n[ingress]\\nprimary = "wide"\\n[ingress.wide]\\nenabled = true\\n'
    pathlib.Path(sys.argv[sys.argv.index("--output") + 1]).write_text(text)
else:
    config = pathlib.Path(sys.argv[2])
    assert 'primary = "socks5"' in config.read_text() and "enabled = true" not in config.read_text()
    socks = tomllib.loads(config.read_text())["socks"]
    assert "auth_file" not in socks and len(socks["auth_token"]) == 64 and socks["listen"] == "127.0.0.1:1080"
    assert (config.parent / "ca.pem").exists() and (config.parent / "inner-ca.pem").exists()
    pathlib.Path({dialled!r}).write_text("x")
    time.sleep({alive})
"""


class Capture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-capture-test-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        (self.base / "bin").mkdir()
        (self.base / "bundle").mkdir()
        for name in ("outer-ca.pem", "inner-ca.pem"):
            (self.base / "bundle" / name).write_text("ca")
        self.pcap, self.dialled = str(self.base / "truth.pcap"), str(self.base / "dialled")
        Path(self.pcap).write_bytes(wire.pcap(wire.connection(wire.CHROME[0]), 113))
        self.tool("ip", IP)
        self.tool("tcpdump", TCPDUMP.format(python=sys.executable, pcap=self.pcap, dialled=self.dialled))
        tools = mock.patch.object(tool, "TOOLS", {name: (str(self.base / "bin" / name),) for name in ("ip", "tcpdump")})
        tools.start()
        self.addCleanup(tools.stop)

    def stand(self):
        networks = mock.patch.object(tool, "STAND_NETWORKS", STAND)
        networks.start()
        self.addCleanup(networks.stop)

    def tool(self, name, text):
        path = self.base / "bin" / name
        path.write_text(text)
        path.chmod(0o755)

    def drive(self, alive=60, seconds=20, relay="%s:%d" % RELAY):
        self.stand()
        work = Path(tempfile.mkdtemp(dir=self.base))
        program = work / "aegis-client"
        program.write_text(PROGRAM.format(python=sys.executable, dialled=self.dialled, alive=alive, relay=relay))
        program.chmod(0o700)
        return program, tool.drive(program, work, self.base / "identity", self.base / "bundle", "ns", RELAY, seconds)

    def test_the_first_flight_of_the_exact_program_is_recorded(self):
        program, pcap = self.drive()
        hello, record = tool.record_of("x86_64", "a" * 64, program.read_bytes(), pcap.read_bytes(), RELAY)
        self.assertEqual(hello, wire.CHROME[0])
        self.assertEqual(record["program_sha256"], tool.receipts.sha(program.read_bytes()))
        self.assertEqual((record["arch"], record["archive_sha256"], record["connections"]), ("x86_64", "a" * 64, 1))
        self.assertEqual(record["capture_sha256"], tool.receipts.sha(pcap.read_bytes()))

    def test_a_client_that_stops_or_never_dials_is_a_refusal(self):
        Path(self.pcap).write_bytes(wire.pcap([], 113))
        with self.assertRaisesRegex(tool.Refused, "client_refused_to_run"):
            self.drive(alive=0)
        _, pcap = self.drive(seconds=3)
        with self.assertRaisesRegex(tool.Refused, "no_whole_connection"):
            tool.record_of("x86_64", "a" * 64, b"p", pcap.read_bytes(), RELAY)

    def test_the_local_socks_listener_gets_a_password_of_its_own(self):
        token = "ab" * 32
        rendered = '[relay]\nserver = "x"\n[socks]\nlisten = "127.0.0.1:1080"\nauth_file = "/i/socks-auth.json"\nauth_user = "u"\n'
        socks = tool.tomllib.loads(tool.socks_only(rendered, token))["socks"]
        self.assertEqual(socks, {"listen": "127.0.0.1:1080", "auth_token": token})
        bare = tool.tomllib.loads(tool.socks_only('[relay]\nserver = "x"\n', token))
        self.assertEqual(bare["socks"], {"auth_token": token})
        self.assertEqual(bare["ingress"]["primary"], "socks5")
        for bad in ("", "AB" * 32, "ab" * 31):
            with self.assertRaises(tool.Refused):
                tool.socks_only(rendered, bad)

    def test_the_trigger_authenticates_with_rfc1929(self):
        self.assertIn('bytes.fromhex("050102")', tool.TRIGGER)
        self.assertNotIn('"050100"', tool.TRIGGER)
        self.assertIn("sys.stdin.readline()", tool.TRIGGER)

    def test_a_profile_of_another_relay_is_a_refusal(self):
        for other in ("10.0.0.9:443", "%s:8443" % RELAY[0]):
            with self.assertRaisesRegex(tool.Refused, "profile_names_another_relay"):
                self.drive(relay=other)
        for text in ("", "[relay]\nserver_name = 'x'\n", "relay = 1\n", "[relay]\nserver = 1\n", "[[[", "[relay]\nserver = 'relay.example.com:443'\n"):
            with self.assertRaises(tool.Refused):
                tool.relay_of(text)

    def test_the_tools_are_fixed_and_path_does_not_choose_them(self):
        with mock.patch.object(tool, "TOOLS", {"ip": ("/nonexistent/ip",), "tcpdump": ("/nonexistent/tcpdump",)}), \
                mock.patch.dict(os.environ, {"PATH": str(self.base / "bin")}):
            for name in tool.TOOLS:
                with self.assertRaisesRegex(tool.Refused, f"{name}_is_not_installed"):
                    tool.program_of(name)
        self.assertTrue(all(os.path.isabs(path) for paths in tool.TOOLS.values() for path in paths))

    def test_only_a_private_relay_reachable_without_a_default_route(self):
        self.assertEqual(tool.relay_address("10.97.0.1:443"), (ipaddress.ip_address("10.97.0.1"), 443))
        for wrong in ("1.1.1.1:443", "8.8.8.8:443", "relay.example.com:443", "10.97.0.1:0", "10.97.0.1", "10.0.0.1:99999",
                      "127.0.0.1:443", "169.254.1.1:443", "[::ffff:1.1.1.1]:443", "[fe80::1]:443", "198.18.0.1:443"):
            with self.assertRaises(tool.Refused):
                tool.relay_address(wrong)
        relay = ipaddress.ip_address("10.97.0.1")
        tool.only_the_stand([{"dst": "10.97.0.0/30"}], relay)
        tool.only_the_stand([{"dst": "10.97.0.0/24"}, {"type": "local", "dst": "1.1.1.1", "table": "local"}, {"dst": "fe80::/64"},
                             {"type": "multicast", "dst": "ff00::/8", "table": "local"}], relay)
        for routes in ([], [{"dst": "default"}], [{"dst": "10.97.0.0/30"}, {"dst": "::ffff:0:0/96"}], ["10.97.0.0/30"],
                       [{"type": "local", "dst": "10.97.0.0/30", "table": "local"}],
                       [{"dst": "10.97.0.0/30"}, {"type": "unicast", "dst": "default", "table": "100"}], [{"dst": "10.97.0.0/30"}, {"dst": "default"}], [{"dst": "10.98.0.0/24"}],
                       [{"dst": "10.97.0.0/30"}, {"dst": "0.0.0.0/1"}], [{"dst": "10.97.0.0/30"}, {"dst": "1.1.1.1"}], [{}]):
            with self.assertRaises(tool.Refused):
                tool.only_the_stand(routes, relay)

    def test_it_refuses_outside_a_disposable_root_guest(self):
        script = Path(tool.__file__)
        arguments = [sys.executable, "-I", "-B", str(script), "--archive", "a", "--archive-sha256", "0" * 64, "--arch", "x86_64",
                     "--identity", "i", "--bundle", "b", "--netns", "n", "--relay", "10.0.0.1:443", "--output", str(self.base / "o")]
        self.assertEqual(subprocess.run(arguments, capture_output=True, check=False).returncode, 2)
        if os.geteuid() != 0 or not sys.platform.startswith("linux"):
            done = subprocess.run([*arguments, "--disposable-guest"], capture_output=True, text=True, check=False)
            self.assertEqual(done.returncode, 1)
            self.assertIn("root_on_a_linux_guest_required", done.stderr)
        self.assertFalse((self.base / "o").exists())


if __name__ == "__main__":
    unittest.main()
