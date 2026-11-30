#!/usr/bin/env python3
"""Explicit Linux root control for the installer's device-to-V2 input adapter.

This exercises the exact embedded parser; it does not install or arm a guard.
"""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib


SOURCE = Path(__file__).resolve().parents[3] / "install.sh"
START = "<<'PY_AUTO_DEVICE_INPUT' || return 1\n"
END = "\nPY_AUTO_DEVICE_INPUT\n"


def parser_source():
    source = SOURCE.read_text()
    assert source.count(START) == 1
    tail = source.split(START, 1)[1]
    assert tail.count(END) == 1
    return tail.split(END, 1)[0]


def fixture(identity, *, key=None, token="", outer=None, transports=None):
    config = "/etc/aegis/client"
    outer_value = outer or config + "/ca.pem"
    transport_value = transports or '["grpc_stream"]'
    key_value = key or str(identity) + "/device.key"
    return (
        'mode = "relay"\n'
        '[relay]\n'
        'server = "192.0.2.2:8443"\n'
        'server_name = "relay.example.test"\n'
        f'auth_token = "{token}"\n'
        f'ca_cert = "{outer_value}"\n'
        f'transport_priority = {transport_value}\n'
        'udp_transport_priority = ["grpc_datagram"]\n'
        '[relay.inner_tls]\n'
        'server_name = "inner.example.test"\n'
        f'server_ca = "{config}/inner-ca.pem"\n'
        f'cert = "{identity}/device.pem"\n'
        f'key = "{key_value}"\n'
    )


def run(source, rendered, expect_success, index):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        identity = root / "identity"
        identity.mkdir(mode=0o700)
        input_file = root / "rendered.toml"
        output_file = root / "aegis-client.toml"
        input_file.write_text(rendered(identity))
        input_file.chmod(0o600)
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-", str(input_file), str(output_file),
             "/etc/aegis/client", str(identity)],
            input=source, text=True, capture_output=True, timeout=5, check=False,
        )
        assert (result.returncode == 0) == expect_success, (index, result.returncode, result.stderr[-400:])
        assert not result.stdout
        if expect_success:
            before = tomllib.loads(input_file.read_text())
            after = tomllib.loads(output_file.read_text())
            assert after["relay"]["ca_cert"] == "ca.pem"
            assert after["relay"]["inner_tls"]["server_ca"] == "inner-ca.pem"
            after["relay"]["ca_cert"] = before["relay"]["ca_cert"]
            after["relay"]["inner_tls"]["server_ca"] = before["relay"]["inner_tls"]["server_ca"]
            assert after == before
            assert output_file.stat().st_mode & 0o777 == 0o600
        else:
            assert not output_file.exists()


def actual_product_render(source, client, server):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        inputs = root / "issued"
        producer = SOURCE.parent / "scripts/qa/auto-native/create-fulltun-v2-inputs.sh"
        subprocess.run(["bash", str(producer), "--client", str(client), "--server", str(server),
                        "--out", str(inputs), "--relay-ip", "192.0.2.2"],
                       capture_output=True, timeout=45, check=True)
        bundle, identity = inputs / "bundle", inputs / "identity"
        rendered, adapted = root / "rendered.toml", root / "aegis-client.toml"
        subprocess.run([str(client), "device", "bundle-render", "--bundle-dir", str(bundle),
                        "--identity-dir", str(identity), "--config-dir", "/etc/aegis/client",
                        "--output", str(rendered)], capture_output=True, timeout=15, check=True)
        for source_name, target_name in (("outer-ca.pem", "ca.pem"),
                                         ("inner-ca.pem", "inner-ca.pem")):
            shutil.copyfile(bundle / source_name, root / target_name)
            (root / target_name).chmod(0o600)
        subprocess.run([sys.executable, "-I", "-B", "-", str(rendered), str(adapted),
                        "/etc/aegis/client", str(identity)], input=source, text=True,
                       capture_output=True, timeout=5, check=True)
        before, after = tomllib.loads(rendered.read_text()), tomllib.loads(adapted.read_text())
        assert after["relay"]["ca_cert"] == "ca.pem"
        assert after["relay"]["inner_tls"]["server_ca"] == "inner-ca.pem"
        assert after["relay"]["inner_tls"]["key"] == before["relay"]["inner_tls"]["key"]
        subprocess.run([str(client), "--config", str(adapted), "--validate-config", "--json"],
                       capture_output=True, timeout=15, check=True)


def main():
    arguments = argparse.ArgumentParser()
    arguments.add_argument("--client", type=Path)
    arguments.add_argument("--server", type=Path)
    args = arguments.parse_args()
    assert (args.client is None) == (args.server is None)
    assert sys.platform == "linux" and os.geteuid() == 0
    source = parser_source()
    cases = [
        (lambda identity: fixture(identity), True),
        (lambda identity: fixture(identity, key="/tmp/foreign.key"), False),
        (lambda identity: fixture(identity, token="f" * 64), False),
        (lambda identity: fixture(identity, outer="/tmp/foreign-ca.pem"), False),
        (lambda identity: fixture(identity, transports='["legacy_tls"]'), False),
        (lambda identity: fixture(identity).replace('[relay.inner_tls]',
                                                  'ca_cert = "another.pem"\n[relay.inner_tls]'), False),
        (lambda identity: fixture(identity).replace('server_ca = "/etc/aegis/client/inner-ca.pem"',
                                                   'server_ca = "/tmp/foreign-inner.pem"'), False),
    ]
    for index, (rendered, accepted) in enumerate(cases):
        run(source, rendered, accepted, index)
    print(f"device-v2-adapter-contract: {len(cases)}/{len(cases)}")
    if args.client is not None:
        actual_product_render(source, args.client, args.server)
        print("device-v2-adapter-actual-product-render: 1/1")


if __name__ == "__main__":
    main()
