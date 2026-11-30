#!/usr/bin/env python3
"""First flight of the enrolled client of one release archive, on a disposable guest.

Root on a disposable guest only. The program is taken out of the archive, its profile is
rendered by that program from a stand identity (`device prepare`, `bundle-inspect` and
`redeem` were done by the own-server stand), and it is started inside a network namespace
whose every unicast route, in every routing table, goes to a private network of the stand.
The rendered profile must name the relay that is recorded. A profile with a QUIC carrier
dials it first: the stand closes UDP to the relay, as a network without QUIC does, or no
TCP connection is seen and the capture refuses. No code of the program is
changed and no test hook is used: the bytes are what tcpdump saw.

  capture_release_client_hello.py --archive CLIENT.tar.gz --archive-sha256 HEX \
    --arch x86_64 --identity DIR --bundle DIR --netns ownclient --relay 10.97.0.1:443 \
    --disposable-guest --output NEWDIR

NEWDIR: first.pcap, hello.raw and record.json for prepare_chrome_parity_receipt.py.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import extract_client_hello as extract

receipts = extract.receipts
need, Refused = receipts.need, receipts.Refused
# Fixed programs of the guest; PATH does not choose who reads the routes or the wire.
TOOLS = {"ip": ("/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"), "tcpdump": ("/usr/bin/tcpdump", "/usr/sbin/tcpdump")}
# ipaddress.is_private also covers mapped public IPv4 and other special ranges; a stand uses only these.
STAND_NETWORKS = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10")))
# Routes of these types deliver to this host or to nobody.
NOT_UNICAST = {"local", "broadcast", "multicast", "anycast", "unreachable", "blackhole", "prohibit"}
MACHINES = {"x86_64": ("x86_64",), "aarch64": ("aarch64", "arm64")}


def program_of(name):
    found = next((path for path in TOOLS[name] if os.path.isfile(path) and os.access(path, os.X_OK)), None)
    need(found is not None, f"{name}_is_not_installed")
    return found


def of_the_stand(network):
    return any(network.version == own.version and network.subnet_of(own) for own in STAND_NETWORKS)


def relay_address(text):
    """A private address of the stand: a capture never dials a public relay."""
    host, _, port = text.rpartition(":")
    try:
        address, number = ipaddress.ip_address(host.strip("[]")), int(port)
    except ValueError as error:
        raise Refused("relay_address_invalid") from error
    need(of_the_stand(ipaddress.ip_network(address)) and not address.is_link_local and 0 < number < 65536,
         "relay_is_not_the_stand")
    return address, number


def only_the_stand(routes, address):
    """Every unicast route of every table goes to a stand network, and one covers the relay."""
    networks = []
    for row in routes:
        need(isinstance(row, dict), "namespace_routes_unreadable")
        if row.get("type") in NOT_UNICAST:
            continue
        need(row.get("dst") not in (None, "default"), "namespace_has_a_default_route")
        networks.append(ipaddress.ip_network(row["dst"]))
    need(networks and all(map(of_the_stand, networks)), "namespace_reaches_public_networks")
    need(any(address in network for network in networks if network.version == address.version), "relay_is_unreachable")


def relay_of(text):
    """The relay the rendered profile dials."""
    try:
        relay = tomllib.loads(text)["relay"]
        return relay_address(relay["server"])
    except (tomllib.TOMLDecodeError, KeyError, TypeError, AttributeError) as error:
        raise Refused("profile_relay_unreadable") from error


SOCKS_AUTH_KEYS = ("auth_file", "auth_token", "auth_user")


def socks_only(text, token):
    """The rendered profile with a local SOCKS ingress instead of the installed one.

    The release listener requires RFC 1929, so the run gets its own password; any
    rendered credential source is replaced by it and nothing else in [socks] changes."""
    need(re.fullmatch(r"[0-9a-f]{64}", token) is not None, "socks_token_invalid")
    kept, skipping, section, socks_seen = [], False, None, False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            section = stripped
            skipping = stripped.startswith("[ingress")
            if stripped == "[socks]":
                kept.append(line)
                kept.append(f'auth_token = "{token}"')
                socks_seen = True
                continue
        if section == "[socks]" and stripped.split("=", 1)[0].strip() in SOCKS_AUTH_KEYS:
            continue
        if not skipping:
            kept.append(line)
    socks = [] if socks_seen else ["", "[socks]", f'auth_token = "{token}"']
    return "\n".join([*kept, *socks, "", "[ingress]", 'primary = "socks5"', "allow_fallback = false", "",
                      "[ingress.wide]", "enabled = false", ""])


def run(command, **options):
    return subprocess.run([str(part) for part in command], check=True, capture_output=True, timeout=60, **options)


def drive(program, work, identity, bundle, netns, relay, seconds):
    """Render the profile with the program itself, start it and make it dial once."""
    config = work / "config"
    config.mkdir(mode=0o700)
    run([program, "device", "bundle-render", "--bundle-dir", bundle, "--identity-dir", identity,
         "--config-dir", config, "--output", config / "client.toml"])
    path = config / "client.toml"
    token = secrets.token_hex(32)
    path.write_text(socks_only(path.read_text(), token))
    need(relay_of(path.read_text()) == relay, "profile_names_another_relay")
    for source, target in (("outer-ca.pem", "ca.pem"), ("inner-ca.pem", "inner-ca.pem")):
        shutil.copyfile(Path(bundle) / source, config / target)
    inside = [program_of("ip"), "netns", "exec", netns]
    pcap = work / "first.pcap"
    sniffer = subprocess.Popen([*inside, program_of("tcpdump"), "-i", "any", "-y", "LINUX_SLL", "-s", "0", "-U", "-n", "-w", str(pcap),
                                "tcp", "and", "host", str(relay[0]), "and", "port", str(relay[1])],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    client = None
    try:
        deadline = time.monotonic() + seconds
        while not (pcap.exists() and pcap.stat().st_size >= 24):
            need(sniffer.poll() is None and time.monotonic() < deadline, "tcpdump_did_not_start")
            time.sleep(0.1)
        client = subprocess.Popen([*inside, str(program), "--config", str(path)], cwd=config,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        trigger = subprocess.Popen([*inside, sys.executable, "-I", "-c", TRIGGER], stdin=subprocess.PIPE,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        trigger.stdin.write(token.encode() + b"\n")
        trigger.stdin.close()
        try:
            while time.monotonic() < deadline:
                need(client.poll() is None, "client_refused_to_run")
                if extract.hello_count(receipts.held(pcap, extract.MAX_PCAP), relay):
                    time.sleep(1)
                    break
                time.sleep(0.5)
        finally:
            stop(trigger)
    finally:
        stop(client)
        stop(sniffer)
    return pcap


# One authenticated SOCKS request to a documentation address: enough to make the client
# dial its relay. The run's password arrives on stdin, never in argv or the environment.
TRIGGER = r"""
import socket, sys, time
token = sys.stdin.readline().strip().encode()
user = b"aegis"
for _ in range(240):
    try:
        with socket.create_connection(("127.0.0.1", 1080), 1) as s:
            s.sendall(bytes.fromhex("050102"))
            if s.recv(2) != bytes.fromhex("0502"):
                raise OSError("no RFC 1929")
            s.sendall(bytes([1, len(user)]) + user + bytes([len(token)]) + token)
            if s.recv(2) != bytes.fromhex("0100"):
                raise OSError("refused")
            s.sendall(bytes.fromhex("05010001") + socket.inet_aton("192.0.2.1") + (443).to_bytes(2, "big"))
            s.settimeout(20); s.recv(16)
    except OSError:
        pass
    time.sleep(0.5)
"""


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def record_of(arch, archive_sha, program, pcap, relay):
    hello, found = extract.extract(pcap, relay, program)
    return hello, {**found, "arch": arch, "archive_sha256": archive_sha, "relay": f"{relay[0]}:{relay[1]}",
                   "kernel": os.uname().release, "host_machine": os.uname().machine}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("archive", "archive-sha256", "identity", "bundle", "netns", "relay", "output"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--arch", required=True, choices=sorted(MACHINES))
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("--seconds", type=int, default=90)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        need(sys.platform.startswith("linux") and os.geteuid() == 0, "root_on_a_linux_guest_required")
        need(os.uname().machine in MACHINES[args.arch], "another_architecture")
        need(re.fullmatch(r"[A-Za-z0-9_-]{1,32}", args.netns) and 5 <= args.seconds <= 600, "argument_invalid")
        relay = relay_address(args.relay)
        routes = [row for family in ("-4", "-6")
                  for row in json.loads(run([program_of("ip"), family, "-n", args.netns, "-j", "route", "show", "table", "all"])
                                     .stdout or b"[]")]
        only_the_stand(routes, relay[0])
        need(receipts.HEX64.fullmatch(args.archive_sha256) is not None, "argument_invalid")
        data = receipts.archive_program(args.archive, args.archive_sha256)
        with tempfile.TemporaryDirectory(prefix="aegis-release-hello-") as scratch:
            work = Path(scratch)
            program = work / "aegis-client"
            with os.fdopen(os.open(program, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700), "wb") as out:
                out.write(data)
            pcap = drive(program, work, Path(args.identity), Path(args.bundle), args.netns, relay, args.seconds)
            need(receipts.sha(program.read_bytes()) == receipts.sha(data), "program_changed")
            raw = receipts.held(pcap, extract.MAX_PCAP)
        hello, record = record_of(args.arch, args.archive_sha256, data, raw, relay)
        os.mkdir(args.output, 0o700)
        for name, content in (("first.pcap", raw), ("hello.raw", hello),
                              ("record.json", (json.dumps(record, sort_keys=True) + "\n").encode())):
            with os.fdopen(os.open(Path(args.output) / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
                out.write(content)
    except (Refused, OSError, ValueError, subprocess.SubprocessError, tarfile.TarError, zlib.error, EOFError) as error:
        print(f"release-client-hello: REFUSED {error if isinstance(error, Refused) else 'capture_failed'}", file=sys.stderr)
        return 1
    print(f"hello {receipts.sha(hello)} of program {record['program_sha256']}, {record['connections']} connection(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
