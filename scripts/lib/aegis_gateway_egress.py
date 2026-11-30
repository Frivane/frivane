#!/usr/bin/env python3
"""Source-owned B-14 output guard candidate for a flat PID1 client slice.

The gateway controller keeps activation refused until this exact cgroup path,
the nft parser and real packet behavior have been independently proved.
"""
import ipaddress
import os
from pathlib import Path
import re
import stat

CLIENT_UNIT = "aegis-client.service"
SLICE_UNIT = "/etc/systemd/system/aegisgateway.slice"
CLIENT_DROPIN = "/etc/systemd/system/aegis-client.service.d/40-gateway-slice.conf"
CLIENT_CONFIG_DROPIN = "/etc/systemd/system/aegis-client.service.d/41-gateway-config.conf"

SLICE = "aegisgateway.slice"
CGROUP = f'socket cgroupv2 level 1 "{SLICE}"'


class Refused(ValueError):
    pass


def parse_pid1_show(raw, required):
    if type(raw) is not str:
        raise Refused("PID1 property readback unavailable")
    values = {}
    for line in raw.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key in values or key not in required or not value.isascii():
            raise Refused("PID1 property readback malformed")
        values[key] = value
    if set(values) != set(required):
        raise Refused("PID1 property inventory changed")
    return values


def require_flat_empty_cgroup(fd):
    """Refuse a descendant or any task in the whole source-owned slice."""
    readable = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                       dir_fd=fd)
    try:
        anchor = os.fstat(fd)
        held = os.fstat(readable)
        if (anchor.st_dev, anchor.st_ino) != (held.st_dev, held.st_ino):
            raise Refused("client slice readable directory differs from held anchor")
        with os.scandir(readable) as entries:
            if any(entry.is_dir(follow_symlinks=False) for entry in entries):
                raise Refused("client slice contains a foreign descendant")
    finally:
        os.close(readable)
    event_fd = os.open("cgroup.events", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                       dir_fd=fd)
    try:
        raw = os.read(event_fd, 1025)
    finally:
        os.close(event_fd)
    if len(raw) > 1024:
        raise Refused("client slice events exceed bound")
    values = {}
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) != 2 or fields[0] in values or not fields[1].isascii() or not fields[1].isdigit():
            raise Refused("client slice events malformed")
        values[fields[0]] = fields[1]
    if values.get(b"populated") != b"0":
        raise Refused("client slice contains a task")


def empty_slice_admission(slice_show, client_show, cgroup_path,
                          expected_dropins=(CLIENT_DROPIN,)):
    """Inspect a source-owned empty flat slice before starting a listener.

    Caller must independently pin the installed unit/drop-in bytes, boot ID,
    held cgroup inode and PID1 generation before using any result. This
    parser alone is deliberately not an activation capability.
    """
    own = parse_pid1_show(slice_show,
                          ("ActiveState", "ControlGroup", "FragmentPath"))
    client = parse_pid1_show(client_show,
                            ("ActiveState", "ControlGroup", "DropInPaths",
                             "MainPID", "Slice"))
    if (own != {"ActiveState": "active", "ControlGroup": "/aegisgateway.slice",
                "FragmentPath": SLICE_UNIT}
            or client["ActiveState"] != "inactive"
            or client["ControlGroup"] != ""
            or set(client["DropInPaths"].split()) != set(expected_dropins)
            or len(client["DropInPaths"].split()) != len(expected_dropins)
            or client["MainPID"] != "0" or client["Slice"] != SLICE):
        raise Refused("client PID1 slice or stopped-state proof changed")
    path = Path(cgroup_path)
    if str(path) != "/sys/fs/cgroup/aegisgateway.slice":
        raise Refused("client slice cgroup path changed")
    fd = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISDIR(before.st_mode) or before.st_uid != 0
                or before.st_mode & 0o022):
            raise Refused("client slice cgroup custody changed")
        for name in ("cgroup.procs", "cgroup.threads"):
            child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            try:
                raw = os.read(child, 4097)
                if raw.strip() or len(raw) > 4096:
                    raise Refused("client slice is not empty")
            finally:
                os.close(child)
        require_flat_empty_cgroup(fd)
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_ctime_ns):
            raise Refused("client slice cgroup generation changed")
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot):
            raise Refused("client slice boot identity unavailable")
        return (boot, before.st_dev, before.st_ino)
    finally:
        os.close(fd)


def numeric_h2_pin(value):
    if type(value) is not str or value.count(":") != 1:
        raise Refused("gateway relay and issuer require numeric IPv4 H2 pins")
    address, port = value.split(":")
    try:
        ip = ipaddress.IPv4Address(address)
        number = int(port)
    except ValueError as error:
        raise Refused("gateway H2 pin is not numeric IPv4") from error
    if (str(ip) != address or not port.isascii() or not port.isdecimal()
            or str(number) != port or not 1 <= number <= 65535
            or ip.is_unspecified or ip.is_multicast or ip.is_loopback
            or ip == ipaddress.IPv4Address("255.255.255.255")):
        raise Refused("gateway H2 pin is unusable")
    return str(ip), number


def profile_pins(profile):
    if (type(profile) is not dict or profile.get("schema") != "aegis_device_bundle_v5"
            or profile.get("product_mode") != "gateway-lan"
            or type(profile.get("enrollment")) is not dict):
        raise Refused("gateway egress pins require an explicit v5 profile")
    return tuple(dict.fromkeys((numeric_h2_pin(profile.get("relay_server")),
                                numeric_h2_pin(profile["enrollment"].get("authority_server")))))


def closed_output_rules(cfg, pins, *, table="aegis_b14_gateway"):
    """Append these rules after the base B-14 table, before listener startup.

    A late OUTPUT hook sees the socket cgroup after normal local rewrites. The
    scoped LAN reply still requires the main table's expiring interface set.
    Ordinary host management sockets are outside this dedicated slice.
    """
    if type(pins) is not tuple or not 1 <= len(pins) <= 2:
        raise Refused("gateway egress pin inventory missing")
    lines = [f"add chain inet {table} egress {{ type filter hook output priority 1000; policy accept; }}"]
    for address, port in pins:
        if numeric_h2_pin(f"{address}:{port}") != (address, port):
            raise Refused("gateway egress pin changed")
        lines.append(f"add rule inet {table} egress {CGROUP} ip daddr {address} tcp dport {port} return")
    for item in cfg["lan"]:
        name = item["interface"]
        scopes = ", ".join(item["client_cidrs"])
        if not name or not scopes:
            raise Refused("gateway LAN reply scope missing")
        lines.append(
            f'add rule inet {table} egress {CGROUP} oifname "{name}" oif @live_ifindex '
            f'ip daddr {{ {scopes} }} ct original ip saddr {{ {scopes} }} ct mark 0xb14 return')
    lines.append(f"add rule inet {table} egress {CGROUP} drop")
    return "\n".join(lines) + "\n"


def _scope_json(cidrs):
    values = []
    for value in cidrs:
        network = ipaddress.ip_network(value, strict=True)
        if network.version != 4:
            raise Refused("gateway egress scope is not IPv4")
        values.append(str(network.network_address) if network.prefixlen == 32 else
                      {"prefix": {"addr": str(network.network_address),
                                  "len": network.prefixlen}})
    if not values:
        raise Refused("gateway egress scope missing")
    return values[0] if len(values) == 1 else {"set": values}


def _match(left, right):
    return {"match": {"op": "==", "left": left, "right": right}}


def expected_egress_json(cfg, pins):
    """Exact JSON expressions from the real nft 1.0.9 kernel readback.

    nft JSON omits the cgroup ancestor level. `verify_egress_readback` MUST
    also check the independent full table text where `level 1` is retained.
    """
    socket_match = _match({"socket": {"key": "cgroupv2"}}, SLICE)
    rules = []
    for address, port in pins:
        if numeric_h2_pin(f"{address}:{port}") != (address, port):
            raise Refused("gateway egress pin changed")
        rules.append([socket_match,
                      _match({"payload": {"protocol": "ip", "field": "daddr"}}, address),
                      _match({"payload": {"protocol": "tcp", "field": "dport"}}, port),
                      {"return": None}])
    for item in cfg["lan"]:
        scoped = _scope_json(item["client_cidrs"])
        rules.append([socket_match,
                      _match({"meta": {"key": "oifname"}}, item["interface"]),
                      _match({"meta": {"key": "oif"}}, "@live_ifindex"),
                      _match({"payload": {"protocol": "ip", "field": "daddr"}}, scoped),
                      _match({"ct": {"dir": "original", "key": "ip saddr"}}, scoped),
                      _match({"ct": {"key": "mark"}}, 0xb14),
                      {"return": None}])
    rules.append([socket_match, {"drop": None}])
    return rules


def expected_egress_text(cfg, pins):
    lines = ["type filter hook output priority 1000; policy accept;"]
    for address, port in pins:
        numeric_h2_pin(f"{address}:{port}")
        lines.append(f"{CGROUP} ip daddr {address} tcp dport {port} return")
    for item in cfg["lan"]:
        scopes = [str(ipaddress.ip_network(value, strict=True)) for value in item["client_cidrs"]]
        scopes = [value.split("/")[0] if value.endswith("/32") else value for value in scopes]
        scope = scopes[0] if len(scopes) == 1 else "{ " + ", ".join(scopes) + " }"
        lines.append(f'{CGROUP} oifname "{item["interface"]}" oif @live_ifindex '
                     f'ip daddr {scope} ct original ip saddr {scope} '
                     'ct mark 0x00000b14 return')
    lines.append(f"{CGROUP} drop")
    return lines


def verify_egress_readback(nft, table_text, cfg, pins):
    """Require exact JSON rules AND text-only cgroup level on one snapshot."""
    if type(nft) is not dict or type(nft.get("nftables")) is not list:
        raise Refused("gateway egress nft JSON unavailable")
    actual = []
    chains = []
    for row in nft["nftables"]:
        if type(row) is not dict or len(row) != 1:
            raise Refused("gateway egress nft row changed")
        if "chain" in row and type(row["chain"]) is not dict:
            raise Refused("gateway egress chain row malformed")
        if "rule" in row and type(row["rule"]) is not dict:
            raise Refused("gateway egress rule row malformed")
        if "chain" in row and row["chain"].get("name") == "egress":
            chains.append(row["chain"])
        if "rule" in row and row["rule"].get("chain") == "egress":
            rule = row["rule"]
            if (set(rule) != {"family", "table", "chain", "handle", "expr"}
                    or rule["family"] != "inet" or rule["table"] != "aegis_b14_gateway"
                    or type(rule["handle"]) is not int or rule["handle"] <= 0):
                raise Refused("gateway egress rule ownership changed")
            actual.append(rule["expr"])
    if (len(chains) != 1 or
            set(chains[0]) != {"family", "table", "name", "handle", "type", "hook", "prio", "policy"}
            or chains[0]["family"] != "inet" or chains[0]["table"] != "aegis_b14_gateway"
            or chains[0]["type"] != "filter" or chains[0]["hook"] != "output"
            or chains[0]["prio"] != 1000 or chains[0]["policy"] != "accept"
            or type(chains[0]["handle"]) is not int or chains[0]["handle"] <= 0
            or actual != expected_egress_json(cfg, pins)):
        raise Refused("gateway egress JSON differs from source")
    if type(table_text) is not bytes or len(table_text) > 1 << 20:
        raise Refused("gateway full nft text unavailable or unbounded")
    try:
        value = table_text.decode("ascii")
    except UnicodeDecodeError as error:
        raise Refused("gateway nft text encoding changed") from error
    blocks = list(re.finditer(r'^\tchain egress \{ # handle [1-9][0-9]*\n(.*?)^\t\}',
                              value, flags=re.M | re.S))
    if len(blocks) != 1:
        raise Refused("gateway egress full text block missing or repeated")
    lines = []
    for line in blocks[0].group(1).splitlines():
        line = line.strip()
        if not line:
            raise Refused("gateway egress unexpected blank rule")
        line = re.sub(r' # handle [1-9][0-9]*$', '', line)
        lines.append(line)
    if lines != expected_egress_text(cfg, pins):
        raise Refused("gateway cgroup level or egress text differs from source")
    return True
