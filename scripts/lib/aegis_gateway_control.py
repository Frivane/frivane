#!/usr/bin/env python3
"""Closed-first B-14 LAN gateway controller.

This installs an owned persistent nft drop boundary.  Opening it requires the
AUTO grant/tunnel guardian adapter; until that integration exists, activation
refuses and keeps the boundary closed.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import select
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
sys.path.insert(0, str(Path(__file__).parent))
import aegis_toml_loader
tomllib = aegis_toml_loader.load()


TABLE = "aegis_b14_gateway"
PORT_TABLE = "aegis_b14_ports"
EMERGENCY = "aegis_b14_emergency"
SYS_CLASS_NET = Path("/sys/class/net")
SYS_DEVICES = Path("/sys/devices")
STATE = Path("/var/lib/aegis-install/client/gateway-b14.json")
UPGRADE_READY = STATE.with_name("gateway-upgrade-ready.json")
EMERGENCY_INTENT = STATE.with_suffix(".emergency.json")
BOOT_RECOVERY_INTENT = STATE.with_suffix(".boot-recovery.json")
ASSESSMENT_LOCK = Path("/var/lib/aegis-install/client/device-guard.conf.assessment.lock")
SOCKET = Path("/run/aegis-auto-gateway/authority.sock")
CLIENT_EXE = Path("/usr/local/bin/aegis-client")
CONTROLLER_SOURCE = Path(__file__)
sys.path.insert(0, str(CONTROLLER_SOURCE.parent))
from aegis_gateway_egress import closed_output_rules, profile_pins
AUTHORITY_UNIT = Path("/etc/systemd/system/aegis-auto-gateway-authority.service")
APPLY_UNIT = Path("/etc/systemd/system/aegis-auto-gateway-apply.service")
OPTOUT_UNIT = Path("/etc/systemd/system/aegis-auto-gateway-optout.service")
RECOVER_UNIT = Path("/etc/systemd/system/aegis-auto-gateway-recover.service")
BOOT_RECOVER_UNIT = Path("/etc/systemd/system/aegis-auto-gateway-boot-recover.service")
BROKER_UNIT = Path("/etc/systemd/system/aegis-auto-gateway-sockets.service")
BOOT_FENCE_UNIT = Path("/etc/systemd/system/aegis-auto-gateway-boot-fence.service")
BOOT_FENCE_LINK = Path("/etc/systemd/system/sysinit.target.wants/aegis-auto-gateway-boot-fence.service")
FAILSAFE = "aegis_b14_failsafe"
RENDER_SCRATCH = Path("/run")
BOOT_RECOVER_LINK = Path("/etc/systemd/system/multi-user.target.wants/aegis-auto-gateway-boot-recover.service")
SLICE_UNIT = Path("/etc/systemd/system/aegisgateway.slice")
CLIENT_DROPIN_SOURCE = Path("/usr/local/lib/aegis/helpers/lib/aegis-client-gateway-slice.conf")
CLIENT_SANDBOX = Path("/usr/local/lib/aegis/helpers/lib/aegis_gateway_client_sandbox.py")
SYSUSERS_SOURCE = Path("/usr/local/lib/aegis/helpers/lib/aegis-gateway.sysusers.conf")
DATA_USER = "aegis-gateway"
VIEW_ROOT = STATE.with_name("gateway-b14-private-view")
VIEW_CONTENT = VIEW_ROOT / "content"
VIEW_JOURNAL = STATE.with_suffix(".private-view.json")
VIEW_RUNTIME = Path("/run/aegis-gateway-view")
VIEW_BUNDLE = VIEW_RUNTIME / "bundle"
VIEW_IDENTITY = VIEW_RUNTIME / "identity"
VIEW_CONFIG = VIEW_RUNTIME / "client.toml"
VIEW_SIGNED = VIEW_RUNTIME / "gateway-capability.json"
VIEW_STATE = VIEW_RUNTIME / "gateway-b14.json"
VIEW_LOCK_SOURCE = VIEW_CONTENT / "identity" / ".lock"
VIEW_STATE_DIR = VIEW_CONTENT / "state"
VIEW_LOG_DIR = VIEW_CONTENT / "log"
def installed_client_unit(admin=Path("/etc/systemd/system/aegis-client.service"),
                          packaged=Path("/usr/lib/systemd/system/aegis-client.service")):
    """install.sh writes /etc/systemd/system; the split DEB ships
    /usr/lib/systemd/system. PID1 precedence: an /etc unit file overrides the
    packaged one, so the same file PID1 loads is the one hashed and checked."""
    if admin.exists() or admin.is_symlink():
        return admin
    if packaged.exists() or packaged.is_symlink():
        return packaged
    return admin


CLIENT_UNIT = installed_client_unit()
CLIENT_DROPIN = Path("/etc/systemd/system/aegis-client.service.d/40-gateway-slice.conf")
CLIENT_CONFIG_DROPIN = Path("/etc/systemd/system/aegis-client.service.d/41-gateway-config.conf")
CONFIG_PATH = Path("/etc/aegis/gateway.json")
SIGNED_GATEWAY_PATH = Path("/etc/aegis/gateway-capability.json")
IDENTITY_UNIT = Path("/etc/systemd/system/aegis-auto-gateway-identity.service")
IDENTITY_DROPIN = Path("/etc/systemd/system/aegis-auto-gateway-identity.service.d/40-writepath.conf")
IDENTITY_STAGE = STATE.with_suffix(".identity-stage.json")
CLIENT_STAGE = STATE.with_suffix(".client-stage.json")
OPTOUT_ACTORS = STATE.with_suffix(".optout-actors.json")
AUTO_ROOTS = (Path("/var/lib/aegis-auto/control"),
              Path("/var/lib/aegis-auto/releases"),
              Path("/var/lib/aegis-auto/candidates"))
AUTO_MARKERS = (Path("/var/lib/aegis-install/client/auto-guardian-install.json"),
                Path("/var/lib/aegis-install/client/device-guard.conf"),
                Path("/var/lib/aegis-auto/control/v2-enabled"))
MARK = "0xb14"
ROUTE_TABLE = "45014"
# Linux's built-in main-table rule is priority 32766. The marked local route
# must be evaluated first or TPROXY packets follow the ordinary WAN route.
RULE_PRIORITY = "14514"
IFACE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}\Z")
LAN_NETWORKS = tuple(ipaddress.ip_network(net) for net in
                     ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
IDENTITY_ROSTER = frozenset({".lock", "identity.json", "device-ca.pem",
                             "device.key", "device.csr", "device.pem",
                             "online-request.json", "online-response.json",
                             "online-completed.json", "online-profile-migration.json",
                             "bundle-profile.sha256"})
# One exact name per writer. A random ".b14-*" leftover is still foreign.
IDENTITY_PROFILE_TEMP = "bundle-profile.sha256.b14-write"
IDENTITY_DROPIN_TEMP = ".b14-identity-write"
CLIENT_SANDBOX_TEMP = ".b14-client-sandbox"
CLIENT_COMMAND_TEMP = ".b14-client-command"
EXACT_UNIT_TEMPS = frozenset({
    IDENTITY_DROPIN_TEMP, CLIENT_SANDBOX_TEMP, CLIENT_COMMAND_TEMP})


class Refused(RuntimeError):
    pass


def run(*args, input_text=None, timeout_s=15):
    p = subprocess.run(args, input=input_text, text=True, capture_output=True,
                       timeout=timeout_s, check=False)
    if p.returncode:
        raise Refused(f"{args[0]} failed: {p.stderr.strip()}")
    return p.stdout


# nftables 1.0.9: NFT_CTX_OUTPUT_HANDLE | NFT_CTX_OUTPUT_JSON. Checked against
# `nft -j -a list ruleset` on that library (the two JSON documents match).
_NFT_JSON_HANDLE = (1 << 3) | (1 << 4)
_PROOF_READBACK = threading.local()
_RTM_GETROUTE = 26
_RTM_NEWROUTE = 24
_RTM_GETRULE = 34
_RTM_NEWRULE = 32
_NLMSG_ERROR = 2
_NLMSG_DONE = 3


def _snapshot():
    return getattr(_PROOF_READBACK, "current", None)


def _nft_ruleset_json():
    """One in-process ruleset read. The CLI is only the fallback when the library is absent."""
    try:
        lib = ctypes.CDLL("libnftables.so.1")
    except OSError:
        parsed = json.loads(run("nft", "-j", "-a", "list", "ruleset"))
        if type(parsed) is not dict:
            raise Refused("gateway nft JSON inventory malformed")
        return parsed
    lib.nft_ctx_new.restype = ctypes.c_void_p
    lib.nft_ctx_new.argtypes = [ctypes.c_uint32]
    lib.nft_ctx_free.argtypes = [ctypes.c_void_p]
    lib.nft_ctx_buffer_output.argtypes = [ctypes.c_void_p]
    lib.nft_ctx_buffer_output.restype = ctypes.c_int
    lib.nft_ctx_buffer_error.argtypes = [ctypes.c_void_p]
    lib.nft_ctx_buffer_error.restype = ctypes.c_int
    lib.nft_ctx_output_set_flags.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.nft_run_cmd_from_buffer.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.nft_run_cmd_from_buffer.restype = ctypes.c_int
    lib.nft_ctx_get_output_buffer.argtypes = [ctypes.c_void_p]
    lib.nft_ctx_get_output_buffer.restype = ctypes.c_char_p
    lib.nft_ctx_get_error_buffer.argtypes = [ctypes.c_void_p]
    lib.nft_ctx_get_error_buffer.restype = ctypes.c_char_p
    ctx = lib.nft_ctx_new(0)
    if not ctx:
        raise Refused("gateway nft library context failed")
    try:
        if lib.nft_ctx_buffer_output(ctx) or lib.nft_ctx_buffer_error(ctx):
            raise Refused("gateway nft library buffer failed")
        lib.nft_ctx_output_set_flags(ctx, _NFT_JSON_HANDLE)
        if lib.nft_run_cmd_from_buffer(ctx, b"list ruleset\n") != 0:
            raise Refused("gateway nft ruleset read failed")
        raw = lib.nft_ctx_get_output_buffer(ctx)
        if not raw or len(raw) > 1 << 20:
            raise Refused("gateway nft ruleset JSON empty or unbounded")
        parsed = json.loads(raw)
        if type(parsed) is not dict:
            raise Refused("gateway nft JSON inventory malformed")
        return parsed
    finally:
        lib.nft_ctx_free(ctx)


def _nl_messages(blob):
    offset = 0
    while offset + 16 <= len(blob):
        length, kind, _flags, _seq, _pid = struct.unpack_from("=IHHII", blob, offset)
        if length < 16 or offset + length > len(blob):
            raise Refused("gateway route netlink truncated")
        yield kind, blob[offset + 16:offset + length]
        offset += (length + 3) & ~3


def _netlink_dump(message_type):
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    try:
        sock.bind((0, 0))
        sock.settimeout(0.5)
        body = struct.pack("BBBBBBBBI", socket.AF_INET, 0, 0, 0, 0, 0, 0, 0, 0)
        sock.send(struct.pack("=IHHII", 16 + len(body), message_type, 0x301, 1, 0) + body)
        parts = []
        while True:
            try:
                data = sock.recv(1 << 20)
            except TimeoutError as error:
                raise Refused("gateway route netlink timed out") from error
            if not data:
                raise Refused("gateway route netlink closed")
            parts.append(data)
            if any(kind in (_NLMSG_DONE, _NLMSG_ERROR) for kind, _body in _nl_messages(data)):
                break
        return b"".join(parts)
    finally:
        sock.close()


def _rtattrs(body, start):
    found = {}
    offset = start
    while offset + 4 <= len(body):
        attr_len, attr_type = struct.unpack_from("=HH", body, offset)
        if attr_len < 4 or offset + attr_len > len(body):
            raise Refused("gateway route attribute truncated")
        found[attr_type & 0x3fff] = body[offset + 4:offset + attr_len]
        offset += (attr_len + 3) & ~3
    return found


def _route_table_name(table):
    return {255: "local", 254: "main", 253: "default"}.get(table, str(table))


def _prefix(attrs, key, length):
    raw = attrs.get(key, b"")
    if len(raw) > 4:
        raise Refused("gateway route address malformed")
    address = ipaddress.ip_address(raw.ljust(4, b"\0"))
    if length == 32:
        return str(address)
    if not 0 < length < 32:
        raise Refused("gateway route prefix malformed")
    return f"{address}/{length}"


def _cstr(raw):
    try:
        text = raw.split(b"\0", 1)[0].decode("ascii")
    except UnicodeDecodeError as error:
        raise Refused("gateway route device name malformed") from error
    if not text or len(text) > 15 or "/" in text:
        raise Refused("gateway route device name malformed")
    return text


def _format_rule(body):
    """One IPv4 rule in the spelling `ip -4 rule show` uses after whitespace is collapsed."""
    if len(body) < 12:
        raise Refused("gateway rule message truncated")
    family, dst_len, src_len, _tos, rtm_table, _proto, _scope, action, _flags = struct.unpack_from(
        "BBBBBBBBI", body)
    if family != socket.AF_INET:
        raise Refused("gateway rule family changed")
    attrs = _rtattrs(body, 12)
    priority = struct.unpack_from("=I", attrs[6])[0] if 6 in attrs else 0
    table = struct.unpack_from("=I", attrs[15])[0] if 15 in attrs else rtm_table
    words = [f"{priority}:", "from"]
    words.append("all" if src_len == 0 else _prefix(attrs, 2, src_len))
    if dst_len:
        words += ["to", _prefix(attrs, 1, dst_len)]
    if 3 in attrs:
        words += ["iif", _cstr(attrs[3])]
    if 17 in attrs:
        words += ["oif", _cstr(attrs[17])]
    if 10 in attrs:
        mark = struct.unpack_from("=I", attrs[10])[0]
        mask = struct.unpack_from("=I", attrs[16])[0] if 16 in attrs else 0xffffffff
        rendered = f"{mark:#x}"
        if mask != 0xffffffff:
            rendered += f"/{mask:#x}"
        words += ["fwmark", rendered]
    # Priority, addresses, devices, mark, mask, table, protocol and the two
    # suppress attributes. Anything else would change the rule and must not
    # be able to look like the owned mark rule.
    known = {1, 2, 3, 6, 10, 13, 14, 15, 16, 17, 21}
    if action != 1 or any(key not in known for key in attrs):
        words.append("unparsed")
    words += ["lookup", _route_table_name(table)]
    return " ".join(words)


def _format_route(body):
    if len(body) < 12:
        raise Refused("gateway route message truncated")
    family, dst_len, _src_len, _tos, rtm_table, _proto, scope, kind, _flags = struct.unpack_from(
        "BBBBBBBBI", body)
    if family != socket.AF_INET:
        raise Refused("gateway route family changed")
    attrs = _rtattrs(body, 12)
    table = struct.unpack_from("=I", attrs[15])[0] if 15 in attrs else rtm_table
    type_word = {1: "", 2: "local", 3: "broadcast", 4: "anycast", 5: "multicast",
                 6: "blackhole", 7: "unreachable", 8: "prohibit", 9: "throw",
                 10: "nat"}.get(kind)
    if type_word is None:
        raise Refused("gateway route type changed")
    words = [type_word] if type_word else []
    words.append("default" if dst_len == 0 else _prefix(attrs, 1, dst_len))
    if 5 in attrs:
        try:
            words += ["via", str(ipaddress.ip_address(attrs[5]))]
        except ValueError as error:
            raise Refused("gateway route gateway malformed") from error
    dev = None
    if 4 in attrs:
        try:
            dev = socket.if_indextoname(struct.unpack_from("=I", attrs[4])[0])
        except (OSError, OverflowError) as error:
            raise Refused("gateway route interface name unavailable") from error
        words += ["dev", dev]
    elif 9 in attrs:
        raise Refused("gateway multipath route is not a single device")
    scope_word = {0: "", 253: "link", 254: "host", 255: "nowhere"}.get(scope)
    if scope_word is None:
        raise Refused("gateway route scope changed")
    if scope_word:
        words += ["scope", scope_word]
    return table, dev, dst_len, " ".join(words)


def read_route_snapshot():
    """IPv4 rules, the owned route table, and main-table default devices. No subprocess."""
    rules = []
    for kind, body in _nl_messages(_netlink_dump(_RTM_GETRULE)):
        if kind == _NLMSG_ERROR:
            raise Refused("gateway rule netlink refused")
        if kind == _RTM_NEWRULE:
            rules.append(_format_rule(body))
    routes = []
    defaults = []
    owned = int(ROUTE_TABLE)
    for kind, body in _nl_messages(_netlink_dump(_RTM_GETROUTE)):
        if kind == _NLMSG_ERROR:
            raise Refused("gateway route netlink refused")
        if kind != _RTM_NEWROUTE or len(body) < 12:
            continue
        family, dst_len, _src_len, _tos, rtm_table, _proto, _scope, _kind, _flags = struct.unpack_from(
            "BBBBBBBBI", body)
        if family != socket.AF_INET:
            continue
        attrs = _rtattrs(body, 12)
        table = struct.unpack_from("=I", attrs[15])[0] if 15 in attrs else rtm_table
        if table != owned and not (table == 254 and dst_len == 0):
            continue
        table, dev, dst_len, line = _format_route(body)
        if table == owned:
            routes.append(line)
        if table == 254 and dst_len == 0:
            if not dev:
                raise Refused("default uplink route is unavailable")
            defaults.append({"dst": "default", "dev": dev})
    return ("".join(line + "\n" for line in rules),
            "".join(line + "\n" for line in routes), defaults)


def _brace_block(text, open_at):
    depth = 0
    quoted = False
    index = open_at
    while index < len(text):
        char = text[index]
        if quoted:
            if char == "\\":
                index += 2
                continue
            if char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[open_at:index + 1]
        index += 1
    raise Refused("gateway nft text block truncated")


def _top_level_tables(text):
    found = []
    index = 0
    while index < len(text):
        if text.startswith("table ", index) and (index == 0 or text[index - 1] == "\n"):
            brace = text.find("{", index)
            if brace < 0 or "\n" in text[index:brace]:
                raise Refused("gateway nft table header malformed")
            match = re.fullmatch(r"table\s+(\S+)\s+(\S+)\s*", text[index:brace])
            if match is None:
                raise Refused("gateway nft table header malformed")
            body = _brace_block(text, brace)
            block = text[index:brace] + body
            end = brace + len(body)
            if end < len(text) and text[end] == "\n":
                block += "\n"
            found.append((match.group(1), match.group(2), block))
            index = end
        else:
            index += 1
    return found


def _set_region(table_block, name):
    token = f"set {name} "
    start = 0
    while True:
        at = table_block.find(token, start)
        if at < 0:
            raise Refused("gateway nft set text missing")
        line = table_block.rfind("\n", 0, at) + 1
        if table_block[line:at].strip() == "":
            brace = table_block.find("{", at)
            if brace < 0 or "\n" in table_block[at:brace]:
                raise Refused("gateway nft set header malformed")
            return table_block[line:brace] + _brace_block(table_block, brace)
        start = at + len(token)


def _json_tables(document):
    if type(document) is not dict or type(document.get("nftables")) is not list:
        raise Refused("gateway nft JSON inventory malformed")
    if len(document["nftables"]) > 32768:
        raise Refused("gateway nft JSON inventory is too broad")
    meta = None
    grouped = {}
    current = None
    for item in document["nftables"]:
        if type(item) is not dict or len(item) != 1:
            raise Refused("gateway nft JSON object malformed")
        if "metainfo" in item:
            meta = item if meta is None else meta
            continue
        key, body = next(iter(item.items()))
        if type(body) is not dict:
            raise Refused("gateway nft JSON object malformed")
        if key == "table":
            current = (body.get("family"), body.get("name"))
            grouped.setdefault(current, []).append(item)
        else:
            if current is None:
                raise Refused("gateway nft JSON object outside a table")
            grouped[current].append(item)
    return meta, grouped


class ProofSnapshot:
    """The three proof reads, plus routes taken over netlink on this thread."""

    def __init__(self, links, addrs, ruleset, nft_json, rule_text, route_text, defaults):
        if (type(links) is not list or type(addrs) is not list or
                len(links) > 4096 or len(addrs) > 4096 or
                any(type(row) is not dict for row in links) or
                any(type(row) is not dict for row in addrs)):
            raise Refused("gateway proof link readback malformed")
        self.links = links
        self.addrs = addrs
        self.rules = rule_text
        self.routes = route_text
        self.defaults = defaults
        self._tables = {}
        for family, name, block in _top_level_tables(ruleset):
            if (family, name) in self._tables:
                raise Refused("gateway nft table listed twice")
            self._tables[(family, name)] = block
        meta, grouped = _json_tables(nft_json)
        if set(grouped) != set(self._tables):
            raise Refused("gateway nft text and JSON inventory changed")
        self._meta = meta
        self._json = grouped

    @classmethod
    def capture(cls):
        links_raw = run("ip", "-j", "-d", "link", "show")
        addrs_raw = run("ip", "-j", "addr", "show")
        ruleset = run("nft", "-a", "list", "ruleset")
        if (len(links_raw) > 1 << 20 or len(addrs_raw) > 1 << 20 or
                len(ruleset) > 1 << 20):
            raise Refused("gateway proof readback unbounded")
        links = json.loads(links_raw)
        addrs = json.loads(addrs_raw)
        nft_json = _nft_ruleset_json()
        rule_text, route_text, defaults = read_route_snapshot()
        return cls(links, addrs, ruleset, nft_json, rule_text, route_text, defaults)

    def table_text(self, family, name):
        try:
            return self._tables[(family, name)].encode("ascii")
        except KeyError as error:
            raise Refused("gateway nft table unavailable") from error
        except UnicodeEncodeError as error:
            raise Refused("gateway nft text encoding changed") from error

    def set_text(self, family, table, name):
        try:
            region = _set_region(self._tables[(family, table)], name)
            text = f"table {family} {table} {{\n{region}\n}}\n"
            return text.encode("ascii")
        except KeyError as error:
            raise Refused("gateway nft set text missing") from error
        except UnicodeEncodeError as error:
            raise Refused("gateway nft text encoding changed") from error

    def table_json(self, family, name):
        try:
            rows = self._json[(family, name)]
        except KeyError as error:
            raise Refused("gateway nft table unavailable") from error
        meta = [self._meta] if self._meta is not None else []
        return {"nftables": meta + rows}

    def tables_json(self):
        rows = [self._json[key][0] for key in self._tables]
        meta = [self._meta] if self._meta is not None else []
        return {"nftables": meta + rows}

    def has_table(self, family, name):
        return (family, name) in self._tables


@contextlib.contextmanager
def proof_readback():
    """One link dump, one address dump and one nft ruleset for this thread.

    The heartbeat thread does not see this snapshot. Without it, each helper
    keeps its own subprocess.
    """
    current = ProofSnapshot.capture()
    _PROOF_READBACK.current = current
    try:
        yield current
    finally:
        _PROOF_READBACK.current = None


def _links_for(name, *, detailed):
    current = _snapshot()
    if current is not None:
        return [row for row in current.links if row.get("ifname") == name]
    if detailed:
        raw = run("ip", "-j", "-d", "link", "show", "dev", name)
    else:
        raw = run("ip", "-j", "link", "show", "dev", name)
    parsed = json.loads(raw)
    if type(parsed) is not list:
        raise Refused("LAN interface readback malformed")
    return parsed


def _addrs_for(name):
    current = _snapshot()
    if current is not None:
        return [row for row in current.addrs if row.get("ifname") == name]
    parsed = json.loads(run("ip", "-j", "addr", "show", "dev", name))
    if type(parsed) is not list:
        raise Refused("gateway LAN address readback malformed")
    return parsed


def _addrs4_for(name):
    current = _snapshot()
    if current is None:
        parsed = json.loads(run("ip", "-j", "-4", "addr", "show", "dev", name))
        if type(parsed) is not list:
            raise Refused("LAN interface address readback unavailable")
        return parsed
    rows = []
    for row in current.addrs:
        if row.get("ifname") != name:
            continue
        info = row.get("addr_info", [])
        if type(info) is not list:
            raise Refused("LAN interface address readback unavailable")
        narrowed = dict(row)
        narrowed["addr_info"] = [item for item in info if item.get("family") == "inet"]
        rows.append(narrowed)
    return rows


def _default_routes():
    current = _snapshot()
    if current is not None:
        return current.defaults
    parsed = json.loads(run("ip", "-j", "-4", "route", "show", "default"))
    if not isinstance(parsed, list):
        raise Refused("default uplink route is unavailable")
    return parsed


def _nft_table_json(family, table, *, annotated=False):
    current = _snapshot()
    if current is not None:
        return current.table_json(family, table)
    raw = run("nft", "-j", "-a", "list", "table", family, table) if annotated else run(
        "nft", "-j", "list", "table", family, table)
    parsed = json.loads(raw)
    if type(parsed) is not dict:
        raise Refused("gateway nft JSON inventory malformed")
    return parsed


def _nft_table_text(family, table):
    current = _snapshot()
    if current is not None:
        return current.table_text(family, table)
    return run("nft", "-a", "list", "table", family, table).encode("ascii")


def _nft_set_text(family, table, name):
    current = _snapshot()
    if current is not None:
        return current.set_text(family, table, name)
    return run("nft", "-a", "list", "set", family, table, name).encode("ascii")


def _nft_list_tables():
    current = _snapshot()
    if current is not None:
        return current.tables_json()
    parsed = json.loads(run("nft", "--json", "list", "tables"))
    if not isinstance(parsed, dict):
        raise Refused("nft table inventory unavailable")
    return parsed


def read_root_file(path, max_bytes):
    """Read through held no-follow root-owned ancestry and a stable leaf FD."""
    if not path.is_absolute() or ".." in path.parts or len(path.parts) < 3:
        raise Refused("gateway input path must be absolute without traversal")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    parent = os.open("/", flags | os.O_DIRECTORY)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, flags | os.O_DIRECTORY, dir_fd=parent)
            os.close(parent)
            parent = child
            st = os.fstat(parent)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                raise Refused("gateway input parent is not root-owned and stable")
        fd = os.open(path.name, flags, dir_fd=parent)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                    or before.st_nlink != 1 or before.st_mode & 0o022
                    or before.st_size > max_bytes):
                raise Refused(f"gateway input must be bounded root-owned single-link file: {path}")
            raw = bytearray()
            while len(raw) <= max_bytes:
                part = os.read(fd, min(65536, max_bytes + 1 - len(raw)))
                if not part:
                    break
                raw.extend(part)
            after = os.fstat(fd)
            if len(raw) != before.st_size or len(raw) > max_bytes or (before.st_dev, before.st_ino, before.st_size,
                                        before.st_mtime_ns) != (after.st_dev, after.st_ino,
                                                                after.st_size, after.st_mtime_ns):
                raise Refused("gateway input changed during held read")
            return bytes(raw)
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def parse_gateway_config(path):
    cfg = json.loads(read_root_file(path, 65536))
    if not isinstance(cfg, dict) or set(cfg) != {
        "schema", "opt_in", "ip_families", "lan", "client_config", "listen_port"
    } or type(cfg["schema"]) is not int or cfg["schema"] not in (1, 2) or \
            cfg["opt_in"] is not True:
        raise Refused("versioned gateway schema, explicit opt_in and exact fields required")
    if cfg["ip_families"] != ["ipv4"]:
        raise Refused("only explicit IPv4 is supported; IPv6 must not fall through")
    entries = cfg["lan"]
    if not isinstance(entries, list) or not entries:
        raise Refused("nonempty explicit LAN interface/client list required")
    names = set()
    parsed = []
    for item in entries:
        required = ({"interface", "client_cidrs", "port_scopes"}
                    if cfg["schema"] == 2 else {"interface", "client_cidrs"})
        if not isinstance(item, dict) or set(item) != required:
            raise Refused("LAN entry differs from versioned scope")
        name, cidrs = item["interface"], item["client_cidrs"]
        if not isinstance(name, str) or not IFACE.fullmatch(name) or name == "lo" or name in names:
            raise Refused("invalid or repeated LAN interface")
        if not isinstance(cidrs, list) or not cidrs:
            raise Refused("explicit client scope required")
        names.add(name)
        networks = []
        for value in cidrs:
            if not isinstance(value, str):
                raise Refused("invalid client scope")
            net = ipaddress.ip_network(value, strict=True)
            if net.version != 4 or not any(net.subnet_of(lan) for lan in LAN_NETWORKS):
                raise Refused("client scope must be an explicit RFC1918 IPv4 network")
            networks.append(str(net))
        if len(networks) != len(set(networks)):
            raise Refused("duplicate client scope")
        entry = {"interface": name, "client_cidrs": networks}
        if cfg["schema"] == 2:
            scopes = item["port_scopes"]
            if type(scopes) is not list or len(scopes) > 16:
                raise Refused("gateway port scope roster malformed")
            ports = set()
            approved = set()
            entry["port_scopes"] = []
            for scope in scopes:
                if type(scope) is not dict or set(scope) != {
                        "port", "client_cidrs", "source_macs"}:
                    raise Refused("gateway port scope fields changed")
                port = scope["port"]
                if (type(port) is not str or not IFACE.fullmatch(port) or
                        port in ports or port == name):
                    raise Refused("gateway port name is missing, repeated or aliased")
                ports.add(port)
                port_cidrs = scope["client_cidrs"]
                if (type(port_cidrs) is not list or not port_cidrs or
                        any(type(cidr) is not str or cidr not in networks
                            for cidr in port_cidrs) or
                        len(port_cidrs) != len(set(port_cidrs))):
                    raise Refused("gateway port CIDR is not in ADMIN scope")
                approved.update(port_cidrs)
                macs = scope["source_macs"]
                if (type(macs) is not list or len(macs) > 32 or
                        any(type(mac) is not str or not re.fullmatch(
                            r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac) or
                            int(mac[:2], 16) & 1 for mac in macs) or
                        len(macs) != len(set(macs))):
                    raise Refused("gateway declared source MAC roster malformed")
                entry["port_scopes"].append({"port": port,
                                              "client_cidrs": port_cidrs,
                                              "source_macs": macs})
            if scopes and approved != set(networks):
                raise Refused("gateway port CIDRs do not cover ADMIN scope")
        parsed.append(entry)
    port = cfg["listen_port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise Refused("invalid transparent listener port")
    client_path = cfg["client_config"]
    if not isinstance(client_path, str) or not client_path.startswith("/"):
        raise Refused("absolute client_config path required")
    client = tomllib.loads(read_root_file(Path(client_path), 1 << 20).decode())
    ingress = client.get("ingress", {})
    wide = ingress.get("wide", {})
    if ingress.get("primary") != "wide" or wide.get("enabled") is not True:
        raise Refused("wide ingress disabled")
    if wide.get("platform_backend") != "linux_tproxy" or wide.get("rollout_profile") != "transparent_privileged":
        raise Refused("privileged Linux TPROXY required")
    if wide.get("capture_dns") is not True or wide.get("udp_capture_contract") != "generic_capture_unstable":
        raise Refused("TCP, generic UDP and DNS must all use tunnel capture")
    if wide.get("listen") != f"0.0.0.0:{port}":
        raise Refused("transparent listener mismatch")
    admitted = {"schema": cfg["schema"], "lan": parsed, "listen_port": port,
                "client_config": client_path, "ip_families": ["ipv4"]}
    return admitted


def config(path, *, render_parent=None):
    admitted = parse_gateway_config(path)
    if render_parent is None:
        admit_signed_gateway(admitted)
    else:
        admit_signed_gateway(admitted, render_parent=render_parent)
    return admitted


def scope_sha256(cfg):
    scope = {key: cfg[key] for key in ("ip_families", "lan", "listen_port")}
    raw = json.dumps(scope, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=True).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def signed_sidecar():
    sidecar = json.loads(read_root_file(SIGNED_GATEWAY_PATH, 4096))
    if (type(sidecar) is not dict or set(sidecar) != {
            "schema", "bundle_dir", "identity_dir", "device_id", "profile_sha256"}
            or sidecar["schema"] != "aegis_b14_signed_gateway_v1"
            or not all(type(sidecar[key]) is str and sidecar[key].startswith("/")
                       for key in ("bundle_dir", "identity_dir"))
            or type(sidecar["device_id"]) is not str or not sidecar["device_id"]
            or type(sidecar["profile_sha256"]) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", sidecar["profile_sha256"])):
        raise Refused("signed gateway sidecar is absent or malformed")
    return sidecar


def identity_write_path(path_text):
    """Refuse broad, aliased or unowned identity trees before rendering a unit."""
    if (type(path_text) is not str or not path_text.startswith("/var/lib/")
            or str(Path(path_text)) != path_text or "//" in path_text
            or any(part in (".", "..") for part in path_text.split("/"))
            or any(ord(char) < 32 or ord(char) == 127 for char in path_text)):
        raise Refused("identity writer requires a canonical protected /var/lib directory")
    path = Path(path_text)
    if len(path.parts) < 4 or any(
            path == blocked or blocked in path.parents for blocked in (
                Path("/var/lib/aegis"), Path("/var/lib/aegis-install"),
                Path("/var/lib/aegis-auto"), Path("/var/lib/aegis-client"),
                Path("/var/lib/aegis-server"))):
        raise Refused("identity writer path overlaps protected service state")
    return path


def identity_roster_names(names):
    """The durable roster. Only this writer's exact pin temp may sit beside it."""
    if type(names) is not set:
        raise Refused("identity writer roster is missing or contains foreign entries")
    if names - IDENTITY_ROSTER - {IDENTITY_PROFILE_TEMP}:
        raise Refused("identity writer roster is missing or contains foreign entries")
    roster = names - {IDENTITY_PROFILE_TEMP}
    if not roster or not {
            "identity.json", "device.key", "device.pem", "bundle-profile.sha256"
    } <= roster:
        raise Refused("identity writer roster is missing or contains foreign entries")
    return sorted(roster)


def _exact_temp_stat(info, owner, reason):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > 1 << 20):
        raise Refused(reason)


def reclaim_exact_write_temps(parent, allowed, *, owner, reason, refuse_foreign):
    """Unlink only this writer's exact temps. Any other name refuses when asked."""
    if type(allowed) is not frozenset or not allowed <= EXACT_UNIT_TEMPS:
        raise Refused("write temp allowance is not an exact name")
    for entry in list(parent.iterdir()):
        if entry.name not in allowed:
            if refuse_foreign:
                raise Refused(reason)
            continue
        if entry.is_symlink():
            raise Refused(reason)
        _exact_temp_stat(entry.lstat(), owner, reason)
        entry.unlink()


def reclaim_exact_temps_fd(fd, allowed, *, owner, reason):
    """Same rule through a held directory fd. A foreign name refuses."""
    if type(allowed) is not frozenset or not allowed <= EXACT_UNIT_TEMPS:
        raise Refused("write temp allowance is not an exact name")
    for name in os.listdir(fd):
        if name not in allowed:
            raise Refused(reason)
        try:
            leaf = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        except OSError as error:
            raise Refused(reason) from error
        try:
            _exact_temp_stat(os.fstat(leaf), owner, reason)
        finally:
            os.close(leaf)
        os.unlink(name, dir_fd=fd)


def identity_directory_custody(path_text):
    path = identity_write_path(path_text)
    mount_generation = identity_mount_generation(path)
    root = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    held = root
    try:
        for index, component in enumerate(path.parts[1:], start=1):
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                            os.O_CLOEXEC, dir_fd=held)
            if held != root:
                os.close(held)
            held = child
            info = os.fstat(held)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                    or info.st_mode & 0o022 or os.path.ismount(path.parents[
                        len(path.parts) - index - 1]) and index > 2):
                raise Refused("identity writer ancestry is not root-owned or is aliased")
        info = os.fstat(held)
        if stat.S_IMODE(info.st_mode) != 0o700:
            raise Refused("identity writer directory is not owner-only")
        names = set(os.listdir(held))
        roster = identity_roster_names(names)
        for name in names:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=held)
            try:
                entry = os.fstat(fd)
                if (not stat.S_ISREG(entry.st_mode) or entry.st_uid != 0
                        or entry.st_nlink != 1 or stat.S_IMODE(entry.st_mode) != 0o600
                        or entry.st_size > 1 << 20):
                    raise Refused("identity writer member custody changed")
            finally:
                os.close(fd)
        after = os.fstat(held)
        if (info.st_dev, info.st_ino, info.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_ctime_ns):
            raise Refused("identity writer directory generation changed")
        if identity_mount_generation(path) != mount_generation:
            raise Refused("identity writer mount generation changed")
        return (info.st_dev, info.st_ino, info.st_ctime_ns, roster)
    finally:
        if held != root:
            os.close(held)
        os.close(root)


def identity_mount_generation(path):
    """Hash the mount inventory; refuse any mount that aliases the identity tree.

    The identity writer unit itself runs with ProtectSystem=strict and a
    ReadWritePaths= drop-in for exactly this directory, so in its own mount
    namespace PID1 has bind-mounted the directory onto itself. That one
    self-bind (same device, same directory of the containing mount) is not an
    alias; any other mount at or between /var/lib and the path still refuses.
    """
    raw = Path("/proc/self/mountinfo").read_bytes()
    if not 0 < len(raw) <= 1 << 20:
        raise Refused("identity writer mount inventory unavailable")

    def unescape(value):
        if re.search(rb"\\(?!040|011|012|134)", value):
            raise Refused("identity writer mount escape unavailable")
        for escaped, plain in ((b"\\040", b" "), (b"\\011", b"\t"),
                               (b"\\012", b"\n"), (b"\\134", b"\\")):
            value = value.replace(escaped, plain)
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError as error:
            raise Refused("identity writer mount path encoding changed") from error

    rows = []
    for line in raw.splitlines():
        fields = line.split()
        # The root field may be non-path (nsfs "net:[...]"); only the mount
        # point must be absolute.
        if len(fields) < 10 or b"-" not in fields or not fields[4].startswith(b"/"):
            raise Refused("identity writer mount inventory malformed")
        rows.append((fields[2], Path(unescape(fields[3])), Path(unescape(fields[4]))))

    def self_bind(device, root):
        containing = [row for row in rows if row[2] in path.parents]
        if not containing:
            return False
        parent_device, parent_root, parent_point = max(
            containing, key=lambda row: len(row[2].parts))
        return (device == parent_device and
                root == parent_root / path.relative_to(parent_point))

    for device, root, point in rows:
        if point == path and self_bind(device, root):
            continue
        if point == path or (point in path.parents and point != Path("/var/lib")
                             and Path("/var/lib") in point.parents):
            raise Refused("identity writer path aliases a mounted tree")
    return hashlib.sha256(raw).hexdigest()


def render_identity_write_dropin(path_text):
    identity_write_path(path_text)
    # systemd unescapes C-style quotes and then expands % specifiers. Quote
    # the entire path so spaces remain one element; %% is a literal percent.
    quoted = path_text.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return ("[Service]\nReadWritePaths=\"" + quoted + "\"\n").encode("utf-8")


def systemd_quoted_path(path_text):
    """Quote one absolute path as one systemd argument, without a shell."""
    if (type(path_text) is not str or not path_text.startswith("/")
            or str(Path(path_text)) != path_text or "//" in path_text
            or any(part in (".", "..") for part in path_text.split("/"))
            or any(ord(char) < 32 or ord(char) == 127 for char in path_text)):
        raise Refused("gateway unit path is not absolute and canonical")
    return '"' + path_text.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%") + '"'


def systemd_bare_path(path_text):
    """A canonical absolute path for directives that do not unquote."""
    quoted = systemd_quoted_path(path_text)
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", path_text):
        raise Refused("gateway unit path needs characters that require quoting")
    return quoted[1:-1]


def systemd_bind_pair(source, destination):
    """One BindPaths=/BindReadOnlyPaths= SOURCE:DEST item, sides quoted apart."""
    return systemd_quoted_path(str(source)) + ":" + systemd_quoted_path(str(destination))


def render_gateway_client_exec_dropin(cfg):
    """Select the source-bound private view in PID1 without changing the base unit."""
    sidecar = signed_sidecar()
    bundle = sidecar["bundle_dir"]
    # A root-owned public bundle must exist before it can become a service
    # argument. The signed renderer comparison is performed by config().
    read_root_file(Path(bundle) / "bundle.json", 65536)
    systemd_quoted_path(cfg["client_config"])
    conf = systemd_quoted_path(str(VIEW_CONFIG))
    media = systemd_quoted_path(str(VIEW_BUNDLE))
    # WorkingDirectory= takes a bare path (systemd does not unquote it), and a
    # bind pair is SOURCE:DEST with each side quoted on its own; quoting the
    # whole pair makes the colon literal and leaves no destination.
    return ("[Service]\nType=simple\nEnvironmentFile=\nExecStart=\n"
            "WorkingDirectory=" + systemd_bare_path(str(VIEW_RUNTIME)) + "\n"
            "BindReadOnlyPaths=" + systemd_bind_pair(VIEW_CONTENT, VIEW_RUNTIME) + "\n"
            "BindPaths=" + systemd_bind_pair(VIEW_LOCK_SOURCE, VIEW_IDENTITY / '.lock') + "\n"
            "BindPaths=" + systemd_bind_pair(VIEW_STATE_DIR, Path("/var/lib/aegis-client")) + "\n"
            "BindPaths=" + systemd_bind_pair(VIEW_LOG_DIR, Path("/var/log/aegis-client")) + "\n"
            "ExecStart=/usr/bin/python3 -I -B " + str(CLIENT_SANDBOX) +
            " " + media + " " + conf + "\n").encode("utf-8")


def private_view_payloads(cfg, state=STATE):
    """Derive the data-only view from exact canonical ADMIN source bytes."""
    sidecar = signed_sidecar()
    identity, bundle = sidecar["identity_dir"], sidecar["bundle_dir"]
    roster = identity_directory_custody(identity)[3]
    if set(path.name for path in Path(bundle).iterdir()) != {
            "bundle.json", "outer-ca.pem", "inner-ca.pem", "device-ca.pem"}:
        raise Refused("private view bundle roster changed")
    original = read_root_file(Path(cfg["client_config"]), 1 << 20)
    text = original.decode("utf-8")
    if identity not in text:
        raise Refused("private view config lacks enrolled identity path")
    ca_rewrites = {
        str(Path(cfg["client_config"]).parent / "ca.pem"):
            str(VIEW_BUNDLE / "outer-ca.pem"),
        str(Path(cfg["client_config"]).parent / "inner-ca.pem"):
            str(VIEW_BUNDLE / "inner-ca.pem"),
    }
    for source, member in (("ca.pem", "outer-ca.pem"),
                           ("inner-ca.pem", "inner-ca.pem")):
        if read_root_file(Path(cfg["client_config"]).parent / source, 65536) != \
                read_root_file(Path(bundle) / member, 65536):
            raise Refused("private view CA differs from enrolled public bundle")
    translated = text.replace(identity, str(VIEW_IDENTITY)).replace(bundle, str(VIEW_BUNDLE))
    for source, target in ca_rewrites.items():
        translated = translated.replace(source, target)
    def rewrite(value):
        if type(value) is str:
            value = value.replace(identity, str(VIEW_IDENTITY)).replace(bundle, str(VIEW_BUNDLE))
            for source, target in ca_rewrites.items():
                value = value.replace(source, target)
            return value
        if type(value) is list:
            return [rewrite(item) for item in value]
        if type(value) is dict:
            return {key: rewrite(item) for key, item in value.items()}
        return value
    if tomllib.loads(translated) != rewrite(tomllib.loads(text)):
        raise Refused("private view config translation changed parsed values")
    current = json.loads(read_root_file(state, 65536))
    if current.get("status") != "closed" or current.get("source_hashes") != source_hashes(current):
        raise Refused("private view requires exact CLOSED owner")
    view_sidecar = dict(sidecar, identity_dir=str(VIEW_IDENTITY), bundle_dir=str(VIEW_BUNDLE))
    view_state = dict(current, client_config=str(VIEW_CONFIG))
    payloads = {"client.toml": translated.encode(),
                "gateway-capability.json": json.dumps(view_sidecar, sort_keys=True).encode(),
                "gateway-b14.json": json.dumps(view_state, sort_keys=True).encode()}
    sources = {"client.toml": Path(cfg["client_config"]),
               "gateway-capability.json": SIGNED_GATEWAY_PATH,
               "gateway-b14.json": state}
    for name in ("bundle.json", "outer-ca.pem", "inner-ca.pem", "device-ca.pem"):
        source = Path(bundle) / name
        payloads["bundle/" + name] = read_root_file(source, 65536)
        sources["bundle/" + name] = source
    for name in roster:
        if name == ".lock":
            continue
        source = Path(identity) / name
        payloads["identity/" + name] = read_root_file(source, 1 << 20)
        sources["identity/" + name] = source
    payloads["identity/.lock"] = b""
    sources["identity/.lock"] = Path(identity) / ".lock"
    return payloads, sources


def _view_member(path, uid, gid, digest):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != uid
                or before.st_gid != gid or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_size > 1 << 20):
            raise Refused("private view file custody changed")
        data = os.read(fd, (1 << 20) + 1)
        after = os.fstat(fd)
        if (len(data) != before.st_size or
                (before.st_dev, before.st_ino, before.st_mtime_ns) !=
                (after.st_dev, after.st_ino, after.st_mtime_ns) or
                hashlib.sha256(data).hexdigest() != digest):
            raise Refused("private view file changed during held read")
        return before
    finally:
        os.close(fd)


def verify_private_view(*, preparing=False):
    """Read back exact staged bytes, directory roster and private lock fs."""
    journal = json.loads(read_root_file(VIEW_JOURNAL, 65536))
    base = {"schema", "status", "boot_id", "uid", "gid", "members"}
    if (type(journal) is not dict or set(journal) not in (base, base | {"nonce"})
            or ("nonce" in journal and (type(journal["nonce"]) is not str or
                                        not re.fullmatch(r"[0-9a-f]{24}", journal["nonce"])))
            or journal["schema"] != "aegis_b14_private_view_v1"
            or journal["status"] != ("preparing" if preparing else "ready")
            or type(journal["uid"]) is not int or journal["uid"] == 0
            or type(journal["gid"]) is not int or journal["gid"] == 0
            or type(journal["members"]) is not dict):
        raise Refused("private view journal changed")
    account = pwd.getpwnam(DATA_USER)
    uid, gid = journal["uid"], journal["gid"]
    if (account.pw_uid, account.pw_gid) != (uid, gid):
        raise Refused("private view account changed")
    root = VIEW_ROOT.lstat()
    if (not stat.S_ISDIR(root.st_mode) or root.st_uid != 0
            or stat.S_IMODE(root.st_mode) != 0o700
            or set(os.listdir(VIEW_ROOT)) != {"content"}):
        raise Refused("private view root or roster changed")
    members = journal["members"]
    expected = {
        VIEW_CONTENT: {"bundle", "identity", "state", "log"} |
                      {name for name in members if "/" not in name},
        VIEW_CONTENT / "bundle": {name.split("/", 1)[1] for name in members
                                  if name.startswith("bundle/")},
        VIEW_CONTENT / "identity": {name.split("/", 1)[1] for name in members
                                    if name.startswith("identity/")},
        VIEW_STATE_DIR: None, VIEW_LOG_DIR: None,
    }
    for directory, names in expected.items():
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_gid != gid
                or stat.S_IMODE(info.st_mode) != 0o700
                or (names is not None and set(os.listdir(directory)) != names)):
            raise Refused("private view directory changed")
        if names is None:
            for leaf in directory.iterdir():
                member = leaf.lstat()
                if (not stat.S_ISREG(member.st_mode) or member.st_uid != uid
                        or member.st_gid != gid or member.st_nlink != 1
                        or member.st_mode & 0o022):
                    raise Refused("private view mutable state has a foreign member")
    lock_dev = None
    identity_dev = None
    for name, record in members.items():
        if (type(name) is not str or name.startswith("/") or ".." in Path(name).parts
                or type(record) is not dict or set(record) != {
                    "source", "source_sha256", "view_sha256"}
                or not all(type(record[key]) is str for key in record)):
            raise Refused("private view member journal changed")
        info = _view_member(VIEW_CONTENT / name, uid, gid, record["view_sha256"])
        if name != "gateway-b14.json":
            source = Path(record["source"])
            if hashlib.sha256(read_root_file(source, 1 << 20)).hexdigest() != record["source_sha256"]:
                raise Refused("private view canonical source changed")
        if name == "identity/.lock":
            lock_dev = info.st_dev
            if info.st_size != 0:
                raise Refused("private view lock has unexpected content")
        elif name.startswith("identity/"):
            identity_dev = info.st_dev
    if lock_dev is None or identity_dev is None or lock_dev != identity_dev:
        raise Refused("private view lock is not on identity filesystem")
    return journal


def stage_private_view(cfg, state=STATE):
    """Journal before first copy, then publish a source-hashed nonroot view."""
    if (VIEW_JOURNAL.exists() or VIEW_JOURNAL.is_symlink()
            or VIEW_ROOT.exists() or VIEW_ROOT.is_symlink()):
        raise Refused("private view stage already exists")
    account = pwd.getpwnam(DATA_USER)
    if account.pw_uid == 0 or account.pw_gid == 0:
        raise Refused("private view requires non-root account")
    payloads, sources = private_view_payloads(cfg, state)
    members = {name: {
        "source": str(sources[name]),
        "source_sha256": hashlib.sha256(read_root_file(sources[name], 1 << 20)).hexdigest(),
        "view_sha256": hashlib.sha256(payload).hexdigest()}
        for name, payload in sorted(payloads.items())}
    # The per-stage nonce makes the retirement archive name (a digest of this
    # journal) unique when one boot stages, retires and re-stages a view.
    journal = {"schema": "aegis_b14_private_view_v1", "status": "preparing",
               "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
               "uid": account.pw_uid, "gid": account.pw_gid, "members": members,
               "nonce": secrets.token_hex(12)}
    write_state(VIEW_JOURNAL, journal)
    # Least privilege: the units that stage a view hold CAP_CHOWN only (no
    # CAP_FOWNER or CAP_DAC_OVERRIDE). Root writes every member and sets its
    # final mode while it still owns the tree, then hands ownership to the
    # data account leaves first and directories bottom-up.
    VIEW_ROOT.mkdir(mode=0o700)
    directories = (VIEW_CONTENT, VIEW_CONTENT / "bundle", VIEW_CONTENT / "identity",
                   VIEW_STATE_DIR, VIEW_LOG_DIR)
    for directory in directories:
        directory.mkdir(mode=0o700)
        os.chmod(directory, 0o700)
    for name, payload in sorted(payloads.items()):
        fd = os.open(VIEW_CONTENT / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            os.fchmod(fd, 0o600)
            pending = memoryview(payload)
            while pending:
                written = os.write(fd, pending)
                if written <= 0:
                    raise Refused("private view short copy")
                pending = pending[written:]
            os.fsync(fd)
            os.fchown(fd, account.pw_uid, account.pw_gid)
        finally:
            os.close(fd)
    for directory in reversed(directories):
        os.chown(directory, account.pw_uid, account.pw_gid, follow_symlinks=False)
    for directory in (VIEW_CONTENT / "bundle", VIEW_CONTENT / "identity",
                      VIEW_STATE_DIR, VIEW_LOG_DIR, VIEW_CONTENT, VIEW_ROOT):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    verify_private_view(preparing=True)
    journal["status"] = "ready"
    write_state(VIEW_JOURNAL, journal)


def archive_private_view():
    """Detach only this owned view; retain copied data under root-only archive."""
    if not VIEW_JOURNAL.exists() or VIEW_JOURNAL.is_symlink():
        if VIEW_ROOT.exists() or VIEW_ROOT.is_symlink():
            raise Refused("private view exists without journal")
        return
    raw = read_root_file(VIEW_JOURNAL, 65536)
    journal = json.loads(raw)
    if (type(journal) is not dict or journal.get("schema") != "aegis_b14_private_view_v1"
            or journal.get("status") not in ("preparing", "ready", "retired")
            or type(journal.get("members")) is not dict):
        raise Refused("private view retirement journal changed")
    if journal["status"] == "retired":
        archive = Path(journal.get("archive", ""))
        archive_info = archive.lstat() if archive.exists() and not archive.is_symlink() else None
        if (archive.parent != VIEW_ROOT.parent or
                not archive.name.startswith(VIEW_ROOT.name + ".retired.") or
                VIEW_ROOT.exists() or VIEW_ROOT.is_symlink() or
                archive_info is None or not stat.S_ISDIR(archive_info.st_mode)
                or archive_info.st_uid != 0 or stat.S_IMODE(archive_info.st_mode) != 0o700):
            raise Refused("private view retirement archive changed")
        return
    tag = hashlib.sha256(raw).hexdigest()[:24]
    archive = VIEW_ROOT.with_name(VIEW_ROOT.name + ".retired." + tag)
    if journal["status"] == "ready" and VIEW_ROOT.exists():
        verify_private_view()
    elif journal["status"] == "preparing" and VIEW_ROOT.exists():
        root = VIEW_ROOT.lstat()
        if (not stat.S_ISDIR(root.st_mode) or root.st_uid != 0
                or stat.S_IMODE(root.st_mode) != 0o700):
            raise Refused("partial private view root changed")
        allowed_dirs = {"content", "content/bundle", "content/identity",
                        "content/state", "content/log"}
        allowed_files = {"content/" + name for name in journal["members"]}
        for walk_root, dirs, files in os.walk(VIEW_ROOT, followlinks=False):
            for name in dirs + files:
                path = Path(walk_root) / name
                rel = path.relative_to(VIEW_ROOT).as_posix()
                info = path.lstat()
                if (rel in allowed_dirs and stat.S_ISDIR(info.st_mode)
                        and info.st_uid in (0, journal["uid"])
                        and info.st_mode & 0o077 == 0):
                    continue
                if (rel in allowed_files and stat.S_ISREG(info.st_mode)
                        and info.st_uid in (0, journal["uid"])
                        and info.st_nlink == 1 and info.st_mode & 0o077 == 0):
                    continue
                raise Refused("partial private view has a foreign member")
    if VIEW_ROOT.exists():
        if archive.exists() or archive.is_symlink():
            raise Refused("private view archive target already exists")
        os.rename(VIEW_ROOT, archive)
    elif journal["status"] == "preparing" and not archive.exists() and not archive.is_symlink():
        archive.mkdir(mode=0o700)
    else:
        info = archive.lstat() if archive.exists() and not archive.is_symlink() else None
        if (info is None or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise Refused("private view vanished before retirement")
    journal["status"] = "retired"
    journal["archive"] = str(archive)
    write_state(VIEW_JOURNAL, journal)


def finalize_private_view_archive():
    """Retain the root-only journal after the owned gateway state is gone."""
    if not VIEW_JOURNAL.exists() and not VIEW_JOURNAL.is_symlink():
        return
    if STATE.exists() or STATE.is_symlink() or table_exists():
        raise Refused("private view journal cannot retire under live gateway")
    archive_private_view()
    journal = json.loads(read_root_file(VIEW_JOURNAL, 65536))
    archive = Path(journal["archive"])
    target = VIEW_JOURNAL.with_name(VIEW_JOURNAL.name + ".retired." +
                                    archive.name.rsplit(".", 1)[-1])
    if target.exists() or target.is_symlink():
        raise Refused("private view journal archive target exists")
    os.rename(VIEW_JOURNAL, target)


# The packaged aegis-client.service stays a distinct, never-started local
# SOCKS baseline on a dedicated gateway. Enrollment creates exactly these
# bytes (bound to its journal nonce) when the host has no client
# configuration, and its abort/uninstall removes them again only while they
# are unchanged and carry that same nonce.
BASELINE_OWNER_UID = 0


def baseline_client_bytes(nonce):
    if type(nonce) is not str or not re.fullmatch(r"[0-9a-f]{24}", nonce):
        raise Refused("baseline client needs the enrollment nonce")
    return ("# AEGIS LAN gateway: inert local SOCKS baseline for aegis-client.service.\n"
            f"# Created by gateway enrollment {nonce}; its uninstall removes this\n"
            "# file while unchanged. The gateway data client uses its own config.\n"
            "[ingress]\n"
            "primary = \"socks5\"\n").encode("ascii")


def held_root_directory(path, *, create_leaf=False):
    """Open `path` through root-owned, non-group/other-writable ancestry."""
    if not path.is_absolute() or ".." in path.parts or len(path.parts) < 2:
        raise Refused("baseline client directory must be absolute")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY
    fd = os.open("/", flags)
    try:
        for index, component in enumerate(path.parts[1:], start=1):
            try:
                child = os.open(component, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create_leaf or index != len(path.parts) - 1:
                    raise Refused(f"baseline client directory {path} is missing its parent")
                os.mkdir(component, 0o755, dir_fd=fd)
                child = os.open(component, flags, dir_fd=fd)
                os.fchmod(child, 0o755)  # independent of the caller's umask
                os.fsync(fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != BASELINE_OWNER_UID
                    or stat.S_IMODE(info.st_mode) & 0o022):
                raise Refused("baseline client directory is not root-owned and stable")
        return fd
    except BaseException:
        os.close(fd)
        raise


def baseline_client_path(cfg=None):
    """The packaged client's own configuration path (never the gateway's)."""
    raw = read_root_file(CLIENT_UNIT, 65536).decode("utf-8")
    starts = [line for line in raw.splitlines() if line.startswith("ExecStart=")]
    if len(starts) != 1:
        raise Refused("baseline client command inventory changed")
    match = re.fullmatch(
        r"ExecStart=/usr/local/bin/aegis-client --config "
        r"(/etc/aegis/[A-Za-z0-9_./-]+) --runtime-events-jsonl "
        r"(/var/log/aegis-client/[A-Za-z0-9_.-]+)", starts[0])
    if not match or (cfg is not None and match[1] == cfg["client_config"]):
        raise Refused("gateway requires a distinct simple local client baseline")
    base_path = Path(match[1])
    if ".." in base_path.parts or str(base_path) != match[1]:
        raise Refused("baseline client path is not canonical")
    return base_path


def create_baseline_client(path, nonce):
    """Exclusive, durable creation of the canonical inert baseline."""
    payload = baseline_client_bytes(nonce)
    fd = held_root_directory(path.parent, create_leaf=True)
    temp = ".b14-baseline-" + secrets.token_hex(12)
    try:
        leaf = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                       os.O_CLOEXEC, 0o644, dir_fd=fd)
        try:
            os.fchmod(leaf, 0o644)
            pending = memoryview(payload)
            while pending:
                pending = pending[os.write(leaf, pending):]
            os.fsync(leaf)
        finally:
            os.close(leaf)
        try:
            # link() refuses an existing name: complete bytes or nothing.
            os.link(temp, path.name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        finally:
            os.unlink(temp, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_baseline_client(cfg, nonce):
    """Create the inert baseline when absent; never rewrite an existing one."""
    path = baseline_client_path(cfg)
    created = not path.exists() and not path.is_symlink()
    if created:
        create_baseline_client(path, nonce)
    proof = safe_baseline_client(cfg)
    return {"path": str(path), "created": created, **proof}


def retire_baseline_client(nonce):
    """Remove only the unchanged baseline that enrollment `nonce` created."""
    payload = baseline_client_bytes(nonce)
    path = baseline_client_path()
    try:
        fd = held_root_directory(path.parent)
    except (Refused, OSError):
        return False  # not the root-owned directory enrollment wrote into
    try:
        try:
            named = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        if not stat.S_ISREG(named.st_mode):
            return False  # an admin symlink, socket or directory is never ours
        try:
            leaf = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC |
                           os.O_NONBLOCK, dir_fd=fd)
        except OSError:
            return False
        try:
            info = os.fstat(leaf)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != BASELINE_OWNER_UID
                    or info.st_nlink != 1 or info.st_size != len(payload)
                    or os.read(leaf, len(payload) + 1) != payload):
                return False
        finally:
            os.close(leaf)
        named = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        if (named.st_dev, named.st_ino) != (info.st_dev, info.st_ino):
            return False
        os.unlink(path.name, dir_fd=fd)
        os.fsync(fd)
        return True
    finally:
        os.close(fd)


def safe_baseline_client(cfg):
    """Require a distinct, inactive local SOCKS baseline before gateway staging."""
    base_path = baseline_client_path(cfg)
    try:
        base_raw = read_root_file(base_path, 1 << 20)
    except FileNotFoundError as error:
        raise Refused(f"gateway requires the local SOCKS baseline client config {base_path}; "
                      "gateway enrollment (enroll-prepare) creates it") from error
    parsed = tomllib.loads(base_raw.decode("utf-8"))
    ingress = parsed.get("ingress")
    if (type(ingress) is not dict or ingress.get("primary") != "socks5"
            or type(ingress.get("wide", {})) is not dict
            or ingress.get("wide", {}).get("enabled") is True):
        raise Refused("baseline client is not a local SOCKS profile")
    env_lines = [line.strip() for line in read_root_file(
        Path("/etc/default/aegis-client"), 65536).decode("utf-8").splitlines()]
    # Comments, blank lines and the packaged log level only (the split DEB
    # conffile ships RUST_LOG=info). Any other variable could change the
    # baseline client's behaviour and is refused.
    if any(line and not line.startswith("#") and
           not re.fullmatch(r"RUST_LOG=[A-Za-z0-9_=,:.]{1,64}", line)
           for line in env_lines):
        raise Refused("baseline client environment is not an inert source file")
    return {"config_path": str(base_path),
            "config_sha256": hashlib.sha256(base_raw).hexdigest(),
            "env_sha256": hashlib.sha256(read_root_file(
                Path("/etc/default/aegis-client"), 65536)).hexdigest()}


def staged_leaf_read(dir_fd, name, parent_dev, limit):
    """Read one exact journaled leaf through a held directory, including nlink2."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC |
                     os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                or stat.S_IMODE(before.st_mode) != 0o600
                or before.st_dev != parent_dev or before.st_nlink not in (1, 2)
                or before.st_size > limit):
            raise Refused("staged unit leaf custody changed")
        raw = bytearray()
        while len(raw) <= limit:
            part = os.read(fd, min(65536, limit + 1 - len(raw)))
            if not part:
                break
            raw.extend(part)
        after = os.fstat(fd)
        if (len(raw) != before.st_size or len(raw) > limit
                or (before.st_dev, before.st_ino, before.st_nlink, before.st_size,
                    before.st_mtime_ns) !=
                   (after.st_dev, after.st_ino, after.st_nlink, after.st_size,
                    after.st_mtime_ns)):
            raise Refused("staged unit leaf changed during held read")
        return (bytes(raw), before.st_ino, before.st_nlink)
    finally:
        os.close(fd)


def staged_leaf_inverse(dir_fd, parent_dev, entries, rows, status):
    """Validate every leaf before unlink; unknown entries remain untouched."""
    allowed = {name for target, _payload, temp in rows for name in (target.name, temp)}
    if not entries <= allowed or len(allowed) != 2 * len(rows):
        raise Refused("foreign staged unit entry requires forensic review")
    erase = []
    for target, payload, temp in rows:
        final = staged_leaf_read(dir_fd, target.name, parent_dev, len(payload)) \
            if target.name in entries else None
        staging = staged_leaf_read(dir_fd, temp, parent_dev, len(payload)) \
            if temp in entries else None
        if ((target.name in entries and final is None)
                or (temp in entries and staging is None)):
            raise Refused("staged unit leaf disappeared during held inverse")
        if final is not None and final[0] != payload:
            raise Refused("staged unit final leaf differs from source")
        if staging is not None and (status != "preparing" or
                                    not payload.startswith(staging[0])):
            raise Refused("staged unit temporary leaf is not an owned partial write")
        if final is not None and staging is not None:
            if (final[1] != staging[1] or final[2] != 2 or staging[2] != 2
                    or staging[0] != payload):
                raise Refused("staged unit hardlink generation changed")
        elif final is not None and final[2] != 1:
            raise Refused("staged unit final leaf has a foreign hardlink")
        elif staging is not None and staging[2] != 1:
            raise Refused("staged unit temporary leaf has a foreign hardlink")
        elif status == "ready" and final is None:
            raise Refused("ready staged unit lacks final leaf")
        erase.extend(name for name in (target.name, temp) if name in entries)
    for name in erase:
        os.unlink(name, dir_fd=dir_fd)
    os.fsync(dir_fd)


def stage_gateway_client_units(cfg, state=STATE):
    """Prepare both exact client drop-ins while PID1 still reports no client.

    This stage is not wired into apply until full compensation is qualified.
    A journal exists before either leaf; partial writes require typed inverse.
    """
    if cfg.get("config_path") != str(CONFIG_PATH):
        raise Refused("client stage requires fixed ADMIN configuration")
    if state.exists() or state.is_symlink() or table_exists():
        raise Refused("client stage requires absent gateway state and policy")
    if CLIENT_STAGE.exists() or CLIENT_STAGE.is_symlink():
        raise Refused("client stage journal already exists")
    if not IDENTITY_STAGE.exists() or IDENTITY_STAGE.is_symlink():
        raise Refused("client stage requires a ready identity stage")
    identity_stage = json.loads(read_root_file(IDENTITY_STAGE, 65536))
    if (type(identity_stage) is not dict
            or identity_stage.get("schema") != "aegis_b14_identity_stage_v1"
            or identity_stage.get("status") != "ready"
            or identity_stage.get("sidecar_sha256") != hashlib.sha256(
                read_root_file(SIGNED_GATEWAY_PATH, 4096)).hexdigest()
            or identity_stage.get("config_sha256") != hashlib.sha256(
                read_root_file(CONFIG_PATH, 65536)).hexdigest()):
        raise Refused("client stage requires the exact ready identity stage")
    if CLIENT_DROPIN.parent != CLIENT_CONFIG_DROPIN.parent:
        raise Refused("client drop-ins have distinct unit directories")
    parent = CLIENT_DROPIN.parent
    if parent.is_symlink() or not parent.is_dir():
        raise Refused("client unit directory is not package-owned")
    info = parent.lstat()
    if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o755:
        raise Refused("client unit directory has foreign content")
    reclaim_exact_write_temps(
        parent, frozenset({CLIENT_SANDBOX_TEMP, CLIENT_COMMAND_TEMP}), owner=0,
        reason="client unit directory has foreign content", refuse_foreign=True)
    baseline = dedicated_client_baseline()
    if baseline["UnitFileState"] not in ("enabled", "disabled"):
        raise Refused("client baseline state changed")
    baseline_proof = safe_baseline_client(cfg)
    sandbox = read_root_file(CLIENT_DROPIN_SOURCE, 65536)
    command = render_gateway_client_exec_dropin(cfg)
    unit = read_root_file(CLIENT_UNIT, 65536)
    config_raw = read_root_file(CONFIG_PATH, 65536)
    sidecar_raw = read_root_file(SIGNED_GATEWAY_PATH, 4096)
    sandbox_temp = CLIENT_SANDBOX_TEMP
    command_temp = CLIENT_COMMAND_TEMP
    journal = {"schema": "aegis_b14_client_stage_v1", "status": "preparing",
               "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
               "parent_dev": info.st_dev, "parent_ino": info.st_ino,
               "baseline": baseline, "baseline_proof": baseline_proof,
               "unit_sha256": hashlib.sha256(unit).hexdigest(),
               "sandbox_sha256": hashlib.sha256(sandbox).hexdigest(),
               "command_sha256": hashlib.sha256(command).hexdigest(),
               "sandbox_temp": sandbox_temp, "command_temp": command_temp,
               "config_sha256": hashlib.sha256(config_raw).hexdigest(),
               "sidecar_sha256": hashlib.sha256(sidecar_raw).hexdigest()}
    write_state(CLIENT_STAGE, journal)
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        held = os.fstat(fd)
        if (held.st_dev, held.st_ino) != (info.st_dev, info.st_ino):
            raise Refused("client unit directory changed during stage")
        for target, payload, name in ((CLIENT_DROPIN, sandbox, sandbox_temp),
                                      (CLIENT_CONFIG_DROPIN, command, command_temp)):
            leaf = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                           os.O_CLOEXEC, 0o600, dir_fd=fd)
            try:
                pending = memoryview(payload)
                while pending:
                    count = os.write(leaf, pending)
                    if count <= 0:
                        raise Refused("client unit drop-in short write")
                    pending = pending[count:]
                os.fsync(leaf)
                os.link(name, target.name, src_dir_fd=fd, dst_dir_fd=fd,
                        follow_symlinks=False)
            finally:
                os.close(leaf)
                os.unlink(name, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)
    if (read_root_file(CLIENT_DROPIN, 65536) != sandbox
            or read_root_file(CLIENT_CONFIG_DROPIN, 65536) != command):
        raise Refused("client unit drop-in readback changed")
    run("systemctl", "daemon-reload")
    if (dedicated_client_baseline() != baseline
            or safe_baseline_client(cfg) != baseline_proof
            or hashlib.sha256(read_root_file(CLIENT_UNIT, 65536)).hexdigest()
            != journal["unit_sha256"]
            or hashlib.sha256(read_root_file(CONFIG_PATH, 65536)).hexdigest()
            != journal["config_sha256"]
            or hashlib.sha256(read_root_file(SIGNED_GATEWAY_PATH, 4096)).hexdigest()
            != journal["sidecar_sha256"]):
        raise Refused("client unit source or inactive baseline changed during stage")
    from aegis_gateway_egress import parse_pid1_show
    loaded = parse_pid1_show(run("systemctl", "show", "aegis-client.service",
                                 "-p", "DropInPaths", "-p", "NeedDaemonReload", timeout_s=2),
                             ("DropInPaths", "NeedDaemonReload"))
    if (set(loaded["DropInPaths"].split()) != {
            str(CLIENT_DROPIN), str(CLIENT_CONFIG_DROPIN)}
            or loaded["NeedDaemonReload"] != "no"):
        raise Refused("PID1 did not load the exact staged client drop-ins")
    journal["status"] = "ready"
    write_state(CLIENT_STAGE, journal)


def rollback_gateway_client_units_without_gateway():
    """Remove only journaled client drop-ins before any gateway policy exists."""
    if STATE.exists() or STATE.is_symlink() or table_exists():
        raise Refused("client unit stage has gateway effects; typed close required")
    journal = json.loads(read_root_file(CLIENT_STAGE, 65536))
    if (type(journal) is not dict or set(journal) != {
            "schema", "status", "boot_id", "parent_dev", "parent_ino", "baseline",
            "baseline_proof",
            "unit_sha256", "sandbox_sha256", "command_sha256", "config_sha256",
            "sidecar_sha256", "sandbox_temp", "command_temp"}
            or journal["schema"] != "aegis_b14_client_stage_v1"
            or journal["status"] not in ("preparing", "ready")
            or journal["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            or type(journal["parent_dev"]) is not int
            or type(journal["parent_ino"]) is not int
            or journal.get("sandbox_temp") != CLIENT_SANDBOX_TEMP
            or journal.get("command_temp") != CLIENT_COMMAND_TEMP
            or not all(type(journal[key]) is str and re.fullmatch(r"[0-9a-f]{64}", journal[key])
                       for key in ("unit_sha256", "sandbox_sha256", "command_sha256",
                                   "config_sha256", "sidecar_sha256"))):
        raise Refused("client unit stage journal is not owned in this boot")
    if dedicated_client_baseline() != journal["baseline"]:
        raise Refused("client unit baseline changed before inverse")
    for name in ("aegis-auto-gateway-authority.service",
                 "aegis-auto-gateway-sockets.service",
                 "aegis-auto-gateway-identity.service",
                 "aegis-auto-gateway-identity.timer"):
        if run("systemctl", "show", name, "-pActiveState", "--value").strip() != "inactive":
            raise Refused("gateway actor is live during client unit inverse")
    inputs = ((CLIENT_UNIT, "unit_sha256", 65536),
              (CLIENT_DROPIN_SOURCE, "sandbox_sha256", 65536),
              (CONFIG_PATH, "config_sha256", 65536),
              (SIGNED_GATEWAY_PATH, "sidecar_sha256", 4096))
    for path, key, limit in inputs:
        if hashlib.sha256(read_root_file(path, limit)).hexdigest() != journal[key]:
            raise Refused("client unit source changed before inverse")
    config_raw = read_root_file(CONFIG_PATH, 65536)
    cfg_raw = json.loads(config_raw)
    if type(cfg_raw) is not dict or type(cfg_raw.get("client_config")) is not str:
        raise Refused("client unit ADMIN config changed before inverse")
    if safe_baseline_client(cfg_raw) != journal["baseline_proof"]:
        raise Refused("client unit baseline config changed before inverse")
    expected = ((CLIENT_DROPIN, read_root_file(CLIENT_DROPIN_SOURCE, 65536),
                 journal["sandbox_temp"]),
                (CLIENT_CONFIG_DROPIN, render_gateway_client_exec_dropin(cfg_raw),
                 journal["command_temp"]))
    if hashlib.sha256(expected[1][1]).hexdigest() != journal["command_sha256"]:
        raise Refused("client unit command changed before inverse")
    parent = CLIENT_DROPIN.parent
    if parent != CLIENT_CONFIG_DROPIN.parent or parent.is_symlink():
        raise Refused("client unit directory changed before inverse")
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if ((info.st_dev, info.st_ino) != (journal["parent_dev"], journal["parent_ino"])
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o755):
            raise Refused("client unit directory generation changed before inverse")
        entries = set(os.listdir(fd))
        staged_leaf_inverse(fd, info.st_dev, entries, expected, journal["status"])
    finally:
        os.close(fd)
    run("systemctl", "daemon-reload")
    if CLIENT_DROPIN.exists() or CLIENT_DROPIN.is_symlink() or \
            CLIENT_CONFIG_DROPIN.exists() or CLIENT_CONFIG_DROPIN.is_symlink():
        raise Refused("client unit drop-in remained after inverse")
    from aegis_gateway_egress import parse_pid1_show
    loaded = parse_pid1_show(run("systemctl", "show", "aegis-client.service",
                                 "-p", "DropInPaths", "-p", "NeedDaemonReload", timeout_s=2),
                             ("DropInPaths", "NeedDaemonReload"))
    if loaded != {"DropInPaths": "", "NeedDaemonReload": "no"}:
        raise Refused("PID1 retained gateway client drop-ins after inverse")
    archive = CLIENT_STAGE.with_name(CLIENT_STAGE.name + ".failed." + secrets.token_hex(12))
    os.rename(CLIENT_STAGE, archive)


def stage_identity_writer(cfg, state=STATE):
    """Prepare an exact unit path without starting any network or listener.

    This helper is deliberately not called by `apply` until the entire
    config/sandbox/compensation transaction is qualified. Its protected
    journal precedes even a unit drop-in directory creation.
    """
    if cfg.get("config_path") != str(CONFIG_PATH):
        raise Refused("identity staging requires the fixed ADMIN configuration")
    if state.exists() or state.is_symlink() or table_exists():
        raise Refused("identity staging requires absent gateway state and policy")
    if IDENTITY_STAGE.exists() or IDENTITY_STAGE.is_symlink():
        raise Refused("identity staging journal already exists")
    if IDENTITY_DROPIN.exists() or IDENTITY_DROPIN.is_symlink():
        raise Refused("identity writer drop-in already exists")
    dedicated_client_baseline()
    sidecar = signed_sidecar()
    identity = sidecar["identity_dir"]
    custody = identity_directory_custody(identity)
    unit_sha = hashlib.sha256(read_root_file(IDENTITY_UNIT, 65536)).hexdigest()
    dropin = render_identity_write_dropin(identity)
    parent = IDENTITY_DROPIN.parent
    created = not parent.exists()
    if parent.is_symlink():
        raise Refused("identity writer unit directory is a symlink")
    if created:
        raise Refused("identity writer unit directory must be package-owned before apply")
    info = parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o755):
        raise Refused("identity writer unit directory is not empty and owned")
    reclaim_exact_write_temps(
        parent, frozenset({IDENTITY_DROPIN_TEMP}), owner=0,
        reason="identity writer unit directory is not empty and owned",
        refuse_foreign=True)
    temp_name = IDENTITY_DROPIN_TEMP
    journal = {"schema": "aegis_b14_identity_stage_v1", "status": "preparing",
               "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
               "identity_dir": identity, "identity_dev": custody[0],
               "identity_ino": custody[1], "identity_ctime_ns": custody[2],
               "identity_roster": custody[3], "parent_created": created,
               "parent_dev": info.st_dev, "parent_ino": info.st_ino,
               "temp_name": temp_name,
               "unit_sha256": unit_sha,
               "dropin_sha256": hashlib.sha256(dropin).hexdigest(),
               "sidecar_sha256": hashlib.sha256(read_root_file(SIGNED_GATEWAY_PATH, 4096)).hexdigest(),
               "config_sha256": hashlib.sha256(read_root_file(Path(cfg["config_path"]), 65536)).hexdigest()}
    write_state(IDENTITY_STAGE, journal)
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if ((info.st_dev, info.st_ino) != (journal["parent_dev"], journal["parent_ino"])
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o755):
            raise Refused("identity writer unit directory changed")
        leaf = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                       os.O_CLOEXEC, 0o600, dir_fd=fd)
        try:
            pending = memoryview(dropin)
            while pending:
                count = os.write(leaf, pending)
                if count <= 0:
                    raise Refused("identity writer drop-in short write")
                pending = pending[count:]
            os.fsync(leaf)
            os.link(temp_name, IDENTITY_DROPIN.name, src_dir_fd=fd, dst_dir_fd=fd,
                    follow_symlinks=False)
        finally:
            os.close(leaf)
            os.unlink(temp_name, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)
    if read_root_file(IDENTITY_DROPIN, 65536) != dropin:
        raise Refused("identity writer drop-in readback changed")
    run("systemctl", "daemon-reload")
    if (hashlib.sha256(read_root_file(CONFIG_PATH, 65536)).hexdigest()
            != journal["config_sha256"]
            or hashlib.sha256(read_root_file(SIGNED_GATEWAY_PATH, 4096)).hexdigest()
            != journal["sidecar_sha256"]
            or hashlib.sha256(read_root_file(IDENTITY_UNIT, 65536)).hexdigest()
            != journal["unit_sha256"]):
        raise Refused("identity writer source changed during stage")
    if identity_directory_custody(identity) != custody:
        raise Refused("identity writer directory replaced during stage")
    journal["status"] = "ready"
    write_state(IDENTITY_STAGE, journal)


def rollback_identity_writer_without_gateway():
    """Reverse only a stage never followed by a B-14 state or table."""
    if STATE.exists() or STATE.is_symlink() or table_exists():
        raise Refused("identity writer stage has gateway effects; typed close required")
    if CLIENT_STAGE.exists() or CLIENT_STAGE.is_symlink():
        raise Refused("client unit stage must be reversed before identity stage")
    journal = json.loads(read_root_file(IDENTITY_STAGE, 65536))
    if (type(journal) is not dict or set(journal) != {
            "schema", "status", "boot_id", "identity_dir", "identity_dev",
            "identity_ino", "identity_ctime_ns", "identity_roster",
            "parent_created", "unit_sha256", "dropin_sha256",
            "sidecar_sha256", "config_sha256", "parent_dev", "parent_ino",
            "temp_name"}
            or journal["schema"] != "aegis_b14_identity_stage_v1"
            or journal["status"] not in ("preparing", "ready")
            or journal["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            or type(journal["parent_created"]) is not bool
            or journal["parent_created"] is not False
            or type(journal["parent_dev"]) is not int
            or type(journal["parent_ino"]) is not int
            or journal.get("temp_name") != IDENTITY_DROPIN_TEMP
            or not all(type(journal[key]) is str and re.fullmatch(r"[0-9a-f]{64}", journal[key])
                       for key in ("unit_sha256", "dropin_sha256", "sidecar_sha256", "config_sha256"))):
        raise Refused("identity writer stage journal is not owned in this boot")
    sidecar_raw = read_root_file(SIGNED_GATEWAY_PATH, 4096)
    cfg_raw = read_root_file(CONFIG_PATH, 65536)
    if (hashlib.sha256(sidecar_raw).hexdigest() != journal["sidecar_sha256"]
            or hashlib.sha256(cfg_raw).hexdigest() != journal["config_sha256"]
            or signed_sidecar()["identity_dir"] != journal["identity_dir"]):
        raise Refused("identity writer source changed before inverse")
    custody = identity_directory_custody(journal["identity_dir"])
    if (list(custody[:3]) != [journal["identity_dev"], journal["identity_ino"],
                            journal["identity_ctime_ns"]]
            or custody[3] != journal["identity_roster"]):
        raise Refused("identity writer directory changed before inverse")
    dedicated_client_baseline()
    for unit in ("aegis-auto-gateway-identity.service",
                 "aegis-auto-gateway-identity.timer",
                 "aegis-auto-gateway-authority.service",
                 "aegis-auto-gateway-sockets.service"):
        if run("systemctl", "show", unit, "-pActiveState", "--value").strip() != "inactive":
            raise Refused("gateway actor must stop before identity stage inverse")
    unit_raw = read_root_file(IDENTITY_UNIT, 65536)
    if hashlib.sha256(unit_raw).hexdigest() != journal["unit_sha256"]:
        raise Refused("identity writer unit changed before inverse")
    parent = IDENTITY_DROPIN.parent
    if parent.exists() or parent.is_symlink():
        if parent.is_symlink():
            raise Refused("identity writer unit directory changed before inverse")
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if ((info.st_dev, info.st_ino) != (journal["parent_dev"], journal["parent_ino"])
                    or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o755):
                raise Refused("identity writer unit directory changed before inverse")
            entries = set(os.listdir(fd))
            payload = render_identity_write_dropin(journal["identity_dir"])
            if hashlib.sha256(payload).hexdigest() != journal["dropin_sha256"]:
                raise Refused("identity writer drop-in source changed before inverse")
            staged_leaf_inverse(fd, info.st_dev, entries,
                                ((IDENTITY_DROPIN, payload, journal["temp_name"]),),
                                journal["status"])
        finally:
            os.close(fd)
    run("systemctl", "daemon-reload")
    if IDENTITY_DROPIN.exists() or IDENTITY_DROPIN.is_symlink():
        raise Refused("identity writer drop-in remained after inverse")
    from aegis_gateway_egress import parse_pid1_show
    loaded = parse_pid1_show(run("systemctl", "show", "aegis-auto-gateway-identity.service",
                                 "-p", "DropInPaths", "-p", "NeedDaemonReload", timeout_s=2),
                             ("DropInPaths", "NeedDaemonReload"))
    if loaded != {"DropInPaths": "", "NeedDaemonReload": "no"}:
        raise Refused("PID1 retained identity writer drop-in after inverse")
    if journal.get("parent_created") and IDENTITY_DROPIN.parent.is_dir():
        IDENTITY_DROPIN.parent.rmdir()
    archive = IDENTITY_STAGE.with_name(IDENTITY_STAGE.name + ".failed." + secrets.token_hex(12))
    os.rename(IDENTITY_STAGE, archive)


def admit_signed_gateway(cfg, *, render_parent=None):
    """Bind ADMIN scope to an enrolled, issuer-pinned v5 public profile."""
    sidecar = signed_sidecar()
    bundle = sidecar["bundle_dir"]
    identity = sidecar["identity_dir"]
    inspection = json.loads(run(str(CLIENT_EXE), "device", "bundle-inspect",
                                "--bundle-dir", bundle, "--json", timeout_s=10))
    capability = inspection.get("gateway_capability")
    if (inspection.get("schema") != "aegis_device_bundle_v5"
            or inspection.get("product_mode") != "gateway-lan"
            or inspection.get("udp") is not True
            or inspection.get("profile_sha256") != sidecar["profile_sha256"]
            or type(capability) is not dict
            or capability.get("scope_sha256") != scope_sha256(cfg)
            or capability.get("listen_port") != cfg["listen_port"]
            or capability.get("ip_families") != ["ipv4"]):
        raise Refused("issuer-pinned gateway capability differs from ADMIN scope")
    ready = json.loads(run(str(CLIENT_EXE), "device", "bundle-ready",
                           "--bundle-dir", bundle, "--identity-dir", identity,
                           "--device-id", sidecar["device_id"], timeout_s=10))
    if (ready.get("schema") != "aegis_device_bundle_ready_v1"
            or ready.get("device_id") != sidecar["device_id"]
            or ready.get("profile_sha256") != sidecar["profile_sha256"]
            or ready.get("local_only") is not True):
        raise Refused("gateway identity is not ready for the exact signed profile")
    client_config = Path(cfg["client_config"])
    # ProtectSystem=full keeps /etc read-only in every gateway unit, and a
    # 1777 /tmp (shared or PrivateTmp) fails read_root_file's root-owned,
    # non-group/other-writable ancestry. /run is root 0755 and writable in
    # every caller (root shell or a ProtectSystem=full unit).
    with tempfile.TemporaryDirectory(prefix=".gateway-render-",
                                     dir=render_parent or RENDER_SCRATCH) as staged:
        rendered = Path(staged) / "aegis.toml"
        run(str(CLIENT_EXE), "device", "bundle-render",
            "--bundle-dir", bundle, "--identity-dir", identity,
            "--config-dir", str(client_config.parent), "--output", str(rendered),
            timeout_s=10)
        if read_root_file(rendered, 1 << 20) != read_root_file(client_config, 1 << 20):
            raise Refused("gateway client configuration differs from enrolled source render")


def generation(name, seen=(), require_up=True):
    """Bind same-boot kernel identity of every LAN bridge/member node.

    Stable physical/virtual ancestry is intentionally revalidated separately
    across boots. A same-name, same-MAC veth replacement in this boot must
    still terminate the active grant, so member ifindex/inode cannot be
    omitted from the live generation.
    """
    if not IFACE.fullmatch(name) or name in seen or len(seen) >= 8:
        raise Refused("LAN member generation ancestry is ambiguous")
    links = _links_for(name, detailed=False)
    if len(links) != 1 or links[0].get("ifname") != name:
        raise Refused("LAN interface absent or renamed")
    link = links[0]
    flags = link.get("flags")
    state = link.get("operstate")
    if (type(flags) is not list or any(type(flag) is not str for flag in flags)
            or type(state) is not str):
        raise Refused("LAN interface operational state unavailable")
    if require_up and "UP" not in flags:
        raise Refused("LAN interface is down")
    sysfs = SYS_CLASS_NET / name
    children = set()
    for entry in sysfs.iterdir():
        if entry.name.startswith("lower_"):
            child = entry.name.removeprefix("lower_")
            if not IFACE.fullmatch(child):
                raise Refused("LAN lower member name is malformed")
            children.add(child)
    bridge = sysfs / "brif"
    if bridge.exists() or bridge.is_symlink():
        if bridge.is_symlink() or not bridge.is_dir():
            raise Refused("LAN bridge member directory is aliased")
        for entry in bridge.iterdir():
            if not IFACE.fullmatch(entry.name):
                raise Refused("LAN bridge member name is malformed")
            children.add(entry.name)
    if len(children) > 16:
        raise Refused("LAN member generation is too broad")
    members = {child: generation(child, seen + (name,), False)
               for child in sorted(children)}
    return {"ifindex": link["ifindex"], "address": link.get("address", ""),
            "link_type": link.get("link_type", ""), "link_index": link.get("link_index", 0),
            "flags": sorted(flags), "operstate": state,
            "sysfs_inode": sysfs.stat().st_ino,
            "members": members}


def admit_live_lan_snapshot(cfg):
    """Recheck source, addresses and link state before each lease renewal."""
    for item in cfg["lan"]:
        if generation(item["interface"]) != cfg["generations"][item["interface"]]:
            raise Refused("LAN interface generation or operational state changed")
    source_owned_lan_anchors(cfg)
    admit_bridge_port_scopes(cfg)
    admit_lan_interfaces(cfg)


def stable_lan_topology(name, seen=()):
    """Capture source-approved LAN topology without boot-local ifindex/inode.

    The root-owned apply state and signed scope commit this complete snapshot.
    A virtual node has a kernel virtual/net path, link kind, address scope and
    recursive ports; a physical node also records its canonical device path.
    Neither an interface name alone nor a newly appearing virtual node is an
    authority to rebind a prior boot's grant.
    """
    if not IFACE.fullmatch(name) or name == "lo" or name in seen or len(seen) >= 8:
        raise Refused("gateway LAN physical ancestry is ambiguous")
    sysfs = SYS_CLASS_NET / name
    resolved = sysfs.resolve(strict=True)
    if (not resolved.is_relative_to(SYS_DEVICES) or
            resolved.name != name or sysfs.is_dir() is False):
        raise Refused("gateway LAN sysfs ancestry changed")
    links = _links_for(name, detailed=True)
    addresses = _addrs_for(name)
    if (type(links) is not list or len(links) != 1 or links[0].get("ifname") != name
            or type(addresses) is not list or len(addresses) != 1 or
            addresses[0].get("ifname") != name):
        raise Refused("gateway LAN stable topology readback changed")
    link = links[0]
    info = link.get("linkinfo", {})
    if (type(info) is not dict or type(info.get("info_kind", "")) is not str
            or type(link.get("link_type", "")) is not str):
        raise Refused("gateway LAN kind is malformed")
    mac = link.get("address", "")
    # Linux permits private IPv4 on interfaces without an Ethernet MAC (for
    # example tun), and on link types with longer hardware addresses. Record
    # the exact bounded address instead of silently narrowing apply to ether.
    if (type(mac) is not str or len(mac) > 95 or
            (mac and not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){0,31}", mac))):
        raise Refused("gateway LAN hardware address is malformed")
    addr_rows = addresses[0].get("addr_info", [])
    if type(addr_rows) is not list or len(addr_rows) > 64:
        raise Refused("gateway LAN address roster is malformed")
    scoped = []
    for entry in addr_rows:
        if (type(entry) is not dict or entry.get("family") not in ("inet", "inet6")
                or type(entry.get("local")) is not str or
                type(entry.get("prefixlen")) is not int or
                type(entry.get("scope")) is not str):
            raise Refused("gateway LAN address scope is malformed")
        address = ipaddress.ip_address(entry["local"])
        if (address.version == 4) != (entry["family"] == "inet") or not (
                0 <= entry["prefixlen"] <= address.max_prefixlen):
            raise Refused("gateway LAN address family changed")
        # State is durable JSON. Keep the live snapshot in the same typed
        # shape after readback; tuple/list equality would reject every LAN
        # with a real address on the next boot.
        scoped.append([entry["family"], str(address), entry["prefixlen"], entry["scope"]])
    device = sysfs / "device"
    physical = ""
    virtual = resolved.is_relative_to(SYS_DEVICES / "virtual")
    if virtual and resolved != SYS_DEVICES / "virtual" / "net" / name:
        raise Refused("gateway LAN virtual creator path changed")
    if device.exists() or device.is_symlink():
        physical_path = device.resolve(strict=True)
        if (not physical_path.is_relative_to(SYS_DEVICES) or
                physical_path.is_relative_to(SYS_DEVICES / "virtual")):
            raise Refused("gateway LAN device is not a stable physical anchor")
        physical = str(physical_path)
    if virtual and physical:
        raise Refused("gateway LAN virtual and physical ancestry conflict")
    children = set()
    for entry in sysfs.iterdir():
        if entry.name.startswith("lower_"):
            child = entry.name.removeprefix("lower_")
            if not IFACE.fullmatch(child):
                raise Refused("gateway LAN lower link name is malformed")
            children.add(child)
    bridge = sysfs / "brif"
    if bridge.exists() or bridge.is_symlink():
        if bridge.is_symlink() or not bridge.is_dir():
            raise Refused("gateway LAN bridge ancestry is aliased")
        for entry in bridge.iterdir():
            if not IFACE.fullmatch(entry.name):
                raise Refused("gateway LAN bridge member name is malformed")
            children.add(entry.name)
    if len(children) > 16:
        raise Refused("gateway LAN ancestry is too broad")
    members = {child: stable_lan_topology(child, seen + (name,)) for child in sorted(children)}
    leaves = sorted({physical} - {""} | {
        leaf for row in members.values() for leaf in row["physical_leaves"]})
    return {"name": name, "mac": mac, "link_type": link.get("link_type", ""),
            "kind": info.get("info_kind", ""), "sysfs_path": str(resolved),
            "origin": "virtual" if virtual else "physical",
            "addresses": sorted(scoped), "members": members,
            "physical_leaves": leaves}


def source_owned_lan_anchors(cfg):
    """Reprove every accepted LAN node against the root-owned apply snapshot."""
    anchors = cfg.get("physical_anchors")
    names = {item["interface"] for item in cfg["lan"]}
    if type(anchors) is not dict or set(anchors) != names:
        raise Refused("gateway LAN source topology roster changed")
    for name in names:
        saved = anchors[name]
        if (type(saved) is not dict or saved.get("name") != name or
                saved.get("origin") not in ("physical", "virtual") or
                type(saved.get("physical_leaves")) is not list or
                (saved["origin"] == "virtual" and
                 saved.get("sysfs_path") != str(SYS_DEVICES / "virtual" / "net" / name)) or
                saved != stable_lan_topology(name)):
            raise Refused("gateway LAN source topology changed")


def admit_lan_interfaces(cfg):
    """Refuse an uplink or host-public address before the first nft mutation."""
    defaults = _default_routes()
    if not isinstance(defaults, list) or not defaults:
        raise Refused("default uplink route is unavailable")
    uplinks = {route.get("dev") for route in defaults}
    for item in cfg["lan"]:
        name = item["interface"]
        if name in uplinks:
            raise Refused("LAN allowlist contains a default uplink")
        addresses = _addrs4_for(name)
        if len(addresses) != 1:
            raise Refused("LAN interface address readback unavailable")
        private_count = 0
        for address in addresses[0].get("addr_info", []):
            if address.get("family") != "inet":
                continue
            value = ipaddress.ip_address(address["local"])
            if not any(value in private for private in LAN_NETWORKS):
                raise Refused("LAN interface has a non-private IPv4 address")
            private_count += 1
        if private_count == 0:
            raise Refused("LAN interface needs a private IPv4 address")


def admit_dedicated_host(*, client_baseline=True, allow_emergency=False):
    """Refuse coexistence with any installed AUTO capture generation.

    This is deliberately stronger than checking whether a unit is currently
    active. A stopped or interrupted AUTO transaction still owns protection,
    and a gateway transaction must never replace or clean up that protection.
    The dedicated gateway can only add its own policy to a clean host.
    """
    for root in AUTO_ROOTS:
        if root.is_symlink():
            raise Refused("AUTO state ancestry is untrusted")
        try:
            if any(root.iterdir()):
                raise Refused("AUTO state or retained generation requires its own recovery")
        except FileNotFoundError:
            pass
        except NotADirectoryError as error:
            raise Refused("AUTO state path is malformed") from error
    for marker in AUTO_MARKERS:
        if marker.exists() or marker.is_symlink():
            raise Refused("existing AUTO protection cannot be replaced by gateway")
    for unit in ("aegis-auto-config.service", "aegis-auto-guardian.service",
                 "aegis-auto-guardian-watchdog.service",
                 "aegis-auto-capture-topology.service"):
        state = run("systemctl", "show", unit, "-pActiveState", "--value").strip()
        if state != "inactive":
            raise Refused("AUTO actor is active or its PID1 state is unknown")
    tables = _nft_list_tables()
    if not isinstance(tables, dict) or not isinstance(tables.get("nftables"), list):
        raise Refused("nft table inventory unavailable")
    for row in tables["nftables"]:
        if not isinstance(row, dict):
            raise Refused("nft table inventory malformed")
        table = row.get("table")
        if table is not None:
            if not isinstance(table, dict) or not isinstance(table.get("name"), str):
                raise Refused("nft table inventory malformed")
            # Only the owned pair, and -- for an existing owner's recovery,
            # close or opt-out transaction -- its own emergency deny. A first
            # apply and the boot failsafe still refuse.
            owned = (TABLE, PORT_TABLE) + ((EMERGENCY,) if allow_emergency else ())
            if table["name"].startswith("aegis_") and table["name"] not in owned:
                raise Refused("existing capture or egress guard conflicts with dedicated gateway")
    # The inactive-client baseline is an admission fact (first apply, enroll).
    # The gateway's own data client legitimately runs during every later
    # serve/close/opt-out transaction; AUTO roots, markers, actors and foreign
    # aegis_* tables are still refused on every transaction.
    if client_baseline:
        dedicated_client_baseline()


def dedicated_client_baseline():
    """A live local/FullTun client may protect traffic even without AUTO state.

    Dedicated gateway admission never stops such a client or inherits an
    unknown queued PID1 start. A future explicit gateway upgrade uses its own
    typed close/recovery path rather than this first-apply baseline.
    """
    from aegis_gateway_egress import parse_pid1_show
    raw = run("systemctl", "show", "aegis-client.service", "-p", "LoadState",
              "-p", "ActiveState", "-p", "SubState", "-p", "MainPID",
              "-p", "Job", "-p", "UnitFileState", timeout_s=2)
    unit = parse_pid1_show(raw, ("LoadState", "ActiveState", "SubState",
                                 "MainPID", "Job", "UnitFileState"))
    if (unit["LoadState"] != "loaded" or unit["ActiveState"] != "inactive"
            or unit["SubState"] != "dead" or unit["MainPID"] != "0"
            or unit["Job"] not in ("", "0")
            or unit["UnitFileState"] not in ("enabled", "disabled")):
        raise Refused("dedicated gateway requires an inactive, unqueued client baseline")
    return unit


def source_inputs(cfg):
    signed = signed_sidecar()
    bundle = Path(signed["bundle_dir"])
    identity = Path(signed["identity_dir"])
    base = ((SIGNED_GATEWAY_PATH, 4096),
              (bundle / "bundle.json", 65536),
              (bundle / "outer-ca.pem", 1 << 20),
              (bundle / "inner-ca.pem", 1 << 20),
              (bundle / "device-ca.pem", 1 << 20),
              (identity / "bundle-profile.sha256", 128),
              (Path(cfg["config_path"]), 65536),
              (Path(cfg["client_config"]), 1 << 20),
              (CONTROLLER_SOURCE, 1 << 20),
              (CONTROLLER_SOURCE.with_name("aegis_gateway_enroll.py"), 1 << 20),
              (CONTROLLER_SOURCE.with_name("aegis_gateway_policy_verify.py"), 1 << 20),
              (CONTROLLER_SOURCE.with_name("aegis_gateway_egress.py"), 1 << 20),
              (CONTROLLER_SOURCE.with_name("aegis_gateway_socket_broker.py"), 1 << 20),
              (AUTHORITY_UNIT, 65536),
              (APPLY_UNIT, 65536),
              (OPTOUT_UNIT, 65536),
              (RECOVER_UNIT, 65536),
              (BOOT_RECOVER_UNIT, 65536),
              (BROKER_UNIT, 65536),
              (BOOT_FENCE_UNIT, 65536),
              (IDENTITY_UNIT, 65536), (IDENTITY_UNIT.with_suffix('.timer'), 65536),
              (SLICE_UNIT, 65536),
              (CLIENT_UNIT, 65536),
              (CLIENT_DROPIN_SOURCE, 65536),
              (CLIENT_SANDBOX, 1 << 20),
              (SYSUSERS_SOURCE, 4096),
              (CONTROLLER_SOURCE.with_name("aegis_toml_loader.py"), 65536),
              *((CONTROLLER_SOURCE.with_name("aegis_gateway_tomli") / name, 65536)
                for name in aegis_toml_loader.FILES),
              (CLIENT_EXE, 128 << 20))
    dynamic = tuple((path, 65536) for path in (IDENTITY_DROPIN, CLIENT_DROPIN,
                                               CLIENT_CONFIG_DROPIN)
                    if path.exists() or path.is_symlink())
    return base + dynamic


def source_hashes(cfg):
    inputs = source_inputs(cfg)
    return {str(path): hashlib.sha256(read_root_file(path, limit)).hexdigest()
            for path, limit in inputs}


_SOURCE_STAMPS = None


def source_stamps(cfg):
    stamps = {}
    for path, _ in source_inputs(cfg):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or
                info.st_mode & 0o022):
            raise Refused("gateway source metadata changed")
        stamps[str(path)] = (info.st_dev, info.st_ino, info.st_size,
                             info.st_mtime_ns, info.st_ctime_ns)
    return stamps


def live_source_hashes(cfg):
    """Hash once per authority process, then refuse any changed source inode.

    Full ELF hashing on each 200 ms ACK heartbeat would itself exhaust the
    500 ms kernel lease under load. ctime/inode/size/mtime and exact path set
    are checked each cycle; the B-02 monitor independently rehashes on review.
    """
    global _SOURCE_STAMPS
    current = source_stamps(cfg)
    if _SOURCE_STAMPS is None:
        actual = source_hashes(cfg)
        if source_stamps(cfg) != current:
            raise Refused("gateway source changed during initial pin")
        _SOURCE_STAMPS = (actual, current)
    else:
        if current != _SOURCE_STAMPS[1]:
            raise Refused("gateway source metadata changed after admission")
    return _SOURCE_STAMPS[0]


def closed_rules(cfg):
    lines = [f"add table inet {TABLE}",
             f"add set inet {TABLE} live_ifindex {{ type iface_index; flags timeout; timeout 500ms; }}",
             # TPROXY and ct mark require conntrack's earlier -200 hook.
             f"add chain inet {TABLE} ingress {{ type filter hook prerouting priority mangle; policy accept; }}",
             f"add chain inet {TABLE} forward {{ type filter hook forward priority -310; policy accept; }}",
             f"add chain inet {TABLE} reply {{ type filter hook output priority mangle; policy accept; }}",
             f"add chain inet {TABLE} listener {{ type filter hook input priority -310; policy accept; }}",
             f"add rule inet {TABLE} listener tcp dport {cfg['listen_port']} meta mark != 0xb14 drop",
             f"add rule inet {TABLE} listener udp dport {cfg['listen_port']} meta mark != 0xb14 drop"]
    for item in cfg["lan"]:
        name = item["interface"]
        scopes = ", ".join(item["client_cidrs"])
        # Local management stays reachable. DNS is denied even when the host
        # has a local resolver; IPv6 is not a declared carried family.
        # All routed traffic is denied in the independent forward hook.
        lines.extend((f'add rule inet {TABLE} reply oifname "{name}" oif @live_ifindex ip daddr {{ {scopes} }} ct original ip saddr {{ {scopes} }} ct mark 0xb14 return',
                      f'add rule inet {TABLE} ingress iifname "{name}" meta nfproto ipv6 drop',
                      f'add rule inet {TABLE} ingress iifname "{name}" ip saddr 127.0.0.0/8 drop',
                      f'add rule inet {TABLE} ingress iifname "{name}" ip daddr 127.0.0.0/8 drop',
                      f'add rule inet {TABLE} ingress iifname "{name}" udp dport 53 drop',
                      f'add rule inet {TABLE} ingress iifname "{name}" tcp dport 53 drop',
                      f'add rule inet {TABLE} ingress iifname "{name}" fib daddr type local return',
                      f'add rule inet {TABLE} ingress iifname "{name}" fib daddr type broadcast return',
                      f'add rule inet {TABLE} ingress iifname "{name}" drop',
                      f'add rule inet {TABLE} forward iifname "{name}" drop'))
    lines.append(f"add rule inet {TABLE} reply ct mark 0xb14 drop")
    return ("\n".join(lines) + "\n" + closed_output_rules(cfg, egress_pins(cfg))
            + port_guard_closed_rules(cfg))


def bridged_lan(cfg):
    anchors = cfg.get("physical_anchors")
    if type(anchors) is not dict or set(anchors) != {
            item["interface"] for item in cfg["lan"]}:
        raise Refused("gateway bridge guard lacks exact LAN anchors")
    names = []
    for item in cfg["lan"]:
        name = item["interface"]
        if anchors[name].get("kind") == "bridge":
            names.append(name)
    return names


def admit_bridge_port_scopes(cfg):
    """Bind each signed port scope to a saved member and same-boot generation."""
    bridges = set(bridged_lan(cfg))
    for item in cfg["lan"]:
        name = item["interface"]
        scopes = item.get("port_scopes", [])
        if name not in bridges:
            if scopes:
                raise Refused("nonbridge LAN cannot claim bridge port authority")
            continue
        if cfg.get("schema") != 2 or type(scopes) is not list or not scopes:
            raise Refused("bridge LAN requires versioned explicit client ports")
        members = cfg["generations"][name]["members"]
        anchored = cfg["physical_anchors"][name]["members"]
        if (type(members) is not dict or type(anchored) is not dict or
                len(members) > 16 or set(members) != set(anchored) or
                any(scope["port"] not in members for scope in scopes)):
            raise Refused("gateway approved bridge member generation changed")


def port_guard_closed_rules(cfg):
    """Bridge input sees the physical port before inet sees its bridge name."""
    lines = [f"add table bridge {PORT_TABLE}",
             f"add chain bridge {PORT_TABLE} ingress "
             "{ type filter hook input priority -320; policy accept; }"]
    return "\n".join(lines) + "\n"


def port_guard_admitted_rules(cfg):
    if cfg.get("schema") != 2:
        raise Refused("legacy gateway scope cannot activate without explicit port binding")
    admit_bridge_port_scopes(cfg)
    lines = [f"flush chain bridge {PORT_TABLE} ingress"]
    bridges = set(bridged_lan(cfg))
    for item in cfg["lan"]:
        name = item["interface"]
        if name not in bridges:
            continue
        members = cfg["generations"][name]["members"]
        for scope in sorted(item["port_scopes"], key=lambda row: row["port"]):
            index = members[scope["port"]]["ifindex"]
            if type(index) is not int or index <= 0:
                raise Refused("gateway bridge member index is malformed")
            before = (f'add rule bridge {PORT_TABLE} ingress '
                      f'meta ibrname "{name}" meta iif {index}')
            macs = scope["source_macs"] or [None]
            for mac in macs:
                mac_match = f" ether saddr {mac}" if mac else ""
                lines.append(before + mac_match + " ether type arp counter accept")
                for cidr in scope["client_cidrs"]:
                    lines.append(before + mac_match +
                                 f" ip saddr {cidr} counter accept")
        lines.append(f'add rule bridge {PORT_TABLE} ingress '
                     f'meta ibrname "{name}" counter drop')
    return "\n".join(lines) + "\n"


def port_guard_closed_update(cfg):
    return f"flush chain bridge {PORT_TABLE} ingress\n"


def egress_pins(cfg):
    """Re-derive H2-only destinations from the source-pinned signed profile."""
    sidecar = signed_sidecar()
    bundle = Path(sidecar["bundle_dir"]) / "bundle.json"
    profile = json.loads(read_root_file(bundle, 65536))
    try:
        return profile_pins(profile)
    except ValueError as error:
        raise Refused("signed gateway egress pin inventory invalid") from error


def admitted_rules(cfg):
    """Render the future live-guardian admission transaction.

This is not invoked by the CLI until a source-owned runtime guardian can
    provide and continuously retain a tunnel/ACK/grant capability. The
    FORWARD rule remains drop, so a failed TPROXY socket lookup cannot fall
    through to direct egress.
    """
    lines = [f"flush chain inet {TABLE} ingress"]
    for item in cfg["lan"]:
        name = item["interface"]
        gen = cfg["generations"][name]
        ifindex = gen["ifindex"]
        scopes = ", ".join(item["client_cidrs"])
        match = f'iifname "{name}" iif {ifindex}'
        live = match + " iif @live_ifindex"
        lines += [f"add rule inet {TABLE} ingress {match} meta nfproto ipv6 drop",
                  f"add rule inet {TABLE} ingress {match} ip saddr 127.0.0.0/8 drop",
                  f"add rule inet {TABLE} ingress {match} ip daddr 127.0.0.0/8 drop",
                  f"add rule inet {TABLE} ingress {match} udp dport 53 ip saddr != {{ {scopes} }} drop",
                  f"add rule inet {TABLE} ingress {match} tcp dport 53 ip saddr != {{ {scopes} }} drop",
                  f"add rule inet {TABLE} ingress {match} fib saddr . iif oif missing drop",
                  f"add rule inet {TABLE} ingress {live} udp dport 53 ct mark set 0xb14 tproxy to :{cfg['listen_port']} meta mark set 0xb14 accept",
                  f"add rule inet {TABLE} ingress {live} tcp dport 53 ct mark set 0xb14 tproxy to :{cfg['listen_port']} meta mark set 0xb14 accept",
                  f"add rule inet {TABLE} ingress {match} udp dport 53 drop",
                  f"add rule inet {TABLE} ingress {match} tcp dport 53 drop",
                  f"add rule inet {TABLE} ingress {match} fib daddr type local return",
                  f"add rule inet {TABLE} ingress {match} fib daddr type broadcast return",
                  f"add rule inet {TABLE} ingress {match} ip saddr != {{ {scopes} }} drop",
                  f"add rule inet {TABLE} ingress {live} meta l4proto tcp ct mark set 0xb14 tproxy to :{cfg['listen_port']} meta mark set 0xb14 accept",
                  f"add rule inet {TABLE} ingress {live} meta l4proto udp ct mark set 0xb14 tproxy to :{cfg['listen_port']} meta mark set 0xb14 accept",
                  f"add rule inet {TABLE} ingress {match} drop",
                  # An interface replacement with the same name but a new
                  # index is still denied even before the guardian observes it.
                  f'add rule inet {TABLE} ingress iifname "{name}" drop']
    return "\n".join(lines) + "\n" + port_guard_admitted_rules(cfg)


def renew_lease(cfg, lease_ms, first=False):
    """Kernel timeout is the final fail-closed authority on helper death."""
    lines = []
    for item in cfg["lan"]:
        ifindex = cfg["generations"][item["interface"]]["ifindex"]
        if not first:
            lines.append(f"delete element inet {TABLE} live_ifindex {{ {ifindex} }}")
        lines.append(f"add element inet {TABLE} live_ifindex {{ {ifindex} timeout {lease_ms}ms }}")
    return "\n".join(lines) + "\n"


def checked_ack_deadline(request):
    """Bound a kernel lease by the issuer's absolute same-boot deadline."""
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if request.get("boot_id") != boot or len(boot) != 36:
        raise Refused("gateway ACK boot identity changed")
    deadline = request.get("deadline_monotonic_ns")
    if type(deadline) is not int or deadline < 0 or deadline > (1 << 64) - 1:
        raise Refused("gateway ACK deadline malformed")
    now = time.monotonic_ns()
    remaining = deadline - now
    if remaining < 1_000_000_000 or remaining > 24 * 60 * 60 * 1_000_000_000:
        raise Refused("gateway ACK deadline expired, near, or unbounded")
    # Round down; nft never receives a lease extending beyond the ACK.
    return min(500, remaining // 1_000_000)


def closed_update(cfg):
    """Atomically replace an admitted ingress chain with its closed form."""
    lines = [f"flush set inet {TABLE} live_ifindex",
             f"flush chain inet {TABLE} ingress"]
    for item in cfg["lan"]:
        name = item["interface"]
        lines += [f'add rule inet {TABLE} ingress iifname "{name}" meta nfproto ipv6 drop',
                  f'add rule inet {TABLE} ingress iifname "{name}" ip saddr 127.0.0.0/8 drop',
                  f'add rule inet {TABLE} ingress iifname "{name}" ip daddr 127.0.0.0/8 drop',
                  f'add rule inet {TABLE} ingress iifname "{name}" udp dport 53 drop',
                  f'add rule inet {TABLE} ingress iifname "{name}" tcp dport 53 drop',
                  f'add rule inet {TABLE} ingress iifname "{name}" fib daddr type local return',
                  f'add rule inet {TABLE} ingress iifname "{name}" fib daddr type broadcast return',
                  f'add rule inet {TABLE} ingress iifname "{name}" drop']
    return "\n".join(lines) + "\n" + port_guard_closed_update(cfg)


def read_sysctl(path):
    if path.is_symlink():
        raise Refused("gateway sysctl path is a symlink")
    return path.read_text().strip()


def sysctl_paths(cfg):
    keys = []
    for item in cfg["lan"]:
        keys += [f'{item["interface"]}.route_localnet', f'{item["interface"]}.rp_filter']
    return {key: Path("/proc/sys/net/ipv4/conf") / key.replace(".", "/") for key in keys}


def route_readback():
    current = _snapshot()
    if current is not None:
        return current.rules, current.routes
    rules = run("ip", "-4", "rule", "show")
    p = subprocess.run(("ip", "-4", "route", "show", "table", ROUTE_TABLE),
                       text=True, capture_output=True, timeout=15, check=False)
    if p.returncode and "FIB table does not exist" not in p.stderr:
        raise Refused("cannot inspect gateway route table")
    return rules, p.stdout


def owned_route_rule(rules):
    """Classify only our exact policy rule, in iproute2's decimal/hex spelling."""
    if type(rules) is not str:
        raise Refused("gateway rule readback unavailable")
    priority = re.compile(r"^\s*" + re.escape(RULE_PRIORITY) + r":")
    mark = re.compile(r"\bfwmark\s+(?:0xb14|2836)(?:/0xffffffff)?\b")
    related = [re.sub(r"\s+", " ", line.strip()) for line in rules.splitlines()
               if priority.search(line) or mark.search(line)]
    if not related:
        return False
    exact = re.fullmatch(
        re.escape(RULE_PRIORITY) + r": from all fwmark "
        r"(?:0xb14|2836)(?:/0xffffffff)? lookup " + re.escape(ROUTE_TABLE),
        related[0])
    if len(related) != 1 or exact is None:
        raise Refused("gateway marked route rule differs from source")
    return True


def prepare_route(cfg, state):
    rules, routes = route_readback()
    if not 0 < int(RULE_PRIORITY) < 32766:
        raise Refused("gateway marked local route would run after main")
    if owned_route_rule(rules) or routes.strip():
        raise Refused("gateway mark, rule priority or route table already in use")
    paths = sysctl_paths(cfg)
    baseline = {key: read_sysctl(path) for key, path in paths.items()}
    if any(value not in ("0", "1", "2") for value in baseline.values()):
        raise Refused("unexpected forwarding sysctl baseline")
    cfg["sysctl_baseline"] = baseline
    cfg["status"] = "preparing_active"
    write_state(state, cfg)
    for key, path in paths.items():
        target = "2" if key.endswith("rp_filter") else "1"
        path.write_text(target + "\n")
        if path.read_text().strip() != target:
            raise Refused("gateway sysctl readback failed")
    run("ip", "-4", "route", "add", "local", "default", "dev", "lo", "table", ROUTE_TABLE)
    run("ip", "-4", "rule", "add", "fwmark", MARK, "lookup", ROUTE_TABLE,
        "priority", RULE_PRIORITY)


def restore_route(cfg):
    # The nft boundary is already closed before this function is called.
    rules, routes = route_readback()
    if owned_route_rule(rules):
        run("ip", "-4", "rule", "del", "fwmark", MARK, "lookup", ROUTE_TABLE,
            "priority", RULE_PRIORITY)
    if "local default dev lo" in routes:
        run("ip", "-4", "route", "del", "local", "default", "dev", "lo", "table", ROUTE_TABLE)
    baseline = cfg.get("sysctl_baseline", {})
    paths = sysctl_paths(cfg)
    if set(baseline) != set(paths):
        raise Refused("gateway sysctl rollback journal incomplete")
    for key, path in paths.items():
        target = "2" if key.endswith("rp_filter") else "1"
        current = read_sysctl(path)
        if current == target:
            path.write_text(baseline[key] + "\n")
        elif current != baseline[key]:
            raise Refused("foreign sysctl change; closed gateway retained for manual recovery")
    del cfg["sysctl_baseline"]


def write_state(path, value):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".gateway-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(value, fh, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


class TransactionBusy(Refused):
    """Another gateway transaction holds, or is still inside, the state lock."""


def retire_stale_transaction(journal):
    if not (journal.exists() or journal.is_symlink()):
        return
    # The journal carries every pinned source digest; it is written by this
    # module and bounded like the other gateway journals.
    old = json.loads(read_root_file(journal, 65536))
    if (type(old) is not dict or old.get("schema") != "aegis_b14_transaction_v1"
            or type(old.get("pid")) is not int or old["pid"] <= 1
            or type(old.get("start")) is not int or old["start"] <= 0):
        raise Refused("unknown gateway transaction journal")
    if old.get("boot_id") == Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        try:
            raw = Path(f'/proc/{old["pid"]}/stat').read_text()
            if int(raw[raw.rfind(")") + 2:].split()[19]) == old["start"]:
                raise TransactionBusy("prior gateway transaction process remains live")
        except (FileNotFoundError, ProcessLookupError):
            pass
    archive = journal.with_name(journal.name + ".failed." + secrets.token_hex(12))
    if archive.exists():
        raise Refused("gateway failed journal archive collision")
    os.rename(journal, archive)


@contextlib.contextmanager
def authority_transaction(state, *, config_path=None):
    """Serialize a short gateway mutation after the B-02 assessment sidecar.

    The journal is published before flock, so a monitor never observes an
    authenticated holder without its transaction identity.  The state lock
    is acquired second and released first.  No listener wait holds either.
    """
    proc_stat = Path(f"/proc/{os.getpid()}/stat").read_text()
    start = int(proc_stat[proc_stat.rfind(")") + 2:].split()[19])
    invocation = os.environ.get("INVOCATION_ID", "")
    action = sys.argv[1] if len(sys.argv) > 1 else ""
    if action not in ("serve", "close", "apply", "opt-out", "recover", "boot-recover"):
        raise Refused("gateway transaction must be an authority unit action")
    if not re.fullmatch(r"[0-9a-f]{32}", invocation):
        raise Refused("gateway transaction lacks PID1 invocation")
    if action == "apply":
        if config_path != CONFIG_PATH or state.exists() or table_exists():
            raise Refused("gateway apply requires fixed root config and absent owned state")
        parsed = config(config_path)
        parsed['config_path'] = str(config_path)
        unit_path = APPLY_UNIT
    else:
        if config_path is not None:
            raise Refused("unexpected transaction configuration")
        parsed = json.loads(read_root_file(state, 65536))
        allowed = ('preparing_closed', 'closed') if action == 'recover' else (
            'preparing_closed', 'closed', 'preparing_active', 'active') if action == 'boot-recover' else (
            'closed', 'preparing_active', 'active', 'closing_units')
        if parsed.get('status') not in allowed:
            raise Refused("authority transaction has no settled source intent")
        config_path = Path(parsed['config_path'])
        unit_path = (RECOVER_UNIT if action == 'recover' else
                     BOOT_RECOVER_UNIT if action == 'boot-recover' else
                     OPTOUT_UNIT if action == 'opt-out' else AUTHORITY_UNIT)
    if action == 'opt-out' and parsed.get('status') == 'closing_units':
        if parsed.get('closing', {}).get('phase') == 'final' and not table_exists():
            closing_post_table_snapshot(parsed)
        else:
            closing_transition_snapshot(parsed)
        source_pins = source_hashes(parsed)
    else:
        source_pins = source_hashes(parsed) if action == 'apply' else live_source_hashes(parsed)
    if (action != 'apply' and parsed.get('status') != 'closing_units'
            and source_pins != parsed.get('source_hashes')):
        raise Refused("gateway transaction source generation changed")
    generations = {}
    for item in parsed['lan']:
        name = item['interface']
        try:
            generations[name] = generation(name)
        except (Refused, OSError):
            # Serving/closing and authorized inverse must still be able to
            # acquire the held transaction when an interface disappeared.
            # Their grant path separately demands the exact saved generation.
            if action not in ('serve', 'close', 'opt-out'):
                raise
            generations[name] = None
    if action == 'boot-recover' and parsed.get('owner_boot_id') != Path(
            "/proc/sys/kernel/random/boot_id").read_text().strip():
        source_owned_lan_anchors(parsed)
    elif (action not in ('apply', 'serve', 'close', 'opt-out') and
          generations != parsed.get('generations')):
        raise Refused("gateway transaction interface generation changed")
    journal = state.with_suffix(".transaction.json")
    retire_stale_transaction(journal)
    write_state(journal, {
        "schema": "aegis_b14_transaction_v1", "boot_id": Path(
            "/proc/sys/kernel/random/boot_id").read_text().strip(),
        "pid": os.getpid(), "start": start, "invocation_id": invocation,
        "action": action,
        "controller_sha256": hashlib.sha256(read_root_file(CONTROLLER_SOURCE, 1 << 20)).hexdigest(),
        "unit_sha256": hashlib.sha256(read_root_file(unit_path, 65536)).hexdigest(),
        "state_path": str(state), "config_path": str(config_path),
        "source_hashes": source_pins, "generations": generations,
    })
    assessment = None
    own = None
    failed = True
    try:
        # A dedicated ADMIN gateway has no B-02 assessment sidecar. When a
        # packaged but inactive B-02 generation left that sidecar behind,
        # preserve the established Assessment -> gateway-state lock order.
        # An unknown sidecar type never becomes an optional lock.
        try:
            assessment = os.open(ASSESSMENT_LOCK, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        except FileNotFoundError:
            if ASSESSMENT_LOCK.is_symlink():
                raise Refused("assessment sidecar identity changed")
            admit_dedicated_host(client_baseline=action == "apply",
                                 allow_emergency=action != "apply")
        if assessment is not None:
            held = os.fstat(assessment)
            named = ASSESSMENT_LOCK.lstat()
            if (not stat.S_ISREG(held.st_mode) or held.st_uid != 0 or held.st_nlink != 1 or
                    stat.S_IMODE(held.st_mode) != 0o600 or held.st_size != 0 or
                    (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino)):
                raise Refused("assessment sidecar identity changed")
            deadline = time.monotonic() + 5.0
            while True:
                try:
                    fcntl.flock(assessment, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TransactionBusy("assessment reservation unavailable")
                    time.sleep(0.01)
        own_path = state.with_suffix(".lock")
        own = os.open(own_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        own_stat = os.fstat(own)
        named = own_path.lstat()
        if (not stat.S_ISREG(own_stat.st_mode) or own_stat.st_uid != 0 or
                own_stat.st_nlink != 1 or stat.S_IMODE(own_stat.st_mode) != 0o600 or
                (own_stat.st_dev,own_stat.st_ino)!=(named.st_dev,named.st_ino)):
            raise Refused("gateway state lock identity changed")
        try:
            fcntl.flock(own, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise TransactionBusy("gateway state transaction already held") from error
        yield
        failed = False
    finally:
        if own is not None:
            os.close(own)
        if assessment is not None:
            os.close(assessment)
        if failed:
            archive = journal.with_name(journal.name + ".failed." + secrets.token_hex(12))
            os.rename(journal, archive)
        else:
            journal.unlink(missing_ok=True)


def table_exists(name=TABLE):
    targets = (("inet", TABLE), ("bridge", PORT_TABLE)) if name == TABLE else (
        ("inet", name),)
    current = _snapshot()
    if current is not None:
        return any(current.has_table(family, table) for family, table in targets)
    present = False
    for family, table in targets:
        p = subprocess.run(("nft", "list", "table", family, table),
                           capture_output=True, text=True, timeout=15,
                           check=False)
        if p.returncode and "No such file or directory" not in p.stderr:
            raise Refused("cannot inspect existing gateway policy")
        present |= p.returncode == 0
    return present


def policy_projection():
    """Canonical owned structure, retaining exact lease keys and timeouts."""
    objects = json.loads(run("nft", "-j", "list", "table", "inet", TABLE))["nftables"]
    def stable(value):
        if isinstance(value, dict):
            return {key: stable(entry) for key, entry in value.items()
                    if key not in ("handle", "expires")}
        if isinstance(value, list):
            return [stable(entry) for entry in value]
        return value
    projected = []
    for item in objects:
        if not isinstance(item, dict) or len(item) != 1:
            raise Refused("gateway nft projection malformed")
        kind, value = next(iter(item.items()))
        if kind == "metainfo":
            continue
        if kind not in ("table", "set", "chain", "rule", "element") or not isinstance(value, dict):
            raise Refused("foreign gateway nft object")
        projected.append((kind, stable(value)))
    return hashlib.sha256(json.dumps(projected, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def port_guard_projection(cfg):
    """Read both kernel formats; only nft counter values may vary."""
    import aegis_gateway_policy_verify as verifier
    nft = _nft_table_json("bridge", PORT_TABLE, annotated=True)
    text = _nft_table_text("bridge", PORT_TABLE)
    return verifier.bridge_guard_snapshot(nft, text, cfg)


def delete_owned_tables():
    """Retire both proven CLOSED tables in one nft kernel transaction."""
    run("nft", "-f", "-", input_text=(
        f"delete table bridge {PORT_TABLE}\n"
        f"delete table inet {TABLE}\n"))


def emergency_rules(cfg):
    lines = [f"add table inet {EMERGENCY}",
             f"add chain inet {EMERGENCY} ingress {{ type filter hook prerouting priority -320; policy accept; }}",
             f"add chain inet {EMERGENCY} forward {{ type filter hook forward priority -320; policy accept; }}",
             f"add chain inet {EMERGENCY} reply {{ type filter hook output priority mangle; policy accept; }}",
             f"add chain inet {EMERGENCY} egress {{ type filter hook output priority 900; policy accept; }}",
             f'add rule inet {EMERGENCY} egress socket cgroupv2 level 1 "aegisgateway.slice" drop',
             f"add rule inet {EMERGENCY} reply ct mark 0xb14 drop"]
    for item in cfg["lan"]:
        name = item["interface"]
        lines += [f'add rule inet {EMERGENCY} ingress iifname "{name}" meta nfproto ipv6 drop',
                  f'add rule inet {EMERGENCY} ingress iifname "{name}" ip saddr 127.0.0.0/8 drop',
                  f'add rule inet {EMERGENCY} ingress iifname "{name}" ip daddr 127.0.0.0/8 drop',
                  f'add rule inet {EMERGENCY} ingress iifname "{name}" udp dport 53 drop',
                  f'add rule inet {EMERGENCY} ingress iifname "{name}" tcp dport 53 drop',
                  f'add rule inet {EMERGENCY} ingress iifname "{name}" fib daddr type local return',
                  f'add rule inet {EMERGENCY} ingress iifname "{name}" fib daddr type broadcast return',
                  f'add rule inet {EMERGENCY} ingress iifname "{name}" drop',
                  f'add rule inet {EMERGENCY} forward iifname "{name}" drop']
    return "\n".join(lines) + "\n"


def emergency_intent(cfg, status, *, state_digest=None, nonce=None):
    """Durable boot-scoped owner for the independent emergency table."""
    if status not in ("preparing", "ready", "retiring"):
        raise Refused("unknown emergency intent phase")
    if nonce is None:
        nonce = secrets.token_hex(16)
    if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise Refused("emergency owner nonce malformed")
    return {"schema": "aegis_b14_emergency_v1", "status": status,
            "nonce": nonce,
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "state_path": str(STATE), "config_path": str(CONFIG_PATH),
            "lan": cfg["lan"],
            "state_sha256": state_digest,
            "rules_sha256": hashlib.sha256(emergency_rules(cfg).encode("ascii")).hexdigest(),
            "controller_sha256": hashlib.sha256(read_root_file(CONTROLLER_SOURCE, 1 << 20)).hexdigest(),
            "unit_sha256": hashlib.sha256(read_root_file(BOOT_FENCE_UNIT, 65536)).hexdigest()}


def read_emergency_intent(cfg):
    row = json.loads(read_root_file(EMERGENCY_INTENT, 65536))
    if type(row) is not dict or row.get("status") not in ("preparing", "ready", "retiring"):
        raise Refused("emergency owner journal malformed")
    expected = emergency_intent(cfg, row["status"], state_digest=row.get("state_sha256"),
                                nonce=row.get("nonce"))
    if (row != expected or not isinstance(row["state_sha256"], str) or
            not re.fullmatch(r"[0-9a-f]{64}", row["state_sha256"])):
        raise Refused("emergency owner source or boot changed")
    return row


def archive_emergency_intent(tag):
    if tag not in ("retired", "prior-boot"):
        raise Refused("unknown emergency archive phase")
    target = EMERGENCY_INTENT.with_name(EMERGENCY_INTENT.name + "." + tag + "." +
                                        secrets.token_hex(12))
    fd = os.open(EMERGENCY_INTENT.parent, os.O_RDONLY | os.O_DIRECTORY |
                 os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.rename(EMERGENCY_INTENT.name, target.name, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)


def emergency_policy_pair(cfg):
    """Two full actual JSON/text snapshots with exact source-derived rules."""
    import aegis_gateway_policy_verify as verifier
    previous = None
    for _ in range(2):
        json_text = run("nft", "-j", "-a", "list", "table", "inet", EMERGENCY)
        rule_text = run("nft", "-a", "list", "table", "inet", EMERGENCY).encode("ascii")
        verifier.emergency_structure(json.loads(json_text), rule_text, cfg)
        current = (json_text, rule_text)
        if previous is not None and current != previous:
            raise Refused("emergency kernel snapshots changed")
        previous = current


def preparing_emergency_decision(status, table_present, state_matches):
    """Closed recovery may only finish this boot's exact preparing intent."""
    if not state_matches or status not in ("preparing", "ready"):
        raise Refused("emergency preparing owner does not match current state")
    if status == "ready" and not table_present:
        raise Refused("ready emergency policy vanished before recovery")
    return "verify" if table_present else "install"


def reconcile_preparing_emergency(cfg, state_raw):
    """Resume an atomic deny load, never adopt a table by name alone."""
    digest = hashlib.sha256(state_raw).hexdigest()
    exists = table_exists(EMERGENCY)
    if EMERGENCY_INTENT.exists() or EMERGENCY_INTENT.is_symlink():
        row = read_emergency_intent(cfg)
        decision = preparing_emergency_decision(
            row["status"], exists, row["state_sha256"] == digest)
    else:
        if exists:
            raise Refused("emergency table lacks an owned preparing journal")
        row = emergency_intent(cfg, "preparing", state_digest=digest)
        write_state(EMERGENCY_INTENT, row)
        decision = "install"
    if decision == "install":
        run("nft", "-f", "-", input_text=emergency_rules(cfg), timeout_s=2)
    emergency_policy_pair(cfg)
    if row["status"] != "ready":
        row["status"] = "ready"
        write_state(EMERGENCY_INTENT, row)
    emergency_policy_pair(cfg)


def reconcile_closed_emergency(cfg, state_raw):
    """Keep the early deny through a proven CLOSED journal transition.

    The emergency journal intentionally hashes the earlier preparing state.
    A later CLOSED state can supersede that digest only when its independently
    installed CLOSED kernel boundary is already exact. Retirement remains the
    recovery actor's separate owned inverse.
    """
    if cfg.get("status") != "closed":
        raise Refused("emergency state transition is not CLOSED")
    row = read_emergency_intent(cfg)
    present = table_exists(EMERGENCY)
    digest = hashlib.sha256(state_raw).hexdigest()
    if row["state_sha256"] == digest and row["status"] != "retiring":
        reconcile_preparing_emergency(cfg, state_raw)
        return
    if row["status"] not in ("ready", "retiring"):
        raise Refused("unproved emergency CLOSED transition")
    if present:
        emergency_policy_pair(cfg)
    elif row["status"] != "retiring":
        raise Refused("ready emergency vanished before CLOSED recovery")
    closed_policy_pair(cfg, allow_emergency=present)


def adopt_exact_emergency(cfg, state_raw):
    """Bind a journal to a live deny that is already this controller's exact table.

    A mismatched table is left in place. Recovery still refuses a table that
    merely shares the emergency name.
    """
    if EMERGENCY_INTENT.exists() or EMERGENCY_INTENT.is_symlink() or not table_exists(EMERGENCY):
        return
    if type(state_raw) is not bytes or not state_raw:
        raise Refused("emergency table lacks an owned journal")
    emergency_policy_pair(cfg)
    write_state(EMERGENCY_INTENT, emergency_intent(
        cfg, "ready", state_digest=hashlib.sha256(state_raw).hexdigest()))


def retire_emergency(cfg, *, state_raw=None):
    """Delete only the exact journalled deny after normal policy is CLOSED."""
    exists = table_exists(EMERGENCY)
    if not (EMERGENCY_INTENT.exists() or EMERGENCY_INTENT.is_symlink()):
        if exists:
            adopt_exact_emergency(cfg, state_raw)
        if not (EMERGENCY_INTENT.exists() or EMERGENCY_INTENT.is_symlink()):
            if exists:
                raise Refused("emergency table lacks an owned journal")
            return
    row = read_emergency_intent(cfg)
    if cfg.get("status") not in ("closed", "closing_units"):
        raise Refused("emergency retirement requires settled CLOSED state")
    if exists:
        emergency_policy_pair(cfg)
        closed_policy_pair(cfg, allow_emergency=True)
        if row["status"] != "retiring":
            row["status"] = "retiring"
            write_state(EMERGENCY_INTENT, row)
        emergency_policy_pair(cfg)
        closed_policy_pair(cfg, allow_emergency=True)
        run("nft", "delete", "table", "inet", EMERGENCY)
    elif row["status"] != "retiring":
        raise Refused("emergency table vanished before owned retirement")
    if table_exists(EMERGENCY):
        raise Refused("emergency table survived owned retirement")
    closed_policy_pair(cfg)
    archive_emergency_intent("retired")


def verify_owned_policy(cfg, *, allow_expired=False,
                        allow_changed_generation=False, emergency=True):
    import aegis_gateway_policy_verify as verifier
    expected = cfg.get("policy_sha256")
    try:
        if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise Refused("gateway policy journal digest missing")
        if live_source_hashes(cfg) != cfg.get("source_hashes"):
            raise Refused("gateway source generation changed")
        if not allow_changed_generation and any(
                generation(item["interface"]) != cfg["generations"][item["interface"]]
                for item in cfg["lan"]):
            raise Refused("gateway interface generation changed")
        nft = _nft_table_json("inet", TABLE)
        view = dict(cfg)
        if cfg.get("status") == "preparing_active":
            view["status"] = "closed"
        members = verifier.structure(nft, view)
        text = _nft_set_text("inet", TABLE, "live_ifindex")
        if set(members) != set(verifier.exact_text_members(text)):
            raise Refused("gateway JSON/text membership changed")
        from aegis_gateway_egress import verify_egress_readback
        verify_egress_readback(nft, _nft_table_text("inet", TABLE),
                              view, egress_pins(view))
        current = verifier.projection(nft)
        if current != expected and not (allow_expired and
                                        verifier.expired_projection(nft, cfg, current)):
            raise Refused("gateway source-derived table or timed lease changed")
        bridge_view = dict(view, status=("active" if view["status"] == "active"
                                         else "closed"))
        if (type(cfg.get("port_guard_sha256")) is not str or
                not re.fullmatch(r"[0-9a-f]{64}", cfg["port_guard_sha256"]) or
                port_guard_projection(bridge_view) != cfg["port_guard_sha256"]):
            raise Refused("gateway bridge port guard changed")
    except (OSError, ValueError, KeyError, TypeError, Refused) as error:
        # A periodic proof closes through the normal lease path. The blocking
        # proof still installs the independent emergency boundary.
        if not emergency:
            if isinstance(error, Refused):
                raise
            raise Refused(f"gateway owned policy verification failed: {error}") from error
        # Do not flush or delete a named table that another owner changed.
        # Install an independent closed boundary and retain both tables and
        # the journal for an explicit forensic recovery decision.
        print(f"B-14 owned policy verification failed: {type(error).__name__}: {error}",
              file=sys.stderr)
        try:
            run("nft", "-f", "-", input_text=emergency_rules(cfg))
        except Refused:
            pass
        raise Refused("gateway owned policy drift; emergency deny requested, journal retained")


def activation_nft_phase(cfg):
    """Return closed or active when the owned table is exactly that source phase.

    This reader does not install a deny and does not name any other table.
    The CLOSED digest is durable before prepare_route. The future ACTIVE
    digest cannot be journaled before nft commits, so its complete source
    structure, bounded timed set and bridge port guard are checked twice.
    """
    import aegis_gateway_policy_verify as verifier
    from aegis_gateway_egress import verify_egress_readback
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if (cfg.get("status") != "preparing_active" or
            cfg.get("owner_boot_id") != boot or
            "lease_boot_id" in cfg or "lease_until_monotonic_ns" in cfg or
            type(cfg.get("sysctl_baseline")) is not dict or
            set(cfg["sysctl_baseline"]) != set(sysctl_paths(cfg)) or
            any(value not in ("0", "1", "2") for value in
                cfg["sysctl_baseline"].values()) or
            live_source_hashes(cfg) != cfg.get("source_hashes")):
        raise Refused("interrupted activation owner changed")
    rules, routes = route_readback()
    owned_route_rule(rules)
    sysctls = {key: path.read_text().strip()
               for key, path in sysctl_paths(cfg).items()}
    if (routes.strip() not in ("", "local default dev lo scope host") or
            any(sysctls[key] not in
                (cfg["sysctl_baseline"][key],
                 "2" if key.endswith("rp_filter") else "1")
                for key in sysctls)):
        raise Refused("interrupted activation route or sysctl changed")
    modes = []
    for _ in range(2):
        nft = json.loads(run("nft", "-j", "list", "table", "inet", TABLE))
        set_text = run("nft", "-a", "list", "set", "inet", TABLE,
                       "live_ifindex").encode("ascii")
        full_text = run("nft", "-a", "list", "table", "inet", TABLE).encode("ascii")
        accepted = None
        for mode in ("closed", "active"):
            view = dict(cfg, status=mode)
            try:
                members = verifier.structure(nft, view)
                if set(members) != set(verifier.exact_text_members(set_text)):
                    continue
                verify_egress_readback(nft, full_text, view, egress_pins(view))
                bridge = port_guard_projection(view)
                if mode == "closed" and (verifier.projection(nft) !=
                        cfg.get("policy_sha256") or bridge !=
                        cfg.get("port_guard_sha256")):
                    continue
                accepted = mode
                break
            except (verifier.GatewayPolicyRefused, Refused):
                continue
        if accepted is None:
            raise Refused("interrupted activation nft differs from source")
        modes.append(accepted)
    if modes[0] != modes[1]:
        raise Refused("interrupted activation nft phase changed during readback")
    if (route_readback() != (rules, routes) or
            {key: path.read_text().strip() for key, path in
             sysctl_paths(cfg).items()} != sysctls):
        raise Refused("interrupted activation route or sysctl changed during readback")
    return modes[0]


def verify_preparing_active_policy(cfg):
    """Accept only the two atomic nft outcomes of an interrupted activation.

    A mismatch installs the independent emergency deny and keeps the journal.
    This reader gives no authority to renew a grant or adopt a foreign rule.
    """
    try:
        activation_nft_phase(cfg)
    except (OSError, ValueError, KeyError, TypeError, Refused) as error:
        try:
            run("nft", "-f", "-", input_text=emergency_rules(cfg))
        except Refused:
            pass
        raise Refused("interrupted activation not source-owned; emergency deny requested") from error


def rollback_partial_activation(cfg, state):
    """Restore the closed boundary after route, rule, or admitted nft.

    An exact closed or admitted owned table is replaced with the closed
    update. Any other owned table keeps the emergency deny and the journal.
    The exact owned rule, local route and journalled sysctls are removed in
    both cases. No other nft table is named.
    """
    if cfg.get("status") != "preparing_active":
        raise Refused("activation rollback requires a preparing activation")
    phase = None
    nft_error = None
    try:
        phase = activation_nft_phase(cfg)
    except (OSError, ValueError, KeyError, TypeError, Refused) as error:
        nft_error = error
    if phase in ("closed", "active"):
        if table_exists():
            run("nft", "-f", "-", input_text=closed_update(cfg))
        else:
            run("nft", "-f", "-", input_text=closed_rules(cfg))
        if "sysctl_baseline" in cfg:
            restore_route(cfg)
        cfg.pop("lease_until_monotonic_ns", None)
        cfg.pop("lease_boot_id", None)
        cfg["policy_sha256"] = policy_projection()
        cfg["port_guard_sha256"] = port_guard_projection(dict(cfg, status="closed"))
        cfg["status"] = "closed"
        write_state(state, cfg)
        return
    try:
        run("nft", "-f", "-", input_text=emergency_rules(cfg))
    except Refused:
        pass
    if "sysctl_baseline" in cfg:
        restore_route(cfg)
    raise Refused("interrupted activation not source-owned; emergency deny requested") from nft_error


def commit_activation(state, cfg, request, nft_batch):
    """Install the marked route, then the rule, then the admitted nft batch.

    A failure after any of those three restores the previous closed state
    through close(). The batch itself is one nft transaction.
    """
    try:
        if table_exists(EMERGENCY):
            raise Refused("gateway emergency deny is present; no activation")
        admit_live_lan_snapshot(cfg)
        prepare_route(cfg, state)
        verify_owned_policy(cfg)
        lease_ms = checked_ack_deadline(request)
        lease_start = time.monotonic_ns()
        # One in-process commit (libnftables): a CLI fork
        # under load must not eat the first 500 ms lease.
        nft_batch.run(renew_lease(cfg, lease_ms, first=True) + admitted_rules(cfg))
        cfg["policy_sha256"] = policy_projection()
        cfg["port_guard_sha256"] = port_guard_projection(dict(cfg, status="active"))
        cfg["status"] = "active"
        cfg["lease_until_monotonic_ns"] = lease_start + lease_ms * 1_000_000
        cfg["lease_boot_id"] = request["boot_id"]
        write_state(state, cfg)
    except Exception:
        close(state)
        raise


def closed_policy_pair(cfg, *, allow_emergency=False):
    """Two complete CLOSED nft JSON/text snapshots during a guarded inverse."""
    import aegis_gateway_policy_verify as verifier
    from aegis_gateway_egress import verify_egress_readback
    if cfg.get("status") not in ("closed", "closing_units") or (table_exists(EMERGENCY)
            and not allow_emergency):
        raise Refused("unit inverse requires the source-owned closed boundary")
    view = dict(cfg, status="closed")
    previous = None
    for _ in range(2):
        nft = json.loads(run("nft", "-j", "list", "table", "inet", TABLE))
        set_text = run("nft", "-a", "list", "set", "inet", TABLE,
                       "live_ifindex").encode("ascii")
        full_text = run("nft", "-a", "list", "table", "inet", TABLE).encode("ascii")
        if verifier.structure(nft, view) or verifier.exact_text_members(set_text):
            raise Refused("unit inverse gateway table is not CLOSED")
        verify_egress_readback(nft, full_text, view, egress_pins(view))
        projection = verifier.projection(nft)
        if projection != cfg.get("policy_sha256"):
            raise Refused("unit inverse gateway policy generation changed")
        current = (projection, set_text, full_text)
        if previous is not None and current != previous:
            raise Refused("unit inverse gateway snapshots changed")
        previous = current
        if port_guard_projection(view) != cfg.get("port_guard_sha256"):
            raise Refused("unit inverse bridge port guard changed")
    rules, routes = route_readback()
    if owned_route_rule(rules) or routes.strip():
        raise Refused("unit inverse retains a marked route")


def closing_step_spec(phase, cfg):
    """Derive fixed before/after leaf and PID1 projections from source."""
    if phase == "client_41":
        return (CLIENT_CONFIG_DROPIN, render_gateway_client_exec_dropin(cfg),
                (CLIENT_DROPIN.name, CLIENT_CONFIG_DROPIN.name),
                (CLIENT_DROPIN.name,), "aegis-client.service")
    if phase == "client_40":
        return (CLIENT_DROPIN, read_root_file(CLIENT_DROPIN_SOURCE, 65536),
                (CLIENT_DROPIN.name,), (), "aegis-client.service")
    if phase == "identity":
        sidecar = signed_sidecar()
        return (IDENTITY_DROPIN, render_identity_write_dropin(sidecar["identity_dir"]),
                (IDENTITY_DROPIN.name,), (), "aegis-auto-gateway-identity.service")
    raise Refused("unknown closing unit phase")


def closing_pid1_projection(unit):
    from aegis_gateway_egress import parse_pid1_show
    return parse_pid1_show(run("systemctl", "show", unit, "-p", "DropInPaths",
                               "-p", "NeedDaemonReload", timeout_s=2),
                           ("DropInPaths", "NeedDaemonReload"))


def closing_source_projection(cfg, phase):
    """Allow only the one source-owned leaf removed by a closing intent."""
    original = cfg.get("source_hashes")
    if type(original) is not dict or not all(
            type(key) is str and type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value)
            for key, value in original.items()):
        raise Refused("closing source manifest is malformed")
    current = source_hashes(cfg)
    dynamic = {str(IDENTITY_DROPIN), str(CLIENT_DROPIN), str(CLIENT_CONFIG_DROPIN)}
    if not dynamic <= set(original) or not set(current) <= set(original):
        raise Refused("closing source inventory changed")
    if any(current.get(key) != value for key, value in original.items()
           if key not in dynamic or key in current):
        raise Refused("closing source bytes changed")
    present = dynamic & set(current)
    allowed = {
        "client_41": ({str(IDENTITY_DROPIN), str(CLIENT_DROPIN),
                       str(CLIENT_CONFIG_DROPIN)},
                      {str(IDENTITY_DROPIN), str(CLIENT_DROPIN)}),
        "client_40": ({str(IDENTITY_DROPIN), str(CLIENT_DROPIN)},
                      {str(IDENTITY_DROPIN)}),
        "identity": ({str(IDENTITY_DROPIN)}, set()),
        "final": (set(),),
    }
    if phase not in allowed or present not in allowed[phase]:
        raise Refused("closing source leaf set differs from intent")
    return current


def closing_before_source_manifest(cfg, phase):
    original = cfg["source_hashes"]
    dynamic = {str(IDENTITY_DROPIN), str(CLIENT_DROPIN), str(CLIENT_CONFIG_DROPIN)}
    before = {
        "client_41": dynamic,
        "client_40": {str(IDENTITY_DROPIN), str(CLIENT_DROPIN)},
        "identity": {str(IDENTITY_DROPIN)},
        "final": set(),
    }.get(phase)
    if before is None or not dynamic <= set(original):
        raise Refused("closing source phase or original inventory changed")
    return {key: value for key, value in original.items()
            if key not in dynamic or key in before}


def closing_step_intent(cfg, phase):
    """Seal exact stage, source, PID1 and parent generation before unlink."""
    target, payload, before, after, unit = closing_step_spec(phase, cfg)
    stage_path = IDENTITY_STAGE if phase == "identity" else CLIENT_STAGE
    raw = read_root_file(stage_path, 65536)
    stage = json.loads(raw)
    digest_key = ("dropin_sha256" if phase == "identity" else
                  "command_sha256" if phase == "client_41" else "sandbox_sha256")
    if (type(stage) is not dict or stage.get("schema") != (
            "aegis_b14_identity_stage_v1" if phase == "identity" else
            "aegis_b14_client_stage_v1")
            or stage.get("status") != "ready"
            or stage.get("boot_id") != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            or stage.get(digest_key) != hashlib.sha256(payload).hexdigest()
            or type(stage.get("parent_dev")) is not int
            or type(stage.get("parent_ino")) is not int):
        raise Refused("closing unit stage journal differs from source")
    if phase == "identity":
        sidecar = signed_sidecar()
        custody = identity_directory_custody(sidecar["identity_dir"])
        if (stage.get("identity_dir") != sidecar["identity_dir"]
                or (stage.get("identity_dev"), stage.get("identity_ino")) != custody[:2]
                or stage.get("sidecar_sha256") != hashlib.sha256(
                    read_root_file(SIGNED_GATEWAY_PATH, 4096)).hexdigest()):
            raise Refused("closing identity custody changed")
    else:
        baseline = dedicated_client_baseline()
        if (stage.get("baseline") != baseline
                or stage.get("baseline_proof") != safe_baseline_client(cfg)
                or stage.get("unit_sha256") != hashlib.sha256(
                    read_root_file(CLIENT_UNIT, 65536)).hexdigest()
                or stage.get("sidecar_sha256") != hashlib.sha256(
                    read_root_file(SIGNED_GATEWAY_PATH, 4096)).hexdigest()):
            raise Refused("closing client baseline or source changed")
    if stage.get("config_sha256") != hashlib.sha256(
            read_root_file(CONFIG_PATH, 65536)).hexdigest():
        raise Refused("closing ADMIN configuration changed")
    closing_source_projection(cfg, phase)
    closed_policy_pair(cfg)
    pid1 = closing_pid1_projection(unit)
    expected_pid1 = [str(target.parent / name) for name in before]
    if (pid1["DropInPaths"].split() != expected_pid1
            or pid1["NeedDaemonReload"] != "no"):
        raise Refused("closing PID1 before state changed")
    return {"schema": "aegis_b14_closing_step_v1", "phase": phase,
            "boot_id": stage["boot_id"], "parent_dev": stage["parent_dev"],
            "parent_ino": stage["parent_ino"], "before": list(before),
            "after": list(after), "pid1_before": expected_pid1,
            "pid1_after": [str(target.parent / name) for name in after],
            "payload_sha256": hashlib.sha256(payload).hexdigest(),
            "stage_sha256": hashlib.sha256(raw).hexdigest()}


def closing_transition_snapshot(cfg):
    """Read-only exact before/after step proof for the B-02 monitor."""
    if cfg.get("status") != "closing_units" or type(cfg.get("closing")) is not dict:
        raise Refused("gateway has no source-bound closing intent")
    intent = cfg["closing"]
    if intent.get("phase") == "final":
        if intent != closing_final_projection(cfg):
            raise Refused("closing final intent changed")
        return "final"
    if set(intent) != {"schema", "phase", "boot_id", "parent_dev", "parent_ino",
                       "before", "after", "pid1_before", "pid1_after",
                       "payload_sha256", "stage_sha256"}:
        raise Refused("closing intent fields changed")
    target, payload, before, after, unit = closing_step_spec(intent["phase"], cfg)
    stage_path = IDENTITY_STAGE if intent["phase"] == "identity" else CLIENT_STAGE
    stage_raw = read_root_file(stage_path, 65536)
    if (intent["schema"] != "aegis_b14_closing_step_v1"
            or intent["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            or intent["stage_sha256"] != hashlib.sha256(stage_raw).hexdigest()
            or intent["payload_sha256"] != hashlib.sha256(payload).hexdigest()
            or intent["before"] != list(before) or intent["after"] != list(after)
            or intent["pid1_before"] != [str(target.parent / name) for name in before]
            or intent["pid1_after"] != [str(target.parent / name) for name in after]):
        raise Refused("closing intent differs from installed source")
    stage = json.loads(stage_raw)
    if type(stage) is not dict:
        raise Refused("closing unit stage journal is not an object")
    digest_key = ("dropin_sha256" if intent["phase"] == "identity" else
                  "command_sha256" if intent["phase"] == "client_41" else
                  "sandbox_sha256")
    if (stage.get("schema") != ("aegis_b14_identity_stage_v1" if
            intent["phase"] == "identity" else "aegis_b14_client_stage_v1")
            or stage.get("status") != "ready"
            or stage.get("boot_id") != intent["boot_id"]
            or stage.get(digest_key) != hashlib.sha256(payload).hexdigest()
            or stage.get("sidecar_sha256") != hashlib.sha256(
                read_root_file(SIGNED_GATEWAY_PATH, 4096)).hexdigest()
            or stage.get("config_sha256") != hashlib.sha256(
                read_root_file(CONFIG_PATH, 65536)).hexdigest()
            or (stage.get("parent_dev"), stage.get("parent_ino")) !=
               (intent["parent_dev"], intent["parent_ino"])):
        raise Refused("closing unit stage generation changed")
    if intent["phase"] == "identity":
        sidecar = signed_sidecar()
        custody = identity_directory_custody(sidecar["identity_dir"])
        if (stage.get("identity_dir") != sidecar["identity_dir"]
                or (stage.get("identity_dev"), stage.get("identity_ino")) != custody[:2]
                or stage.get("unit_sha256") != hashlib.sha256(
                    read_root_file(IDENTITY_UNIT, 65536)).hexdigest()):
            raise Refused("closing identity source changed")
    elif (stage.get("baseline") != dedicated_client_baseline()
          or stage.get("baseline_proof") != safe_baseline_client(cfg)
          or stage.get("unit_sha256") != hashlib.sha256(
              read_root_file(CLIENT_UNIT, 65536)).hexdigest()):
        raise Refused("closing client baseline source changed")
    closing_source_projection(cfg, intent["phase"])
    dedicated_client_baseline()
    for actor in ("aegis-auto-gateway-authority.service",
                  "aegis-auto-gateway-sockets.service",
                  "aegis-auto-gateway-identity.service",
                  "aegis-auto-gateway-identity.timer"):
        if run("systemctl", "show", actor, "-pActiveState", "--value").strip() != "inactive":
            raise Refused("closing unit actor remains active")
    parent = target.parent
    if parent.is_symlink():
        raise Refused("closing parent became a symlink")
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if ((info.st_dev, info.st_ino) != (intent["parent_dev"], intent["parent_ino"])
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o755):
            raise Refused("closing parent generation changed")
        entries = set(os.listdir(fd))
        if entries not in (set(before), set(after)):
            raise Refused("closing leaf set is foreign or ambiguous")
        for name in entries:
            known = closing_step_spec("client_40", cfg)[1] if name == CLIENT_DROPIN.name else (
                closing_step_spec("client_41", cfg)[1] if name == CLIENT_CONFIG_DROPIN.name
                else payload)
            leaf = staged_leaf_read(fd, name, info.st_dev, len(known))
            if leaf is None or leaf[0] != known or leaf[2] != 1:
                raise Refused("closing leaf bytes or inode changed")
    finally:
        os.close(fd)
    observed = closing_pid1_projection(unit)
    paths = observed["DropInPaths"].split()
    expected_before = intent["pid1_before"]
    expected_after = intent["pid1_after"]
    if ((entries == set(before) and
         (paths != expected_before or observed["NeedDaemonReload"] != "no"))
            or (entries == set(after) and paths not in (expected_before, expected_after))
            or observed["NeedDaemonReload"] not in ("no", "yes")):
        raise Refused("closing PID1 projection differs from leaf intent")
    return intent["phase"]


def closing_final_projection(cfg):
    """Source-derived empty unit directories and safe base before nft retire."""
    closing_source_projection(cfg, "final")
    client_raw = read_root_file(CLIENT_STAGE, 65536)
    identity_raw = read_root_file(IDENTITY_STAGE, 65536)
    client = json.loads(client_raw)
    identity = json.loads(identity_raw)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if (type(client) is not dict or type(identity) is not dict
            or client.get("schema") != "aegis_b14_client_stage_v1"
            or identity.get("schema") != "aegis_b14_identity_stage_v1"
            or client.get("status") != identity.get("status") or
            client.get("status") != "ready"
            or client.get("boot_id") != identity.get("boot_id") or
            client.get("boot_id") != boot
            or client.get("baseline") != dedicated_client_baseline()
            or client.get("baseline_proof") != safe_baseline_client(cfg)
            or client.get("unit_sha256") != hashlib.sha256(
                read_root_file(CLIENT_UNIT, 65536)).hexdigest()
            or identity.get("unit_sha256") != hashlib.sha256(
                read_root_file(IDENTITY_UNIT, 65536)).hexdigest()):
        raise Refused("closing final baseline or stage generation changed")
    for actor in ("aegis-auto-gateway-authority.service",
                  "aegis-auto-gateway-sockets.service",
                  "aegis-auto-gateway-identity.service",
                  "aegis-auto-gateway-identity.timer"):
        if run("systemctl", "show", actor, "-pActiveState", "--value").strip() != "inactive":
            raise Refused("closing final actor remains active")
    for parent, stage in ((CLIENT_DROPIN.parent, client), (IDENTITY_DROPIN.parent, identity)):
        if parent.is_symlink():
            raise Refused("closing final unit directory is aliased")
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if ((info.st_dev, info.st_ino) !=
                    (stage.get("parent_dev"), stage.get("parent_ino"))
                    or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o755
                    or os.listdir(fd)):
                raise Refused("closing final unit directory is not empty and owned")
        finally:
            os.close(fd)
    for unit in ("aegis-client.service", "aegis-auto-gateway-identity.service"):
        if closing_pid1_projection(unit) != {"DropInPaths": "", "NeedDaemonReload": "no"}:
            raise Refused("closing final PID1 retained a gateway drop-in")
    return {"schema": "aegis_b14_closing_final_v1", "phase": "final",
            "boot_id": boot,
            "client_stage_sha256": hashlib.sha256(client_raw).hexdigest(),
            "identity_stage_sha256": hashlib.sha256(identity_raw).hexdigest(),
            "client_parent_dev": client["parent_dev"],
            "client_parent_ino": client["parent_ino"],
            "identity_parent_dev": identity["parent_dev"],
            "identity_parent_ino": identity["parent_ino"],
            "baseline": client["baseline"], "baseline_proof": client["baseline_proof"]}


def inverse_one_closed_leaf(cfg, intent):
    """Reconcile one fsync/unlink/reload step from a durable before/after intent.

    The caller must publish `intent` in the protected `closing_units` state
    before entry and hold Assessment then B-14 state lock. A crash after unlink
    but before its phase write is accepted only with the exact after leaf set.
    """
    if (type(intent) is not dict or set(intent) != {
            "schema", "phase", "boot_id", "parent_dev", "parent_ino",
            "before", "after", "pid1_before", "pid1_after", "payload_sha256",
            "stage_sha256"}
            or intent["schema"] != "aegis_b14_closing_step_v1"
            or intent["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            or type(intent["parent_dev"]) is not int
            or type(intent["parent_ino"]) is not int):
        raise Refused("closing unit intent is not source-owned")
    target, payload, before, after, unit = closing_step_spec(intent["phase"], cfg)
    stage_path = IDENTITY_STAGE if intent["phase"] == "identity" else CLIENT_STAGE
    if hashlib.sha256(read_root_file(stage_path, 65536)).hexdigest() != intent["stage_sha256"]:
        raise Refused("closing unit stage changed after intent")
    parent = target.parent
    expected_before = tuple(str(parent / name) for name in before)
    expected_after = tuple(str(parent / name) for name in after)
    if (intent["before"] != list(before) or intent["after"] != list(after)
            or intent["pid1_before"] != list(expected_before)
            or intent["pid1_after"] != list(expected_after)
            or intent["payload_sha256"] != hashlib.sha256(payload).hexdigest()
            or parent.is_symlink()):
        raise Refused("closing unit intent differs from source projection")
    dedicated_client_baseline()
    for actor in ("aegis-auto-gateway-authority.service",
                  "aegis-auto-gateway-sockets.service",
                  "aegis-auto-gateway-identity.service",
                  "aegis-auto-gateway-identity.timer"):
        if run("systemctl", "show", actor, "-pActiveState", "--value").strip() != "inactive":
            raise Refused("closing unit actor remains active")
    closing_source_projection(cfg, intent["phase"])
    closed_policy_pair(cfg)
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if ((info.st_dev, info.st_ino) != (intent["parent_dev"], intent["parent_ino"])
                or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o755):
            raise Refused("closing unit parent generation changed")
        entries = set(os.listdir(fd))
        if entries not in (set(before), set(after)):
            raise Refused("closing unit has foreign or ambiguous leaves")
        for name in entries:
            known = closing_step_spec("client_40", cfg)[1] if name == CLIENT_DROPIN.name else (
                closing_step_spec("client_41", cfg)[1] if name == CLIENT_CONFIG_DROPIN.name
                else payload)
            leaf = staged_leaf_read(fd, name, info.st_dev, len(known))
            if leaf is None or leaf[0] != known or leaf[2] != 1:
                raise Refused("closing unit leaf differs from source")
        pid1 = closing_pid1_projection(unit)
        paths = pid1["DropInPaths"].split()
        if entries == set(before):
            if paths != list(expected_before) or pid1["NeedDaemonReload"] != "no":
                raise Refused("closing PID1 before projection changed")
            os.unlink(target.name, dir_fd=fd)
            os.fsync(fd)
        elif paths not in (list(expected_before), list(expected_after)):
            raise Refused("closing PID1 after-unlink projection changed")
    finally:
        os.close(fd)
    run("systemctl", "daemon-reload")
    observed = closing_pid1_projection(unit)
    if (observed["DropInPaths"].split() != list(expected_after)
            or observed["NeedDaemonReload"] != "no"):
        raise Refused("closing PID1 did not reach the source-derived after projection")
    closing_source_projection(cfg, intent["phase"])
    closed_policy_pair(cfg)


def require_nonroot_source():
    """Refuse root main identity before any gateway staging or nft mutation."""
    import aegis_gateway_client_sandbox as sandbox
    try:
        account = pwd.getpwnam(DATA_USER)
        group = grp.getgrnam(DATA_USER)
    except KeyError as error:
        raise Refused("dedicated non-root gateway account is unavailable") from error
    if (account.pw_uid == 0 or account.pw_gid == 0 or
            account.pw_gid != group.gr_gid or
            account.pw_dir != "/nonexistent" or
            account.pw_shell not in ("/usr/sbin/nologin", "/sbin/nologin")):
        raise Refused("gateway data process must use a dedicated non-root identity")
    if sandbox.available_abi() < 3:
        raise Refused("gateway filesystem sandbox is unavailable")
    source = read_root_file(CLIENT_DROPIN_SOURCE, 65536).decode("ascii")
    required = ("CapabilityBoundingSet=", "AmbientCapabilities=",
                "User=" + DATA_USER, "Group=" + DATA_USER,
                "SupplementaryGroups=",
                "NoNewPrivileges=yes", "PrivateDevices=yes",
                "ProtectSystem=strict", "ProtectProc=invisible",
                "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
                "SystemCallFilter=~@mount @raw-io @module @reboot @swap @debug")
    if any(source.splitlines().count(line) != 1 for line in required):
        raise Refused("gateway main sandbox source is incomplete")
    read_root_file(CLIENT_SANDBOX, 1 << 20)
    # Inspect only the password-field shape. Never emit shadow contents.
    shadow = subprocess.run(("getent", "shadow", DATA_USER), capture_output=True,
                            text=True, timeout=2, check=False)
    fields = shadow.stdout.strip().split(":") if shadow.returncode == 0 else []
    if len(fields) != 9 or fields[0] != DATA_USER or not fields[1].startswith(("!", "*")):
        raise Refused("gateway data account is not locked")


def require_client_egress_guard(cfg, *, closed=False, preparing=False, boot=False):
    """Require loaded empty client slice and, after apply, CLOSED nft."""
    from aegis_gateway_egress import empty_slice_admission, CLIENT_DROPIN as SANDBOX_DROPIN
    from aegis_gateway_egress import CLIENT_CONFIG_DROPIN as CONFIG_DROPIN
    require_nonroot_source()
    boot_fence_enabled()
    require_loaded_nonroot_client()
    slice_show = run("systemctl", "show", "aegisgateway.slice", "-p", "ActiveState",
                     "-p", "ControlGroup", "-p", "FragmentPath", timeout_s=2)
    client_show = run("systemctl", "show", "aegis-client.service", "-p", "ActiveState",
                      "-p", "ControlGroup", "-p", "DropInPaths", "-p", "MainPID",
                      "-p", "Slice", timeout_s=2)
    empty_slice_admission(slice_show, client_show,
                          "/sys/fs/cgroup/aegisgateway.slice",
                          (SANDBOX_DROPIN, CONFIG_DROPIN))
    if sum((closed, preparing, boot)) > 1:
        raise Refused("gateway guard phase is ambiguous")
    if closed:
        current = json.loads(read_root_file(STATE, 65536))
        if current.get("status") != "closed" or current.get("source_hashes") != source_hashes(current):
            raise Refused("gateway closed guard source changed")
        closed_policy_pair(current)
    elif preparing:
        current = json.loads(read_root_file(STATE, 65536))
        if (current.get("status") != "preparing_closed" or
                current.get("source_hashes") != source_hashes(current) or
                current.get("generations") != {item["interface"]: generation(item["interface"])
                                                for item in current["lan"]}):
            raise Refused("gateway preparing guard source changed")
    elif boot:
        current_raw = read_root_file(STATE, 65536)
        current = json.loads(current_raw)
        if current != cfg or current.get("source_hashes") != source_hashes(current):
            raise Refused("gateway boot guard state or source changed")
        row = read_emergency_intent(current)
        if (row["status"] != "ready" or
                row["state_sha256"] != hashlib.sha256(current_raw).hexdigest()):
            raise Refused("gateway boot guard emergency owner changed")
        emergency_policy_pair(current)
    elif STATE.exists() or STATE.is_symlink() or table_exists():
        raise Refused("gateway pre-policy guard is not empty")


def require_loaded_nonroot_client():
    """Pin PID1's parsed confinement, not merely the on-disk drop-in bytes."""
    from aegis_gateway_egress import parse_pid1_show
    names = ("User", "Group", "CapabilityBoundingSet", "NoNewPrivileges",
             "PrivateDevices", "ProtectSystem", "ProtectProc", "NeedDaemonReload")
    observed = parse_pid1_show(run("systemctl", "show", "aegis-client.service",
        *(part for name in names for part in ("-p", name)), timeout_s=2), names)
    if observed != {"User": DATA_USER, "Group": DATA_USER,
                    "CapabilityBoundingSet": "", "NoNewPrivileges": "yes",
                    "PrivateDevices": "yes", "ProtectSystem": "strict",
                    "ProtectProc": "invisible", "NeedDaemonReload": "no"}:
        raise Refused("PID1 main client privilege projection changed")


def boot_fence_enabled():
    """Prove the required early boot dependency before first nft admission."""
    from aegis_gateway_egress import parse_pid1_show
    source = read_root_file(BOOT_FENCE_UNIT, 65536).decode("ascii")
    if (source.splitlines().count("Requires=aegisgateway.slice") != 1 or
            source.splitlines().count("After=local-fs.target aegisgateway.slice") != 1 or
            source.splitlines().count("Before=sysinit.target network-pre.target network.target") != 1):
        raise Refused("gateway boot fence lacks its early slice and network ordering")
    if (not BOOT_FENCE_LINK.is_symlink() or
            os.readlink(BOOT_FENCE_LINK) not in
            (str(BOOT_FENCE_UNIT), "../" + BOOT_FENCE_UNIT.name)):
        raise Refused("gateway early boot fence is not wanted by sysinit")
    observed = parse_pid1_show(run("systemctl", "show",
        "aegis-auto-gateway-boot-fence.service", "-p", "LoadState",
        "-p", "FragmentPath", "-p", "UnitFileState", "-p", "NeedDaemonReload",
        timeout_s=2), ("LoadState", "FragmentPath", "UnitFileState", "NeedDaemonReload"))
    if observed != {"LoadState": "loaded", "FragmentPath": str(BOOT_FENCE_UNIT),
                    "UnitFileState": "enabled", "NeedDaemonReload": "no"}:
        raise Refused("gateway early boot fence PID1 generation changed")


def boot_recover_enabled():
    """Require a loaded source-owned boot replay before any data actor."""
    from aegis_gateway_egress import parse_pid1_show
    source = read_root_file(BOOT_RECOVER_UNIT, 65536).decode("ascii")
    required = ("Wants=network-online.target",
                "After=aegis-auto-gateway-boot-fence.service local-fs.target network-online.target",
                "Before=aegis-auto-gateway-authority.service aegis-auto-gateway-sockets.service aegis-client.service",
                "ExecStart=/usr/bin/python3 -I -B /usr/local/lib/aegis/helpers/lib/aegis_gateway_control.py boot-recover",
                "WantedBy=multi-user.target")
    if any(source.splitlines().count(line) != 1 for line in required):
        raise Refused("gateway boot recovery source ordering changed")
    if (not BOOT_RECOVER_LINK.is_symlink() or os.readlink(BOOT_RECOVER_LINK) not in
            (str(BOOT_RECOVER_UNIT), "../" + BOOT_RECOVER_UNIT.name)):
        raise Refused("gateway boot recovery is not scheduled")
    row = parse_pid1_show(run("systemctl", "show", BOOT_RECOVER_UNIT.name,
        "-p", "LoadState", "-p", "FragmentPath", "-p", "UnitFileState",
        "-p", "NeedDaemonReload", timeout_s=2),
        ("LoadState", "FragmentPath", "UnitFileState", "NeedDaemonReload"))
    if row != {"LoadState": "loaded", "FragmentPath": str(BOOT_RECOVER_UNIT),
                "UnitFileState": "enabled", "NeedDaemonReload": "no"}:
        raise Refused("gateway boot recovery PID1 generation changed")


def view_runtime_owner_present():
    """PID1 creates /run/aegis-gateway-view as the client's bind mount point
    and leaves the empty root-owned directory after the client stops. Only a
    non-empty, mounted, symlinked or foreign-owned path is an owner."""
    if VIEW_RUNTIME.is_symlink():
        return True
    if not VIEW_RUNTIME.exists():
        return False
    info = VIEW_RUNTIME.lstat()
    return (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
            stat.S_IMODE(info.st_mode) & 0o022 or os.path.ismount(VIEW_RUNTIME) or
            any(VIEW_RUNTIME.iterdir()))


def boot_fence():
    """At sysinit, install an independent deny before any network actor."""
    from aegis_gateway_egress import parse_pid1_show
    invocation = os.environ.get("INVOCATION_ID", "")
    # Type=oneshot: PID1 reports the ExecStart process as MainPID and
    # ControlPID=0 (ControlPID is only ExecStartPre/Post/Stop processes).
    keys = ("ActiveState", "MainPID", "ControlPID", "ControlGroup", "FragmentPath",
            "InvocationID", "NeedDaemonReload")
    observed = parse_pid1_show(run("systemctl", "show",
        "aegis-auto-gateway-boot-fence.service",
        *(part for key in keys for part in ("-p", key)), timeout_s=2), keys)
    if (not re.fullmatch(r"[0-9a-f]{32}", invocation) or
            observed != {"ActiveState": "activating", "MainPID": str(os.getpid()), "ControlPID": "0",
                         "ControlGroup": "/system.slice/aegis-auto-gateway-boot-fence.service",
                         "FragmentPath": str(BOOT_FENCE_UNIT),
                         "InvocationID": invocation, "NeedDaemonReload": "no"}):
        raise Refused("gateway early boot fence is not its exact PID1 actor")
    slice_keys = ("ActiveState", "ControlGroup", "FragmentPath", "NeedDaemonReload")
    slice_row = parse_pid1_show(run("systemctl", "show", "aegisgateway.slice",
        *(part for key in slice_keys for part in ("-p", key)), timeout_s=2), slice_keys)
    if slice_row != {"ActiveState": "active", "ControlGroup": "/aegisgateway.slice",
                     "FragmentPath": str(SLICE_UNIT), "NeedDaemonReload": "no"}:
        raise Refused("gateway early boot slice is not active in the expected cgroup")
    cgroup = Path("/sys/fs/cgroup/aegisgateway.slice")
    if not cgroup.is_dir() or cgroup.is_symlink():
        raise Refused("gateway early boot cgroup was not created")
    if not STATE.exists() and not STATE.is_symlink():
        if (table_exists() or table_exists(EMERGENCY) or EMERGENCY_INTENT.exists()
                or EMERGENCY_INTENT.is_symlink() or BOOT_RECOVERY_INTENT.exists()
                or BOOT_RECOVERY_INTENT.is_symlink()
                or CLIENT_STAGE.exists() or CLIENT_STAGE.is_symlink()
                or IDENTITY_STAGE.exists() or IDENTITY_STAGE.is_symlink()
                or VIEW_ROOT.exists() or VIEW_ROOT.is_symlink()
                or view_runtime_owner_present()):
            raise Refused("gateway early boot found policy without owner")
        if VIEW_JOURNAL.exists() or VIEW_JOURNAL.is_symlink():
            archive_private_view()  # Only a typed retired journal can exist without STATE.
        return
    state_raw = read_root_file(STATE, 65536)
    cfg = json.loads(state_raw)
    if (cfg.get("schema") not in (1, 2) or cfg.get("config_path") != str(CONFIG_PATH)
            or cfg.get("status") not in ("preparing_closed", "closed",
                                        "preparing_active", "active", "closing_units")
            or type(cfg.get("lan")) is not list or not cfg["lan"]
            or any(type(item) is not dict or type(item.get("interface")) is not str
                   or not IFACE.fullmatch(item["interface"]) or item["interface"] == "lo"
                   for item in cfg["lan"])
            or len({item["interface"] for item in cfg["lan"]}) != len(cfg["lan"])):
        raise Refused("gateway early boot owner cannot define a closed fence")
    same_boot_intent = False
    if EMERGENCY_INTENT.exists() or EMERGENCY_INTENT.is_symlink():
        prior = json.loads(read_root_file(EMERGENCY_INTENT, 65536))
        if (type(prior) is not dict or prior.get("schema") != "aegis_b14_emergency_v1"
                or prior.get("status") not in ("preparing", "ready", "retiring")
                or not isinstance(prior.get("nonce"), str)
                or not re.fullmatch(r"[0-9a-f]{32}", prior["nonce"])
                or prior.get("state_path") != str(STATE)
                or not isinstance(prior.get("boot_id"), str)
                or not re.fullmatch(r"[0-9a-f-]{36}", prior["boot_id"])):
            raise Refused("gateway early boot found ambiguous emergency owner")
        if prior["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
            if table_exists(EMERGENCY):
                raise Refused("prior-boot emergency table unexpectedly survived")
            archive_emergency_intent("prior-boot")
        else:
            same_boot_intent = True
    if same_boot_intent and cfg["status"] == "closed":
        reconcile_closed_emergency(cfg, state_raw)
    else:
        reconcile_preparing_emergency(cfg, state_raw)
    # Inspect the full enrolled source only after the independent boot deny is
    # already present. A missing late mount or changed config leaves it closed.
    # ProtectSystem=full makes /etc read-only; render scratch is volatile /run.
    parsed = config(CONFIG_PATH, render_parent=Path("/run"))
    if (cfg.get("source_hashes") != source_hashes(cfg)
            or any(cfg.get(key) != value for key, value in parsed.items())):
        raise Refused("gateway early boot source changed under closed fence")


# Kept byte-identical with the boot fence unit's ExecStartPre= load.
FAILSAFE_RULES = (
    "table inet " + FAILSAFE + " {\n"
    "  chain forward {\n"
    "    type filter hook forward priority -400; policy drop;\n"
    "  }\n"
    "  chain input {\n"
    "    type filter hook input priority -400; policy accept;\n"
    '    iifname != "lo" meta l4proto { tcp, udp } th dport 53 drop\n'
    "  }\n"
    "}\n")


def same_boot_ready_emergency():
    try:
        if not table_exists(EMERGENCY):
            return False
        prior = json.loads(read_root_file(EMERGENCY_INTENT, 65536))
        return (type(prior) is dict and prior.get("status") == "ready" and
                prior.get("boot_id") ==
                Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    except (Refused, OSError, ValueError):
        return False


def drop_failsafe():
    if table_exists(FAILSAFE):
        run("nft", "delete", "table", "inet", FAILSAFE, timeout_s=5)


def boot_failsafe():
    """Best-effort forward-only deny after a refused early boot fence."""
    try:
        if table_exists(FAILSAFE):
            return
        run("nft", "-f", "-", input_text=FAILSAFE_RULES, timeout_s=5)
    except (Refused, OSError, subprocess.SubprocessError):
        pass


def apply_pid1_self():
    """Bind staging and service starts to the exact installed apply unit."""
    from aegis_gateway_egress import parse_pid1_show
    invocation = os.environ.get("INVOCATION_ID", "")
    if not re.fullmatch(r"[0-9a-f]{32}", invocation):
        raise Refused("gateway apply lacks PID1 invocation")
    cgroup = "/system.slice/aegis-auto-gateway-apply.service"
    # Type=oneshot: PID1 reports the ExecStart process as MainPID and
    # ControlPID=0 (ControlPID is only ExecStartPre/Post/Stop processes).
    keys = ("ActiveState", "MainPID", "ControlPID", "ControlGroup", "FragmentPath",
            "InvocationID", "DropInPaths", "NeedDaemonReload")
    raw = run("systemctl", "show", "aegis-auto-gateway-apply.service",
              *(part for key in keys for part in ("-p", key)), timeout_s=2)
    observed = parse_pid1_show(raw, keys)
    if (observed != {"ActiveState": "activating", "MainPID": str(os.getpid()), "ControlPID": "0",
                     "ControlGroup": cgroup, "FragmentPath": str(APPLY_UNIT),
                     "InvocationID": invocation, "DropInPaths": "",
                     "NeedDaemonReload": "no"}
            or not any(line.split(":", 2)[-1] == cgroup for line in
                       Path("/proc/self/cgroup").read_text().splitlines())):
        raise Refused("gateway apply is not the installed PID1 generation")
    read_root_file(APPLY_UNIT, 65536)


def apply(config_path, state):
    cfg = config(config_path)  # All configuration refusal before network mutation.
    admitted = dict(cfg)
    admit_dedicated_host()
    # A dedicated gateway must have its independently verified client egress
    # deny bound to an empty PID1-owned slice before this controller may start
    # any listener. The slice/packet path is not yet qualified; refusing here
    # prevents a signed profile from turning the old partial helper into an
    # unguarded gateway.
    require_client_egress_guard(cfg)
    if not AUTHORITY_UNIT.is_file():
        raise Refused("installed gateway authority unit is required")
    if state.exists() or table_exists():
        raise Refused("existing gateway state or policy requires recovery review")
    if BOOT_RECOVERY_INTENT.exists() or BOOT_RECOVERY_INTENT.is_symlink():
        raise Refused("gateway apply found unfinished boot recovery")
    admit_lan_interfaces(cfg)
    cfg["generations"] = {e["interface"]: generation(e["interface"]) for e in cfg["lan"]}
    cfg["physical_anchors"] = {e["interface"]: stable_lan_topology(e["interface"])
                               for e in cfg["lan"]}
    if cfg["schema"] == 2:
        admit_bridge_port_scopes(cfg)
    cfg["status"] = "preparing_closed"
    cfg["owner_boot_id"] = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    cfg["config_path"] = str(config_path)
    cfg["source_hashes"] = source_hashes(cfg)
    if config(config_path) != admitted or source_hashes(cfg) != cfg["source_hashes"]:
        raise Refused("gateway configuration changed before closed policy installation")
    source_owned_lan_anchors(cfg)
    write_state(state, cfg)
    # nft -f is one kernel transaction. An uncertain failure retains the journal.
    run("nft", "-f", "-", input_text=closed_rules(cfg))
    cfg["policy_sha256"] = policy_projection()
    cfg["port_guard_sha256"] = port_guard_projection(dict(cfg, status="closed"))
    cfg["status"] = "closed"
    write_state(state, cfg)
    require_client_egress_guard(cfg, closed=True)


def boot_recover_pid1_self():
    """Accept only the installed one-shot boot recovery generation."""
    from aegis_gateway_egress import parse_pid1_show
    boot_recover_enabled()
    invocation = os.environ.get("INVOCATION_ID", "")
    if not re.fullmatch(r"[0-9a-f]{32}", invocation):
        raise Refused("gateway boot recovery lacks PID1 invocation")
    unit = "aegis-auto-gateway-boot-recover.service"
    # Type=oneshot: PID1 reports the ExecStart process as MainPID and
    # ControlPID=0 (ControlPID is only ExecStartPre/Post/Stop processes).
    keys = ("ActiveState", "MainPID", "ControlPID", "ControlGroup", "FragmentPath",
            "InvocationID", "NeedDaemonReload")
    observed = parse_pid1_show(run("systemctl", "show", unit,
        *(part for key in keys for part in ("-p", key)), timeout_s=2), keys)
    cgroup = "/system.slice/" + unit
    if (observed != {"ActiveState": "activating", "MainPID": str(os.getpid()), "ControlPID": "0",
                     "ControlGroup": cgroup, "FragmentPath": str(BOOT_RECOVER_UNIT),
                     "InvocationID": invocation, "NeedDaemonReload": "no"}
            or not any(line.split(":", 2)[-1] == cgroup for line in
                       Path("/proc/self/cgroup").read_text().splitlines())):
        raise Refused("gateway boot recovery is not its installed PID1 actor")
    read_root_file(BOOT_RECOVER_UNIT, 65536)


def boot_archive_path(nonce):
    if type(nonce) is not str or not re.fullmatch(r"[0-9a-f]{32}", nonce):
        raise Refused("gateway boot archive nonce malformed")
    return STATE.with_name(STATE.name + ".prior-boot." + nonce)


def boot_recovery_record(old_cfg, old_raw, nonce, status):
    if status not in ("preparing", "closed"):
        raise Refused("unknown gateway boot recovery phase")
    boot_archive_path(nonce)
    return {"schema": "aegis_b14_boot_recovery_v1", "status": status,
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "nonce": nonce, "state_path": str(STATE),
            "old_state_sha256": hashlib.sha256(old_raw).hexdigest(),
            "source_sha256": hashlib.sha256(json.dumps(old_cfg["source_hashes"],
                                               sort_keys=True).encode()).hexdigest(),
            "closed_rules_sha256": hashlib.sha256(closed_rules(old_cfg).encode("ascii")).hexdigest(),
            "controller_sha256": hashlib.sha256(read_root_file(CONTROLLER_SOURCE, 1 << 20)).hexdigest(),
            "unit_sha256": hashlib.sha256(read_root_file(BOOT_RECOVER_UNIT, 65536)).hexdigest()}


def read_boot_recovery_record(old_cfg, old_raw, nonce, *, archived=False):
    path = (BOOT_RECOVERY_INTENT.with_name(BOOT_RECOVERY_INTENT.name + ".retired." + nonce)
            if archived else BOOT_RECOVERY_INTENT)
    row = json.loads(read_root_file(path, 65536))
    if type(row) is not dict or row.get("status") not in ("preparing", "closed") or row != (
            boot_recovery_record(old_cfg, old_raw, nonce, row["status"])):
        raise Refused("gateway boot recovery intent source or phase changed")
    return row


def retire_boot_recovery_record(old_cfg, old_raw, nonce):
    row = read_boot_recovery_record(old_cfg, old_raw, nonce)
    if row["status"] != "closed" or table_exists(EMERGENCY):
        raise Refused("gateway boot recovery intent cannot retire before CLOSED")
    target = BOOT_RECOVERY_INTENT.with_name(BOOT_RECOVERY_INTENT.name + ".retired." + nonce)
    if target.exists() or target.is_symlink():
        raise Refused("gateway boot recovery intent archive collision")
    os.rename(BOOT_RECOVERY_INTENT, target)
    parent_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                        os.O_CLOEXEC)
    try:
        os.fsync(parent_fd)
    finally:
        os.close(parent_fd)


def preserve_prior_boot_state(raw, nonce):
    """Keep exact old state bytes before publishing a new boot generation."""
    return preserve_prior_boot_file(STATE, raw, nonce)


def preserve_prior_boot_file(path, raw, nonce):
    boot_archive_path(nonce)
    if path not in (STATE, CLIENT_STAGE, IDENTITY_STAGE):
        raise Refused("unknown gateway prior-boot archive source")
    target = path.with_name(path.name + ".prior-boot." + nonce)
    if target.exists() or target.is_symlink():
        if read_root_file(target, 65536) != raw:
            raise Refused("gateway prior-boot archive changed")
        return target
    fd, temp = tempfile.mkstemp(prefix=".gateway-boot-archive-", dir=target.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if target.exists() or target.is_symlink():
            raise Refused("gateway prior-boot archive appeared during write")
        os.rename(temp, target)
        parent_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    if read_root_file(target, 65536) != raw:
        raise Refused("gateway prior-boot archive readback changed")
    return target


def rebind_cold_stage_journals(cfg):
    """Re-seal exact installed drop-ins without retaining a prior boot owner."""
    boot = cfg["owner_boot_id"]
    prior = json.loads(read_root_file(boot_archive_path(cfg["boot_recovery_nonce"]), 65536))
    previous_boot = prior.get("owner_boot_id")
    if (type(previous_boot) is not str or previous_boot == boot or
            not re.fullmatch(r"[0-9a-f-]{36}", previous_boot)):
        raise Refused("gateway staged unit prior boot lineage changed")
    baseline = dedicated_client_baseline()
    if not all(path.exists() and not path.is_symlink() for path in
               (CLIENT_STAGE, IDENTITY_STAGE, CLIENT_DROPIN, CLIENT_CONFIG_DROPIN,
                IDENTITY_DROPIN)):
        raise Refused("gateway reboot lacks complete staged unit ownership")
    sidecar = signed_sidecar()
    custody = identity_directory_custody(sidecar["identity_dir"])
    specs = ((IDENTITY_STAGE, IDENTITY_DROPIN,
              render_identity_write_dropin(sidecar["identity_dir"]),
              "aegis-auto-gateway-identity.service"),
             (CLIENT_STAGE, CLIENT_DROPIN,
              read_root_file(CLIENT_DROPIN_SOURCE, 65536), "aegis-client.service"))
    for journal_path, leaf, payload, unit in specs:
        raw = read_root_file(journal_path, 65536)
        row = json.loads(raw)
        identity = journal_path == IDENTITY_STAGE
        identity_keys = {"schema", "status", "boot_id", "identity_dir", "identity_dev",
                         "identity_ino", "identity_ctime_ns", "identity_roster",
                         "parent_created", "unit_sha256", "dropin_sha256",
                         "sidecar_sha256", "config_sha256", "parent_dev", "parent_ino",
                         "temp_name"}
        client_keys = {"schema", "status", "boot_id", "parent_dev", "parent_ino",
                       "baseline", "baseline_proof", "unit_sha256", "sandbox_sha256",
                       "command_sha256", "config_sha256", "sidecar_sha256",
                       "sandbox_temp", "command_temp"}
        if (type(row) is not dict or set(row) != (identity_keys if identity else client_keys)
                or row.get("schema") != (
                "aegis_b14_identity_stage_v1" if identity else "aegis_b14_client_stage_v1")
                or row.get("status") != "ready"
                or row.get("boot_id") not in (previous_boot, boot)
                or (identity and row.get("parent_created") is not False)):
            raise Refused("gateway staged unit boot journal changed")
        archive = journal_path.with_name(journal_path.name + ".prior-boot." +
                                         cfg["boot_recovery_nonce"])
        if row["boot_id"] == boot:
            old = json.loads(read_root_file(archive, 65536))
            if old.get("boot_id") != previous_boot or dict(old, boot_id=boot) != row:
                raise Refused("gateway staged unit rebinding archive changed")
        if (row.get("config_sha256") != hashlib.sha256(
                read_root_file(CONFIG_PATH, 65536)).hexdigest()
                or row.get("sidecar_sha256") != hashlib.sha256(
                    read_root_file(SIGNED_GATEWAY_PATH, 4096)).hexdigest()
                or (not identity and row.get("baseline") != baseline)):
            raise Refused("gateway staged unit source or baseline changed")
        if identity:
            # Same physical directory (dev/inode), as renewal and closing bind
            # it. Its ctime and roster legitimately move while the identity
            # writer runs (temp entries, online renewal files); the live roster
            # and member custody are validated by identity_directory_custody.
            if ((row.get("identity_dev"), row.get("identity_ino")) != tuple(custody[:2])
                    or row.get("identity_dir") != sidecar["identity_dir"]
                    or row.get("unit_sha256") != hashlib.sha256(
                        read_root_file(IDENTITY_UNIT, 65536)).hexdigest()
                    or row.get("dropin_sha256") != hashlib.sha256(payload).hexdigest()):
                raise Refused("gateway identity stage physical custody changed")
        else:
            if (row.get("unit_sha256") != hashlib.sha256(
                    read_root_file(CLIENT_UNIT, 65536)).hexdigest()
                    or row.get("sandbox_sha256") != hashlib.sha256(payload).hexdigest()
                    or row.get("command_sha256") != hashlib.sha256(
                        render_gateway_client_exec_dropin(cfg)).hexdigest()
                    or row.get("baseline_proof") != safe_baseline_client(cfg)):
                raise Refused("gateway client stage source changed")
        parent = leaf.parent
        info = parent.lstat()
        expected_names = ({IDENTITY_DROPIN.name} if identity else
                          {CLIENT_DROPIN.name, CLIENT_CONFIG_DROPIN.name})
        if (parent.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o755
                or (info.st_dev, info.st_ino) != (row.get("parent_dev"), row.get("parent_ino"))
                or set(os.listdir(parent)) != expected_names):
            raise Refused("gateway staged unit parent or roster changed")
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            leaves = ((leaf, payload),) if identity else (
                (CLIENT_DROPIN, payload),
                (CLIENT_CONFIG_DROPIN, render_gateway_client_exec_dropin(cfg)))
            if any((observed := staged_leaf_read(fd, target.name, info.st_dev,
                                                  len(data))) is None or observed[0] != data or
                   observed[2] != 1 for target, data in leaves):
                raise Refused("gateway staged unit leaf changed")
        finally:
            os.close(fd)
        expected_paths = " ".join(str(parent / name) for name in sorted(expected_names))
        if closing_pid1_projection(unit) != {"DropInPaths": expected_paths,
                                             "NeedDaemonReload": "no"}:
            raise Refused("gateway staged unit PID1 generation changed")
        if row["boot_id"] != boot:
            preserve_prior_boot_file(journal_path, raw, cfg["boot_recovery_nonce"])
            row["boot_id"] = boot
            write_state(journal_path, row)


def refresh_cold_private_view(cfg):
    """Retain an old copied grant view; publish only this boot's CLOSED copy."""
    if cfg.get("status") != "closed" or cfg.get("owner_boot_id") != Path(
            "/proc/sys/kernel/random/boot_id").read_text().strip():
        raise Refused("private view refresh requires current-boot CLOSED state")
    nonce = cfg.get("boot_recovery_nonce")
    boot_archive_path(nonce)
    if not VIEW_JOURNAL.exists() and not VIEW_JOURNAL.is_symlink():
        if VIEW_ROOT.exists() or VIEW_ROOT.is_symlink():
            raise Refused("gateway private view exists without journal")
        stage_private_view(cfg)
    else:
        row = json.loads(read_root_file(VIEW_JOURNAL, 65536))
        if row.get("boot_id") != cfg["owner_boot_id"] or row.get("status") != "ready":
            archive_private_view()
            row = json.loads(read_root_file(VIEW_JOURNAL, 65536))
            if row.get("status") != "retired":
                raise Refused("prior-boot private view did not retire")
            target = VIEW_JOURNAL.with_name(VIEW_JOURNAL.name + ".prior-boot." +
                                            nonce + "." + secrets.token_hex(12))
            if target.exists() or target.is_symlink():
                raise Refused("prior-boot private view journal archive collided")
            os.rename(VIEW_JOURNAL, target)
            parent_fd = os.open(VIEW_JOURNAL.parent, os.O_RDONLY | os.O_DIRECTORY |
                                os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
            stage_private_view(cfg)
    row = verify_private_view()
    expected, _sources = private_view_payloads(cfg)
    if row["members"]["gateway-b14.json"]["view_sha256"] != hashlib.sha256(
            expected["gateway-b14.json"]).hexdigest():
        raise Refused("gateway private view retained stale grant state")


def cold_boot_state_admission(cfg, raw, boot):
    """Prove old topology and baseline before discarding stale grant state."""
    if (type(cfg) is not dict or cfg.get("status") not in
            ("preparing_closed", "closed", "preparing_active", "active")
            or cfg.get("config_path") != str(CONFIG_PATH)
            or type(cfg.get("owner_boot_id")) is not str
            or not re.fullmatch(r"[0-9a-f-]{36}", cfg["owner_boot_id"])
            or cfg["owner_boot_id"] == boot
            or cfg.get("source_hashes") != source_hashes(cfg)
            or config(CONFIG_PATH) != {key: cfg[key] for key in
               ("schema", "lan", "listen_port", "client_config", "ip_families")}
            ):
        raise Refused("prior-boot gateway owner, source or topology changed")
    source_owned_lan_anchors(cfg)
    if cfg.get("schema") == 2:
        admit_bridge_port_scopes(cfg)
    row = read_emergency_intent(cfg)
    if (row["status"] != "ready" or row["state_sha256"] != hashlib.sha256(raw).hexdigest()
            or not table_exists(EMERGENCY)):
        raise Refused("prior-boot gateway lacks current-boot emergency owner")
    emergency_policy_pair(cfg)
    admit_lan_interfaces(cfg)
    rules, routes = route_readback()
    if owned_route_rule(rules) or routes.strip():
        raise Refused("prior-boot gateway retained or inherited marked routing")
    baseline = cfg.get("sysctl_baseline")
    if baseline is not None:
        paths = sysctl_paths(cfg)
        if (type(baseline) is not dict or set(baseline) != set(paths)
                or any(value not in ("0", "1", "2") or
                       paths[key].read_text().strip() != value
                       for key, value in baseline.items())):
            raise Refused("prior-boot forwarding sysctl baseline changed")
    elif cfg["status"] in ("preparing_active", "active"):
        raise Refused("prior-boot active state lacks forwarding baseline")
    return row, {item["interface"]: generation(item["interface"]) for item in cfg["lan"]}


def cold_boot_retirement_admission(cfg, boot):
    """Reprove current-boot CLOSED source, LAN scope and complete topology."""
    if (cfg.get("status") != "closed" or cfg.get("owner_boot_id") != boot
            or cfg.get("source_hashes") != source_hashes(cfg)
            or config(CONFIG_PATH) != {key: cfg[key] for key in
               ("schema", "lan", "listen_port", "client_config", "ip_families")}):
        raise Refused("gateway CLOSED retirement source or boot changed")
    source_owned_lan_anchors(cfg)
    if cfg.get("schema") == 2:
        admit_bridge_port_scopes(cfg)
    admit_lan_interfaces(cfg)
    if {item["interface"]: generation(item["interface"]) for item in cfg["lan"]} != cfg.get(
            "generations"):
        raise Refused("gateway LAN generation changed before emergency retirement")


def recover_cold_boot(state):
    """Rebuild only CLOSED policy under an earlier independent emergency deny."""
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    raw = read_root_file(state, 65536)
    cfg = json.loads(raw)
    if cfg.get("owner_boot_id") == boot:
        if cfg.get("status") != "closed" or cfg.get("source_hashes") != source_hashes(cfg):
            raise Refused("current-boot recovery is not CLOSED")
        nonce = cfg.get("boot_recovery_nonce")
        if nonce is not None:
            archive = boot_archive_path(nonce)
            old_raw = read_root_file(archive, 65536)
            if hashlib.sha256(old_raw).hexdigest() != cfg.get(
                    "boot_recovered_from_sha256"):
                raise Refused("gateway prior-boot archive lineage changed")
            old_cfg = json.loads(old_raw)
            if BOOT_RECOVERY_INTENT.exists() or BOOT_RECOVERY_INTENT.is_symlink():
                row = read_boot_recovery_record(old_cfg, old_raw, nonce)
                if row["status"] == "preparing":
                    row["status"] = "closed"
                    write_state(BOOT_RECOVERY_INTENT, row)
            else:
                if read_boot_recovery_record(old_cfg, old_raw, nonce,
                                             archived=True)["status"] != "closed":
                    raise Refused("gateway boot recovery retirement lineage changed")
        closed_policy_pair(cfg, allow_emergency=table_exists(EMERGENCY))
        if nonce is not None:
            rebind_cold_stage_journals(cfg)
            refresh_cold_private_view(cfg)
        cold_boot_retirement_admission(cfg, boot)
        retire_emergency(cfg)
        require_client_egress_guard(cfg, closed=True)
        if nonce is not None and (BOOT_RECOVERY_INTENT.exists() or
                                  BOOT_RECOVERY_INTENT.is_symlink()):
            retire_boot_recovery_record(old_cfg, old_raw, nonce)
        return
    # The ordinary data actor must still be inactive in its exact flat slice.
    require_client_egress_guard(cfg, boot=True)
    row, new_generations = cold_boot_state_admission(cfg, raw, boot)
    archive = preserve_prior_boot_state(raw, row["nonce"])
    if hashlib.sha256(read_root_file(archive, 65536)).hexdigest() != row["state_sha256"]:
        raise Refused("gateway prior-boot archive differs from emergency owner")
    candidate = dict(cfg, status="closed", owner_boot_id=boot,
                     generations=new_generations,
                     boot_recovery_nonce=row["nonce"],
                     boot_recovered_from_sha256=row["state_sha256"])
    candidate.pop("sysctl_baseline", None)
    candidate.pop("lease_until_monotonic_ns", None)
    candidate.pop("lease_boot_id", None)
    if BOOT_RECOVERY_INTENT.exists() or BOOT_RECOVERY_INTENT.is_symlink():
        intent = read_boot_recovery_record(cfg, raw, row["nonce"])
        if intent["status"] != "preparing":
            raise Refused("gateway prior-boot recovery phase changed")
    else:
        if table_exists():
            raise Refused("normal gateway table predates boot recovery intent")
        write_state(BOOT_RECOVERY_INTENT,
                    boot_recovery_record(cfg, raw, row["nonce"], "preparing"))
    if not table_exists():
        run("nft", "-f", "-", input_text=closed_rules(candidate), timeout_s=2)
    candidate["policy_sha256"] = policy_projection()
    candidate["port_guard_sha256"] = port_guard_projection(candidate)
    closed_policy_pair(candidate, allow_emergency=True)
    if {item["interface"]: generation(item["interface"]) for item in candidate["lan"]} != new_generations:
        raise Refused("gateway LAN generation changed during CLOSED rebuild")
    write_state(state, candidate)
    intent = read_boot_recovery_record(cfg, raw, row["nonce"])
    intent["status"] = "closed"
    write_state(BOOT_RECOVERY_INTENT, intent)
    closed_policy_pair(candidate, allow_emergency=True)
    rebind_cold_stage_journals(candidate)
    refresh_cold_private_view(candidate)
    cold_boot_retirement_admission(candidate, boot)
    retire_emergency(candidate)
    require_client_egress_guard(candidate, closed=True)
    retire_boot_recovery_record(cfg, raw, row["nonce"])


def recover_closed_apply(state):
    """Complete only a source-proven closed nft apply after an interrupted one.

    A failed nft batch is atomic, but its outcome may be uncertain to the
    caller. Never infer ownership from the table name or a failed journal.
    This recovery neither starts the listener nor admits a client flow.
    """
    state_raw = read_root_file(state, 65536)
    cfg = json.loads(state_raw)
    if cfg.get("status") != "preparing_closed" or "sysctl_baseline" in cfg:
        raise Refused("only an interrupted closed apply can use this recovery")
    if cfg.get("config_path") != str(CONFIG_PATH):
        raise Refused("interrupted gateway config path changed")
    if source_hashes(cfg) != cfg.get("source_hashes") or config(Path(cfg["config_path"])) != {
            key: cfg[key] for key in ("schema", "lan", "listen_port",
                                 "client_config", "ip_families")}:
        raise Refused("interrupted gateway source or configuration changed")
    if {item["interface"]: generation(item["interface"]) for item in cfg["lan"]} != cfg.get("generations"):
        raise Refused("interrupted gateway interface generation changed")
    require_client_egress_guard(cfg, preparing=True)
    reconcile_preparing_emergency(cfg, state_raw)
    rules, routes = route_readback()
    if owned_route_rule(rules) or routes.strip():
        raise Refused("interrupted closed apply has a marked route")
    if not table_exists():
        run("nft", "-f", "-", input_text=closed_rules(cfg))
    import aegis_gateway_policy_verify as verifier
    candidate = dict(cfg, status="closed")
    projections = []
    for _ in range(2):
        nft = json.loads(run("nft", "-j", "list", "table", "inet", TABLE))
        text = run("nft", "-a", "list", "set", "inet", TABLE, "live_ifindex").encode()
        if verifier.structure(nft, candidate) or verifier.exact_text_members(text):
            raise Refused("interrupted gateway policy is not exactly closed")
        from aegis_gateway_egress import verify_egress_readback
        verify_egress_readback(nft,
                              run("nft", "-a", "list", "table", "inet", TABLE).encode("ascii"),
                              candidate, egress_pins(candidate))
        projections.append(verifier.projection(nft))
    if projections[0] != projections[1]:
        raise Refused("interrupted gateway policy changed during readback")
    cfg["policy_sha256"] = projections[1]
    cfg["port_guard_sha256"] = port_guard_projection(candidate)
    cfg["status"] = "closed"
    write_state(state, cfg)
    closed_policy_pair(cfg, allow_emergency=True)
    retire_emergency(cfg)
    require_client_egress_guard(cfg, closed=True)


def close(state, *, emergency=True):
    if not state.exists():
        raise Refused("no owned gateway state")
    cfg = json.loads(read_root_file(state, 65536))
    if cfg.get("status") not in ("preparing_closed", "closed", "preparing_active", "active"):
        raise Refused("unknown gateway state")
    if cfg["status"] == "preparing_active":
        rollback_partial_activation(cfg, state)
        return
    if table_exists():
        # A lost/replaced LAN member is a reason to revoke a lease, not a
        # reason to leave the active kernel table uncloseable. The full
        # source-owned policy is still checked before the CLOSED update.
        # emergency=False is the periodic-proof close: refuse, install the
        # ordinary CLOSED table when it still verifies, and do not add the
        # independent deny. The blocking default stays emergency=True.
        verify_owned_policy(cfg, allow_expired=True,
                            allow_changed_generation=True,
                            emergency=emergency)
        run("nft", "-f", "-", input_text=closed_update(cfg))
    else:
        run("nft", "-f", "-", input_text=closed_rules(cfg))
    if "sysctl_baseline" in cfg:
        restore_route(cfg)
    cfg.pop("lease_until_monotonic_ns", None)
    cfg.pop("lease_boot_id", None)
    cfg["policy_sha256"] = policy_projection()
    cfg["port_guard_sha256"] = port_guard_projection(dict(cfg, status="closed"))
    cfg["status"] = "closed"
    write_state(state, cfg)


def rebind_closed_lan_generation(cfg, state):
    """Rebind only a source-identical LAN under both CLOSED kernel guards.

    The old ACK and timed membership were retired by close(). No active or
    prior-boot generation can use this path. A fresh live client PolicyACK is
    still required before the following activation transaction.
    """
    if (cfg.get("status") != "closed" or cfg.get("owner_boot_id") !=
            Path("/proc/sys/kernel/random/boot_id").read_text().strip() or
            "lease_until_monotonic_ns" in cfg or "lease_boot_id" in cfg or
            "sysctl_baseline" in cfg):
        raise Refused("LAN generation rebind requires current-boot CLOSED state")
    closed_policy_pair(cfg)
    if live_source_hashes(cfg) != cfg.get("source_hashes"):
        raise Refused("LAN generation rebind source changed")
    source_owned_lan_anchors(cfg)
    admit_lan_interfaces(cfg)
    new = {item["interface"]: generation(item["interface"]) for item in cfg["lan"]}
    if new != cfg["generations"]:
        cfg["generations"] = new
        source_owned_lan_anchors(cfg)
        admit_lan_interfaces(cfg)
        if new != {item["interface"]: generation(item["interface"])
                   for item in cfg["lan"]}:
            raise Refused("LAN generation changed during CLOSED rebind")
        write_state(state, cfg)
        closed_policy_pair(cfg)
    return cfg


def live_client_peer(peer):
    """Bind the helper lease to the installed client process, not a receipt.

    Identity is the pidfd of the SO_PEERCRED process plus its PID1 unit
    generation: the exact aegisgateway.slice/aegis-client.service cgroup, the
    unit's MainPID and InvocationID, its verified drop-ins and a capless,
    non-root status. /proc/<pid>/exe is not consulted: reading it for the
    uid-separated client would need CAP_SYS_PTRACE in the authority.
    """
    pid, uid, gid = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    try:
        account = pwd.getpwnam(DATA_USER)
    except KeyError as error:
        raise Refused("gateway data account is unavailable") from error
    expected_uid, expected_gid = account.pw_uid, account.pw_gid
    if (pid <= 1 or expected_uid == 0 or expected_gid == 0
            or uid != expected_uid or gid != expected_gid):
        raise Refused("gateway authority peer must be the dedicated data client")
    pidfd = os.pidfd_open(pid)
    try:
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        stat_line = Path(f"/proc/{pid}/stat").read_text()
        start = int(stat_line[stat_line.rfind(")") + 2:].split()[19])
        if read_root_file(CLIENT_DROPIN, 65536) != read_root_file(CLIENT_DROPIN_SOURCE, 65536):
            raise Refused("gateway client sandbox differs from source-owned unit")
        installed = json.loads(read_root_file(STATE, 65536))
        if read_root_file(CLIENT_CONFIG_DROPIN, 65536) != render_gateway_client_exec_dropin(installed):
            raise Refused("gateway client PID1 command differs from signed source")
        unit = client_unit_identity(pid)
        require_loaded_nonroot_client()
        require_capless_client_status(Path(f"/proc/{pid}/status").read_text(),
                                      expected_uid, expected_gid)
        stat_after = Path(f"/proc/{pid}/stat").read_text()
        if (start <= 0 or poller.poll(0) or
                int(stat_after[stat_after.rfind(")") + 2:].split()[19]) != start or
                client_unit_identity(pid) != unit):
            raise Refused("gateway authority PID changed")
    except BaseException:
        os.close(pidfd)
        raise
    return pid, start, pidfd


def client_unit_identity(pid):
    """The exact running client unit generation whose main process is pid."""
    cgroup = Path(f"/proc/{pid}/cgroup").read_text()
    if not any(line.split(":", 2)[-1] == "/aegisgateway.slice/aegis-client.service"
               for line in cgroup.splitlines()):
        raise Refused("gateway authority peer is outside installed client unit")
    from aegis_gateway_egress import parse_pid1_show
    keys = ("ActiveState", "MainPID", "ControlGroup", "DropInPaths", "InvocationID",
            "FragmentPath")
    unit = parse_pid1_show(run("systemctl", "show", "aegis-client.service",
                               *(part for key in keys for part in ("-p", key)),
                               timeout_s=1), keys)
    if (unit["ActiveState"] != "active" or unit["MainPID"] != str(pid)
            or unit["ControlGroup"] != "/aegisgateway.slice/aegis-client.service"
            or not re.fullmatch(r"[0-9a-f]{32}", unit["InvocationID"])
            or unit["FragmentPath"] != str(CLIENT_UNIT)
            or set(unit["DropInPaths"].split()) != {
                str(CLIENT_DROPIN), str(CLIENT_CONFIG_DROPIN)}):
        raise Refused("gateway client is not the exact PID1 sandbox generation")
    return unit


def publish_private_client_socket(path):
    """Only the dedicated data account may open a root helper's private socket.

    The authority and broker units run as root with Group=aegis-gateway, so
    the socket (and the authority's RuntimeDirectory) are created with that
    group by the kernel/PID1; no CAP_CHOWN or CAP_FOWNER is needed. The
    parent is root:aegis-gateway 0710 and the socket root:aegis-gateway 0660,
    and the group holds only the data account, so access is unchanged.
    """
    account = pwd.getpwnam(DATA_USER)
    if account.pw_uid == 0 or account.pw_gid == 0:
        raise Refused("gateway helper socket needs a non-root data identity")
    if os.getegid() != account.pw_gid:
        raise Refused("gateway helper must run with the data account group")
    members = [name for name in grp.getgrgid(account.pw_gid).gr_mem if name != DATA_USER]
    members += [row.pw_name for row in pwd.getpwall()
                if row.pw_gid == account.pw_gid and row.pw_name != DATA_USER]
    if members:
        raise Refused("gateway data group has foreign members")
    parent = path.parent.lstat()
    leaf = path.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0
            or parent.st_gid != account.pw_gid
            or stat.S_IMODE(parent.st_mode) != 0o710
            or not stat.S_ISSOCK(leaf.st_mode) or leaf.st_uid != 0
            or leaf.st_gid != account.pw_gid or leaf.st_nlink != 1):
        raise Refused("gateway helper socket ancestry changed")
    os.chmod(path, 0o660)  # owner root: no CAP_FOWNER needed
    after = path.lstat()
    if (not stat.S_ISSOCK(after.st_mode)
            or (after.st_dev, after.st_ino) != (leaf.st_dev, leaf.st_ino)
            or after.st_uid != 0 or after.st_gid != account.pw_gid
            or stat.S_IMODE(after.st_mode) != 0o660 or after.st_nlink != 1):
        raise Refused("gateway helper socket publication changed")


def require_capless_client_status(raw, expected_uid=None, expected_gid=None):
    """Reject all retained network-admin capabilities and privilege regain."""
    if type(raw) is not str or len(raw) > 65536:
        raise Refused("gateway client process status unavailable")
    values = {}
    for line in raw.splitlines():
        key, _, value = line.partition(":")
        if key in ("Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs"):
            if key in values:
                raise Refused("gateway client process status duplicated")
            values[key] = value.strip()
    if expected_uid is None:
        try:
            account = pwd.getpwnam(DATA_USER)
            expected_uid = account.pw_uid
            expected_gid = account.pw_gid
        except KeyError as error:
            raise Refused("gateway data account is unavailable") from error
    if expected_uid == 0 or expected_gid is None or expected_gid == 0:
        raise Refused("gateway data identity cannot be root")
    if (set(values) != {"Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd",
                        "CapAmb", "NoNewPrivs"}
            or values["Uid"].split() != [str(expected_uid)] * 4
            or values["Gid"].split() != [str(expected_gid)] * 4
            or values["Groups"].split() not in ([], [str(expected_gid)])
            or any(not re.fullmatch(r"0{16}", values[key]) for key in
                   ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
            or values["NoNewPrivs"] != "1"):
        raise Refused("gateway client retains privileges or can regain them")


def own_pid1_actor(unit_name, unit_path, cgroup):
    """A private socket is published only by its exact installed PID1 actor."""
    from aegis_gateway_egress import parse_pid1_show
    invocation = os.environ.get("INVOCATION_ID", "")
    if not re.fullmatch(r"[0-9a-f]{32}", invocation):
        raise Refused("gateway socket actor lacks PID1 invocation")
    raw = run("systemctl", "show", unit_name, "-p", "ActiveState", "-p",
              "MainPID", "-p", "ControlGroup", "-p", "FragmentPath", "-p",
              "InvocationID", timeout_s=1)
    observed = parse_pid1_show(raw, ("ActiveState", "MainPID", "ControlGroup",
                                     "FragmentPath", "InvocationID"))
    if (observed != {"ActiveState": "active", "MainPID": str(os.getpid()),
                     "ControlGroup": cgroup, "FragmentPath": str(unit_path),
                     "InvocationID": invocation}
            or not any(line.split(":", 2)[-1] == cgroup for line in
                       Path("/proc/self/cgroup").read_text().splitlines())):
        raise Refused("gateway private socket actor differs from PID1 generation")
    read_root_file(unit_path, 65536)


def own_pid1_identity_writer():
    from aegis_gateway_egress import parse_pid1_show
    invocation = os.environ.get("INVOCATION_ID", "")
    if not re.fullmatch(r"[0-9a-f]{32}", invocation):
        raise Refused("gateway identity writer lacks PID1 invocation")
    cgroup = "/aegisgateway.slice/aegis-auto-gateway-identity.service"
    raw = run("systemctl", "show", "aegis-auto-gateway-identity.service",
              "-p", "ActiveState", "-p", "MainPID", "-p", "ControlPID", "-p", "ControlGroup",
              "-p", "FragmentPath", "-p", "InvocationID", "-p", "DropInPaths",
              "-p", "NeedDaemonReload", timeout_s=1)
    # Type=oneshot ExecStart: MainPID is this process, ControlPID is 0.
    observed = parse_pid1_show(raw, ("ActiveState", "MainPID", "ControlPID", "ControlGroup",
                                     "FragmentPath", "InvocationID", "DropInPaths",
                                     "NeedDaemonReload"))
    if (observed != {"ActiveState": "activating", "MainPID": str(os.getpid()), "ControlPID": "0",
                     "ControlGroup": cgroup, "FragmentPath": str(IDENTITY_UNIT),
                     "InvocationID": invocation, "DropInPaths": str(IDENTITY_DROPIN),
                     "NeedDaemonReload": "no"}
            or not any(line.split(":", 2)[-1] == cgroup for line in
                       Path("/proc/self/cgroup").read_text().splitlines())):
        raise Refused("gateway identity writer differs from PID1 generation")
    read_root_file(IDENTITY_UNIT, 65536)


def renew_identity_closed(state):
    """Delegate due renewal only while every B-14 data path remains CLOSED."""
    own_pid1_identity_writer()
    cfg = json.loads(read_root_file(state, 65536))
    if cfg.get("status") != "closed" or "lease_until_monotonic_ns" in cfg:
        raise Refused("gateway identity writer requires a settled closed policy")
    verify_owned_policy(cfg)
    dedicated_client_baseline()
    for unit in ("aegis-auto-gateway-authority.service",
                 "aegis-auto-gateway-sockets.service"):
        if run("systemctl", "show", unit, "-pActiveState", "--value").strip() != "inactive":
            raise Refused("gateway identity writer requires stopped socket actors")
    sidecar = signed_sidecar()
    identity = sidecar["identity_dir"]
    before = identity_directory_custody(identity)
    if read_root_file(IDENTITY_DROPIN, 65536) != render_identity_write_dropin(identity):
        raise Refused("gateway identity writer unit path differs from protected sidecar")
    inspection = json.loads(run(str(CLIENT_EXE), "device", "bundle-inspect",
                                "--bundle-dir", sidecar["bundle_dir"], "--json"))
    capability = inspection.get("gateway_capability")
    if (inspection.get("schema") != "aegis_device_bundle_v5"
            or inspection.get("product_mode") != "gateway-lan"
            or inspection.get("profile_sha256") != sidecar["profile_sha256"]
            or type(capability) is not dict
            or capability.get("scope_sha256") != scope_sha256(cfg)):
        raise Refused("gateway identity writer signed scope differs")
    # This CLI resumes the exact saved response first, then renews only when
    # due. Discard all output: no invitation, key or private identity fact is
    # stored in the controller journal. Failure retains the CLOSED nft table.
    try:
        result = subprocess.run((str(CLIENT_EXE), "device", "renew",
                                 "--identity-dir", identity, "--bundle-dir",
                                 sidecar["bundle_dir"], "--if-due"),
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=120, check=False)
    except subprocess.TimeoutExpired as error:
        raise Refused("gateway identity renewal exceeded its bound") from error
    if result.returncode:
        raise Refused("gateway identity renewal failed; closed state retained")
    after = identity_directory_custody(identity)
    if before[:2] != after[:2]:
        raise Refused("gateway identity directory replaced during renewal")
    ready = json.loads(run(str(CLIENT_EXE), "device", "bundle-ready",
                           "--bundle-dir", sidecar["bundle_dir"],
                           "--identity-dir", identity, "--device-id",
                           sidecar["device_id"], timeout_s=10))
    if (ready.get("schema") != "aegis_device_bundle_ready_v1"
            or ready.get("profile_sha256") != sidecar["profile_sha256"]
            or ready.get("device_id") != sidecar["device_id"]
            or ready.get("local_only") is not True):
        raise Refused("gateway renewed identity is not locally ready")
    verify_owned_policy(cfg)
    dedicated_client_baseline()


# --- cheap lease renewal ------------------------------------------------------
# A 200 ms heartbeat renews a 500 ms kernel lease. Every renewal re-verifies
# only what can change between full admissions: the client process and cgroup,
# the nft ruleset generation (any foreign or unexpected commit forces a full
# check) and route/link/address events. A full source/topology/policy
# re-admission runs every FULL_RECHECK_SECONDS and on any such change. A
# periodic proof runs beside the heartbeat; the lease itself is renewed
# in-process through libnftables. An event on a gateway interface, or a
# foreign commit, stays on the blocking path. A foreign commit is proved
# before any lease extension. Events on other interfaces are drained and
# ignored. The periodic proof refuses rather than installing an emergency
# table, and the close that follows that refusal does not install one
# either. The proof may not run longer than PROOF_DEADLINE_SECONDS.
FULL_RECHECK_SECONDS = 30.0
PROOF_DEADLINE_SECONDS = 2.0
# One nft batch, or one generation read. Heartbeat and the proof worker
# flock the state file on two descriptors; transient EAGAIN is retried,
# while contention beyond this budget refuses the renewal.
LEASE_LOCK_WAIT_SECONDS = 0.5
# While the authority is listening, queue a client that BindsTo stopped
# with success. Active and deactivating are retried, not declined.
LISTENER_REQUEUE_SECONDS = 2.0
# RestartSteps and RestartMaxDelaySec exist only on systemd 254 and later.
SYSTEMD_RESTART_STEPS = 254


def assessment_lock_present():
    return ASSESSMENT_LOCK.exists() or ASSESSMENT_LOCK.is_symlink()
NETLINK_NETFILTER = 12
NFNL_SUBSYS_NFTABLES = 10
NFT_MSG_GETGEN = 16
NFT_MSG_NEWGEN = 15
NFTA_GEN_ID = 1
# LINK, IPV4_IFADDR, IPV4_ROUTE, IPV4_RULE, IPV6_IFADDR, IPV6_ROUTE
ROUTE_EVENT_GROUPS = 0x1 | 0x10 | 0x40 | 0x80 | 0x100 | 0x400


class NftGeneration:
    """The kernel nf_tables ruleset generation over one NETLINK_NETFILTER socket."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
        self.sock.settimeout(0.25)
        self.seq = 0

    def read(self):
        self.seq = (self.seq + 1) & 0xffffffff
        message_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETGEN
        body = struct.pack("=BBH", 0, 0, 0)
        self.sock.send(struct.pack("=IHHII", 16 + len(body), message_type, 1, self.seq, 0) + body)
        data = self.sock.recv(65536)
        if len(data) < 20:
            raise Refused("nft generation reply truncated")
        length, kind, _flags, seq, _pid = struct.unpack_from("=IHHII", data)
        if (seq != self.seq or length > len(data) or
                kind != (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWGEN):
            raise Refused("nft generation reply changed")
        offset = 20
        while offset + 4 <= length:
            attr_len, attr_type = struct.unpack_from("=HH", data, offset)
            if attr_len < 4 or offset + attr_len > length:
                break
            if attr_type & 0x3fff == NFTA_GEN_ID and attr_len == 8:
                return struct.unpack_from(">I", data, offset + 4)[0]
            offset += (attr_len + 3) & ~3
        raise Refused("nft generation attribute missing")

    def close(self):
        self.sock.close()


# rtnetlink. A message that names only an interface outside the gateway
# scope is not a reason to put the full proof on the ALIVE path. Table
# 45014 and the main-table default are always relevant: the TPROXY route
# and the uplink default are not identified by the LAN ifindex, and a WAN
# device would otherwise hide them until the periodic proof. Anything we
# cannot attribute (our fwmark rule, lo, a short read, an overrun, a compat
# table id without RTA_TABLE, a table id that disagrees with itself) stays
# relevant.
RTM_NEWLINK, RTM_DELLINK = 16, 17
RTM_NEWADDR, RTM_DELADDR = 20, 21
RTM_NEWROUTE, RTM_DELROUTE = 24, 25
RTM_NEWRULE, RTM_DELRULE = 32, 33
IFLA_IFNAME = 3
IFA_LABEL = 3
RTA_IIF, RTA_OIF = 3, 4
RTA_TABLE = 15
FRA_IIFNAME, FRA_OIFNAME = 3, 17
RT_TABLE_UNSPEC, RT_TABLE_COMPAT, RT_TABLE_MAIN = 0, 252, 254
_OWNED_ROUTE_TABLE = int(ROUTE_TABLE)


def _nl_attrs(blob, start):
    """Netlink attributes. None means the trailer is not well-formed."""
    found = []
    offset = start
    while offset + 4 <= len(blob):
        attr_len, attr_type = struct.unpack_from("=HH", blob, offset)
        if attr_len < 4 or offset + attr_len > len(blob):
            return None
        found.append((attr_type & 0x3fff, blob[offset + 4:offset + attr_len]))
        offset += (attr_len + 3) & ~3
    return found


def _event_messages(data):
    """Datagram messages. None means the buffer is not a complete sequence."""
    if not data:
        return None
    messages = []
    offset = 0
    while offset + 16 <= len(data):
        length, kind, _flags, _seq, _pid = struct.unpack_from("=IHHII", data, offset)
        if length < 16 or offset + length > len(data):
            return None
        messages.append((kind, data[offset + 16:offset + length]))
        offset += (length + 3) & ~3
    if not messages or offset < len(data):
        return None
    return messages


def _attr_name(payload):
    raw = payload.split(b"\0", 1)[0]
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not text or not IFACE.fullmatch(text):
        return None
    return text


def _attr_index(payload):
    if len(payload) < 4:
        return None
    value = struct.unpack_from("=I", payload)[0]
    if value <= 0:
        return None
    return value


def _route_table_id(payload, attrs):
    """Table id from rtmsg.table and RTA_TABLE. None cannot be attributed.

    An id above 255 is carried in RTA_TABLE, with rtmsg.table set to
    RT_TABLE_COMPAT or left unspecified. A byte and an attribute that name
    different tables are not a trustworthy id.
    """
    rtm_table = payload[4]
    found = []
    for atype, value in attrs:
        if atype != RTA_TABLE:
            continue
        if len(value) < 4:
            return None
        found.append(struct.unpack_from("=I", value)[0])
    if found:
        table = found[0]
        if any(item != table for item in found):
            return None
        if table > 0xff:
            if rtm_table not in (RT_TABLE_UNSPEC, RT_TABLE_COMPAT):
                return None
        elif rtm_table not in (RT_TABLE_UNSPEC, table):
            return None
        return table
    if rtm_table == RT_TABLE_COMPAT:
        return None
    return rtm_table


def _iface_in_scope(ifindex, name, names, indexes):
    """True when this message is about the gateway, or we cannot say it is not."""
    named = name in names if name else False
    indexed = ifindex in indexes if ifindex else False
    if named or indexed:
        return True
    if ifindex or name:
        return False
    return True


def _route_message_relevant(kind, payload, names, indexes):
    if kind in (RTM_NEWLINK, RTM_DELLINK):
        if len(payload) < 16:
            return True
        ifindex = struct.unpack_from("=i", payload, 4)[0]
        attrs = _nl_attrs(payload, 16)
        if attrs is None:
            return True
        name = next((_attr_name(value) for atype, value in attrs if atype == IFLA_IFNAME), None)
        return _iface_in_scope(ifindex if ifindex > 0 else None, name, names, indexes)
    if kind in (RTM_NEWADDR, RTM_DELADDR):
        if len(payload) < 8:
            return True
        ifindex = struct.unpack_from("=I", payload, 4)[0]
        attrs = _nl_attrs(payload, 8)
        if attrs is None:
            return True
        name = next((_attr_name(value) for atype, value in attrs if atype == IFA_LABEL), None)
        return _iface_in_scope(ifindex if ifindex > 0 else None, name, names, indexes)
    if kind in (RTM_NEWROUTE, RTM_DELROUTE):
        if len(payload) < 12:
            return True
        attrs = _nl_attrs(payload, 12)
        if attrs is None:
            return True
        table = _route_table_id(payload, attrs)
        # dst_len == 0 is the default route. Table 45014 holds `local default
        # dev lo`; replacing it through a device outside this scope must not
        # look like an unrelated WAN route.
        if table is None or table == _OWNED_ROUTE_TABLE or (
                table == RT_TABLE_MAIN and payload[1] == 0):
            return True
        indexes_named = [_attr_index(value) for atype, value in attrs
                         if atype in (RTA_IIF, RTA_OIF)]
        indexes_named = [value for value in indexes_named if value]
        if not indexes_named:
            return True
        return any(value in indexes for value in indexes_named)
    if kind in (RTM_NEWRULE, RTM_DELRULE):
        if len(payload) < 12:
            return True
        attrs = _nl_attrs(payload, 12)
        if attrs is None:
            return True
        ifnames = [_attr_name(value) for atype, value in attrs
                   if atype in (FRA_IIFNAME, FRA_OIFNAME)]
        ifnames = [value for value in ifnames if value]
        if not ifnames:
            return True
        return any(value in names for value in ifnames)
    return True


def route_datagram_relevant(data, scope):
    """False only when every message is positively outside the gateway scope."""
    names, indexes = scope
    messages = _event_messages(data)
    if messages is None:
        return True
    return any(_route_message_relevant(kind, payload, names, indexes)
               for kind, payload in messages)


def _remember_iface(names, indexes, name):
    if not isinstance(name, str) or not IFACE.fullmatch(name) or name == "":
        raise ValueError(name)
    node = SYS_CLASS_NET / name
    index_path = node / "ifindex"
    if index_path.is_symlink():
        raise OSError(name)
    index = int(index_path.read_text().strip())
    if index <= 0:
        raise ValueError(index)
    names.add(name)
    indexes.add(index)


def gateway_event_scope(cfg):
    """LAN bridge, its ports and members, plus lo. None means fail closed."""
    if not isinstance(cfg, dict):
        return None
    names, indexes = set(), set()
    try:
        try:
            _remember_iface(names, indexes, "lo")
        except (OSError, ValueError):
            names.add("lo")
            indexes.add(1)
        for item in cfg.get("lan") or []:
            if not isinstance(item, dict):
                raise ValueError("lan")
            name = item.get("interface")
            _remember_iface(names, indexes, name)
            generation_row = (cfg.get("generations") or {}).get(name)
            if isinstance(generation_row, dict):
                journaled = generation_row.get("ifindex")
                if isinstance(journaled, int) and journaled > 0:
                    indexes.add(journaled)
            for scope_row in item.get("port_scopes") or []:
                if isinstance(scope_row, dict):
                    port = scope_row.get("port")
                    if isinstance(port, str) and port not in names:
                        _remember_iface(names, indexes, port)
            bridge = SYS_CLASS_NET / name / "brif"
            if bridge.is_symlink():
                raise OSError(name)
            if bridge.is_dir():
                for entry in bridge.iterdir():
                    if entry.name in names:
                        continue
                    if entry.is_symlink() or entry.is_dir():
                        _remember_iface(names, indexes, entry.name)
        return names, indexes
    except (OSError, ValueError):
        return None


class RouteEvents:
    """Gateway link, address, route and rule events force a full re-admission.

    A message that names only some other interface is drained and does not.
    With no scope, every message stays relevant.
    """

    def __init__(self):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        self.sock.bind((0, ROUTE_EVENT_GROUPS))
        self.sock.setblocking(False)

    def pending(self, cfg=None):
        scope = gateway_event_scope(cfg) if cfg is not None else None
        seen = False
        while True:
            try:
                data = self.sock.recv(65536)
            except BlockingIOError:
                return seen
            except OSError:
                return True  # overrun or error: assume change
            if not data:
                return True
            if scope is None or route_datagram_relevant(data, scope):
                seen = True

    def close(self):
        self.sock.close()


class NftBatch:
    """libnftables in-process; falls back to the nft CLI where it is absent."""

    def __init__(self):
        self.lib = None
        try:
            lib = ctypes.CDLL("libnftables.so.1", use_errno=True)
        except OSError:
            return
        lib.nft_ctx_new.restype = ctypes.c_void_p
        lib.nft_ctx_new.argtypes = [ctypes.c_uint32]
        lib.nft_ctx_buffer_output.argtypes = [ctypes.c_void_p]
        lib.nft_ctx_buffer_error.argtypes = [ctypes.c_void_p]
        lib.nft_run_cmd_from_buffer.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.nft_run_cmd_from_buffer.restype = ctypes.c_int
        lib.nft_ctx_free.argtypes = [ctypes.c_void_p]
        ctx = lib.nft_ctx_new(0)
        if not ctx or lib.nft_ctx_buffer_output(ctx) or lib.nft_ctx_buffer_error(ctx):
            return
        self.lib, self.ctx = lib, ctx

    def run(self, text):
        if self.lib is None:
            run("nft", "-f", "-", input_text=text, timeout_s=0.25)
            return
        if self.lib.nft_run_cmd_from_buffer(self.ctx, text.encode("ascii")) != 0:
            raise Refused("gateway lease renewal batch refused")

    def close(self):
        if self.lib is not None:
            self.lib.nft_ctx_free(self.ctx)
            self.lib = None


def _acquire_lease_flock(fd):
    """Wait briefly for the other thread, then close the lease on a stall.

    The heartbeat and proof worker can overlap during one nft batch or one
    generation read. A held lock beyond the budget is unproven: the kernel
    lease must expire rather than allowing an unbounded heartbeat wait.
    """
    deadline = time.monotonic() + LEASE_LOCK_WAIT_SECONDS
    while True:
        if time.monotonic() >= deadline:
            raise Refused("gateway lease lock wait exceeded")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Refused("gateway lease lock wait exceeded") from error
            time.sleep(min(0.005, remaining))
        except InterruptedError as error:
            if time.monotonic() >= deadline:
                raise Refused("gateway lease lock wait exceeded") from error
        else:
            if time.monotonic() >= deadline:
                fcntl.flock(fd, fcntl.LOCK_UN)
                raise Refused("gateway lease lock wait exceeded")
            return


@contextlib.contextmanager
def lease_lock(state):
    """The state lock alone (no B-02 sidecar exists on this path)."""
    own_path = state.with_suffix(".lock")
    own = os.open(own_path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        own_stat = os.fstat(own)
        named = own_path.lstat()
        if (not stat.S_ISREG(own_stat.st_mode) or own_stat.st_uid != 0 or
                own_stat.st_nlink != 1 or stat.S_IMODE(own_stat.st_mode) != 0o600 or
                (own_stat.st_dev, own_stat.st_ino) != (named.st_dev, named.st_ino)):
            raise Refused("gateway state lock identity changed")
        _acquire_lease_flock(own)
        try:
            yield
        finally:
            fcntl.flock(own, fcntl.LOCK_UN)
    finally:
        os.close(own)


class RenewalStats:
    """Bounded latency record, reported to the journal for qualification."""

    def __init__(self):
        self.rows = {"cheap": [], "full": []}
        self.reported = time.monotonic()

    def add(self, kind, seconds):
        rows = self.rows[kind]
        rows.append(seconds)
        if len(rows) > 4096:
            del rows[:2048]
        if time.monotonic() - self.reported >= 30.0:
            self.report()

    def report(self):
        self.reported = time.monotonic()
        parts = []
        for kind, rows in sorted(self.rows.items()):
            if not rows:
                continue
            ordered = sorted(rows)
            pick = lambda q: ordered[min(len(ordered) - 1, int(q * len(ordered)))]
            parts.append(f"{kind} n={len(ordered)} p50_ms={pick(0.5) * 1000:.1f} "
                         f"p95_ms={pick(0.95) * 1000:.1f} max_ms={ordered[-1] * 1000:.1f}")
        if parts:
            print("b14-renewal " + "; ".join(parts), file=sys.stderr, flush=True)


def source_stamps_current(cfg):
    """Sub-millisecond per-heartbeat check: no pinned source inode changed."""
    try:
        return _SOURCE_STAMPS is not None and source_stamps(cfg) == _SOURCE_STAMPS[1]
    except (OSError, Refused):
        return False


def client_cgroup_exact(pid):
    return any(line.split(":", 2)[-1] == "/aegisgateway.slice/aegis-client.service"
               for line in Path(f"/proc/{pid}/cgroup").read_text().splitlines())


def full_proof(state, cfg, generations, baseline):
    """The complete admission proof against one known ruleset generation.

    The kernel policy is read back first, while a just-renewed element is
    fresh, so a slow topology/host check can never turn into a lapsed-lease
    drift; then sources, LAN topology, addresses and uplink. A commit by
    anyone during the proof makes it unproven and ends the session.
    Link, address and nft reads for this proof are the one snapshot taken
    on entry. The ruleset generation is still read after that snapshot.
    """
    with proof_readback():
        if table_exists(EMERGENCY):
            raise Refused("gateway emergency deny is present; no renewal")
        # LAN churn (port down/up, member replaced) ends the grant: a normal
        # close and a later rebind, never owned-policy drift. Check it before the
        # table readback, which then skips only this already-proven condition;
        # the topology admission below checks it again.
        if any(generation(item["interface"]) != cfg["generations"][item["interface"]]
               for item in cfg["lan"]):
            raise Refused("gateway interface generation changed")
        verify_owned_policy(cfg, allow_changed_generation=True)
        # A network manager may delete the TPROXY policy rule as "foreign"
        # (systemd-networkd ManageForeignRoutingPolicyRules=yes when it
        # reconfigures a link): marked packets then have no local route. Any rule
        # change is a route event, so this proof runs on the next heartbeat; a
        # missing rule or route is a normal close and the next activation
        # reinstalls both. A foreign rule at our priority refuses as before.
        rules, routes = route_readback()
        if not owned_route_rule(rules) or "local default dev lo" not in routes:
            raise Refused("gateway marked local route rule or route missing")
        if live_source_hashes(cfg) != cfg["source_hashes"]:
            raise Refused("gateway or client configuration changed")
        with authority_transaction(state):
            admit_live_lan_snapshot(cfg)
        if generations.read() != baseline:
            raise Refused("gateway ruleset changed during its full proof")
        return baseline


def full_renewal(state, cfg, heartbeat, nft, generations, events, expected):
    """Renew, then prove, unless the ruleset is no longer the one we issued.

    A foreign commit is proved before any delete+add, the same order as
    accounted_renewal: the element is not extended and then found wanting.
    A matching generation is renewed first so the slow proof cannot lapse
    it. Events are drained before the proof; one that arrives during the
    proof forces the next heartbeat onto this path again.
    """
    if table_exists(EMERGENCY):
        raise Refused("gateway emergency deny is present; no renewal")
    events.pending(cfg)
    current = generations.read() & 0xffffffff
    if current != (expected & 0xffffffff):
        proven = full_proof(state, cfg, generations, current)
        cheap_renewal(state, cfg, heartbeat, nft)
        after = generations.read() & 0xffffffff
        if after != (proven + 1) & 0xffffffff:
            raise Refused("gateway ruleset changed during its full proof")
        return after
    cheap_renewal(state, cfg, heartbeat, nft)
    return full_proof(state, cfg, generations, generations.read())


def cheap_renewal(state, cfg, heartbeat, nft):
    """Renew only; the caller proved nothing changed since the last full check."""
    with lease_lock(state):
        lease_ms = checked_ack_deadline(heartbeat)
        lease_start = time.monotonic_ns()
        # delete+add: an element that already expired makes the delete fail,
        # so a late renewal never revives a lapsed lease (fresh activation).
        nft.run(renew_lease(cfg, lease_ms))
        cfg["lease_until_monotonic_ns"] = lease_start + lease_ms * 1_000_000
        cfg["lease_boot_id"] = heartbeat["boot_id"]
        write_state(state, cfg)


def accounted_renewal(state, cfg, heartbeat, nft, generations, account):
    """Renew under the lease lock and count the commit as this proof's own.

    A foreign commit already visible refuses before the kernel element is
    refreshed. A commit that lands inside this batch refuses afterwards; the
    caller closes. The ACK deadline is applied before the batch, so a
    revocation still cannot extend the lease.
    """
    with lease_lock(state):
        with account.mu:
            current = generations.read()
            if current != (account.baseline + account.commits) & 0xffffffff:
                raise Refused("gateway ruleset changed during its full proof")
        lease_ms = checked_ack_deadline(heartbeat)
        lease_start = time.monotonic_ns()
        nft.run(renew_lease(cfg, lease_ms))
        with account.mu:
            account.commits += 1
            current = generations.read()
            if current != (account.baseline + account.commits) & 0xffffffff:
                raise Refused("gateway ruleset changed during its full proof")
        cfg["lease_until_monotonic_ns"] = lease_start + lease_ms * 1_000_000
        cfg["lease_boot_id"] = heartbeat["boot_id"]
        write_state(state, cfg)


def staged_client_requeue(active_state, job):
    """What the listening authority does with the staged client unit.

    Returns "start", "reset-failed" or "wait". active, activating and
    deactivating are not a decline: BindsTo may still be stopping the unit
    after an authority restart, and the accept loop calls again. failed is
    the start-limit burst. systemd before 254 ignores RestartSteps, so forty
    failures at the 2s floor reach that burst in about 80s; it is not final
    without reset-failed from the authority. inactive is the clean BindsTo
    stop, which Restart=on-failure does not undo.
    """
    if active_state in ("active", "activating", "deactivating"):
        return "wait"
    if job not in ("", "0"):
        return "wait"
    if active_state == "failed":
        return "reset-failed"
    if active_state == "inactive":
        return "start"
    return "wait"


def start_staged_gateway_client(state):
    """Queue the staged data client while this authority is listening.

    Nothing else starts it at boot (the packaged unit's own enablement is the
    untouched baseline). Under the authority transaction lock (so it cannot
    interleave with an opt-out), only the exact staged gateway client -- the
    signed fragment, both gateway drop-ins, no pending reload -- is started,
    never during opt-out, and it stays CLOSED until its own ACK and this
    lease. None means the unit is still stopping or running; the caller
    retries. False is a real decline.
    """
    from aegis_gateway_egress import parse_pid1_show
    def declined(reason):
        print(f"B-14 authority did not queue the data client: {reason}", file=sys.stderr)
        return False
    if OPTOUT_ACTORS.exists() or OPTOUT_ACTORS.is_symlink():
        return declined("opt-out intent present")
    if (not CLIENT_STAGE.is_file() or not CLIENT_DROPIN.is_file()
            or not CLIENT_CONFIG_DROPIN.is_file()):
        return declined("no staged gateway client")
    cfg = json.loads(read_root_file(state, 65536))
    if cfg.get("status") not in ("closed", "active"):
        return declined(f"gateway status {cfg.get('status')}")
    keys = ("ActiveState", "DropInPaths", "Job", "FragmentPath", "NeedDaemonReload")
    row = parse_pid1_show(run("systemctl", "show", "aegis-client.service",
                              *(part for key in keys for part in ("-p", key)),
                              timeout_s=2), keys)
    if (sorted(row["DropInPaths"].split()) != sorted((str(CLIENT_DROPIN),
                                                      str(CLIENT_CONFIG_DROPIN)))
            or row["FragmentPath"] != str(CLIENT_UNIT)
            or row["NeedDaemonReload"] != "no"
            or hashlib.sha256(read_root_file(CLIENT_UNIT, 65536)).hexdigest()
               != cfg.get("source_hashes", {}).get(str(CLIENT_UNIT))):
        return declined("client unit is not the exact staged unit "
                        f"(active={row['ActiveState']} job={row['Job']})")
    action = staged_client_requeue(row["ActiveState"], row["Job"])
    if action == "wait":
        return None
    if action == "reset-failed":
        run("systemctl", "reset-failed", "aegis-client.service", timeout_s=5)
    run("systemctl", "--no-block", "start", "aegis-client.service", timeout_s=5)
    return True


def start_staged_gateway_client_best_effort(state):
    """Never let the convenience start take the published authority down."""
    try:
        with authority_transaction(state):
            return start_staged_gateway_client(state)
    except Exception as error:  # noqa: BLE001 - a convenience start must not stop serve
        print(f"B-14 authority did not queue the data client: {error}", file=sys.stderr)
        return False


def periodic_proof_checks(state, cfg, generations, account):
    """Read-only periodic admission. It never installs an emergency table.

    The caller applies the generation rule under the lease lock, so these
    reads can run beside cheap renewals. `state`, `generations` and
    `account` are the same objects the blocking proof uses; the reads below
    do not need them.
    """
    del state, generations, account
    with proof_readback():
        if table_exists(EMERGENCY):
            raise Refused("gateway emergency deny is present; no renewal")
        if any(generation(item["interface"]) != cfg["generations"][item["interface"]]
               for item in cfg["lan"]):
            raise Refused("gateway interface generation changed")
        verify_owned_policy(cfg, allow_changed_generation=True, emergency=False)
        rules, routes = route_readback()
        if not owned_route_rule(rules) or "local default dev lo" not in routes:
            raise Refused("gateway marked local route rule or route missing")
        if live_source_hashes(cfg) != cfg["source_hashes"]:
            raise Refused("gateway or client configuration changed")
        # An emergency table that appears after the check above must refuse
        # here too, not only through the generation rule of the next renewal.
        admit_dedicated_host(client_baseline=False, allow_emergency=False)
        admit_live_lan_snapshot(cfg)


class RenewalAccount:
    """Nft commits this lease made after a periodic proof took its baseline."""

    def __init__(self):
        self.mu = threading.Lock()
        self.baseline = 0
        self.commits = 0
        self.epoch = 0
        self.armed = False
        self.result = None


class HeartbeatLease:
    """One accepted client's renewals.

    A periodic proof runs on one worker. Heartbeats keep answering with a
    cheap renewal and ALIVE. A route event, an assessment lock or a foreign
    ruleset generation supersedes that proof and uses the blocking path.
    The worker accepts only baseline plus the renewals counted under the
    lease lock. A refusal or a proof past PROOF_DEADLINE_SECONDS closes.
    """

    def __init__(self, state, cfg, nft, generations, events, checks=None):
        self.state = state
        self.cfg = cfg
        self.nft = nft
        self.generations = generations
        self.events = events
        self.checks = checks or periodic_proof_checks
        self.account = RenewalAccount()
        self.proof_deadline = PROOF_DEADLINE_SECONDS
        self.proof_thread = None
        self.proof_started = None
        self.expected_generation = 0
        self.full_at = time.monotonic()
        self.last_kind = "cheap"
        # Set when a periodic-proof refusal or its deadline closes the lease.
        # serve then closes without installing the emergency table.
        self.proof_closed = False

    def activate(self, generation):
        self.expected_generation = generation & 0xffffffff
        self.full_at = time.monotonic()
        self.last_kind = "full"

    def supersede(self):
        with self.account.mu:
            self.account.epoch += 1
            self.account.armed = False
            self.account.result = None
            self.proof_started = None

    def _inflight(self):
        with self.account.mu:
            return self.account.armed or self.account.result is not None

    def _armed(self):
        with self.account.mu:
            return self.account.armed

    def _consume(self):
        with self.account.mu:
            result = self.account.result
            if result is None:
                return
            self.account.result = None
            self.account.armed = False
            if result[0] == "ok":
                self.expected_generation = result[1]
                self.full_at = time.monotonic()
                return
            reason = result[1]
        self.proof_closed = True
        raise Refused(reason)

    def _past_deadline(self):
        with self.account.mu:
            if not self.account.armed or self.proof_started is None:
                return False
            started = self.proof_started
            limit = self.proof_deadline
        return time.monotonic() - started >= limit

    def _start_proof(self):
        with lease_lock(self.state):
            with self.account.mu:
                if self.account.armed:
                    return
                self.account.epoch += 1
                epoch = self.account.epoch
                self.account.baseline = self.generations.read()
                self.account.commits = 0
                self.account.armed = True
                self.account.result = None
        started = time.monotonic()
        self.proof_started = started
        thread = threading.Thread(
            target=self._run_proof, args=(epoch, started),
            name="b14-periodic-proof", daemon=True)
        self.proof_thread = thread
        thread.start()

    def _run_proof(self, epoch, started):
        try:
            self.checks(self.state, self.cfg, self.generations, self.account)
            if time.monotonic() - started >= self.proof_deadline:
                raise Refused("gateway periodic proof deadline exceeded")
            with lease_lock(self.state):
                with self.account.mu:
                    if self.account.epoch != epoch:
                        return
                    current = self.generations.read()
                    if current != (self.account.baseline + self.account.commits) & 0xffffffff:
                        raise Refused("gateway ruleset changed during its full proof")
                    self.account.result = ("ok", current)
                    self.account.armed = False
        except Refused as error:
            with self.account.mu:
                if self.account.epoch != epoch:
                    return
                self.account.result = ("refused", str(error))
                self.account.armed = False
        except Exception as error:
            with self.account.mu:
                if self.account.epoch != epoch:
                    return
                self.account.result = ("refused",
                                       "gateway periodic proof failed: "
                                       f"{type(error).__name__}: {error}")
                self.account.armed = False

    def handle(self, heartbeat):
        """Return ALIVE, or raise a typed Refused that closes the lease."""
        state, cfg = self.state, self.cfg
        generation_reader, route_events = self.generations, self.events
        full_at = self.full_at
        expected_generation = self.expected_generation
        inflight = self._inflight()
        if route_events.pending(cfg) or assessment_lock_present() or (
                not inflight and generation_reader.read() != expected_generation):
            self.supersede()
            self.expected_generation = full_renewal(
                state, cfg, heartbeat, self.nft, generation_reader, route_events,
                expected_generation)
            self.full_at = time.monotonic()
            self.last_kind = "full"
            return "ALIVE"
        self._consume()
        if self._past_deadline():
            self.supersede()
            self.proof_closed = True
            raise Refused("gateway periodic proof deadline exceeded")
        full_at = self.full_at
        if time.monotonic() - full_at >= FULL_RECHECK_SECONDS and not self._inflight():
            self._start_proof()
        if self._armed():
            accounted_renewal(
                state, cfg, heartbeat, self.nft, generation_reader, self.account)
            self.last_kind = "cheap"
            return "ALIVE"
        self._consume()
        expected_generation = self.expected_generation
        cheap_renewal(state, cfg, heartbeat, self.nft)
        after = generation_reader.read()
        if after != (expected_generation + 1) & 0xffffffff:
            route_events.pending()
            after = full_proof(state, cfg, generation_reader, after)
            self.full_at = time.monotonic()
            self.last_kind = "full"
        else:
            self.last_kind = "cheap"
        self.expected_generation = after
        return "ALIVE"


def serve(state, socket_path):
    """One client lease; timeout, interface churn or socket loss closes nft."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0) != 0 or libc.prctl(3, 0, 0, 0, 0) != 0:
        raise Refused("gateway authority must be undumpable to capless client")
    own_pid1_actor("aegis-auto-gateway-authority.service", AUTHORITY_UNIT,
                   "/system.slice/aegis-auto-gateway-authority.service")
    with authority_transaction(state):
        close(state)
        retire_emergency(json.loads(read_root_file(state, 65536)))
    cfg = json.loads(read_root_file(state, 65536))
    verify_private_view()
    socket_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if socket_path.exists() or socket_path.is_symlink():
        raise Refused("authority socket path already exists")
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    generation_reader = NftGeneration()
    route_events = RouteEvents()
    nft_batch = NftBatch()
    stats = RenewalStats()
    try:
        listener.bind(str(socket_path))
        publish_private_client_socket(socket_path)
        listener.listen(1)
        listener.settimeout(LISTENER_REQUEUE_SECONDS)
        start_staged_gateway_client_best_effort(state)
        # Stays set when a periodic-proof close could not verify the table.
        # Later closes in this process keep emergency=False until one
        # succeeds, so ExecStartPre and the next accept cannot install the
        # deny that the proof itself refused to install.
        periodic_close = False
        while True:
            try:
                peer, _ = listener.accept()
            except TimeoutError:
                start_staged_gateway_client_best_effort(state)
                continue
            reader = None
            pidfd = None
            lease = None
            try:
                with authority_transaction(state):
                    close(state, emergency=not periodic_close)
                    periodic_close = False
                    cfg = json.loads(read_root_file(state, 65536))
                    cfg = rebind_closed_lan_generation(cfg, state)
                pid, identity, pidfd = live_client_peer(peer)
                challenge = secrets.token_hex(32)
                peer.settimeout(1.0)
                reader = peer.makefile("rb", buffering=0)
                peer.sendall((json.dumps({"schema": 1, "challenge": challenge}) + "\n").encode())
                raw_request = reader.readline(4097)
                if not raw_request.endswith(b"\n") or len(raw_request) > 4096:
                    raise Refused("gateway authority request frame invalid")
                request = json.loads(raw_request)
                if {key: value for key, value in request.items()
                    if key not in ("boot_id", "deadline_monotonic_ns")} != {
                        "schema": 1, "action": "activate", "challenge": challenge,
                        "client_config": str(VIEW_CONFIG)}:
                    raise Refused("live client challenge or configuration mismatch")
                checked_ack_deadline(request)
                if live_source_hashes(cfg) != cfg["source_hashes"]:
                    raise Refused("gateway or client configuration changed")
                # The client sends this request only after its own live
                # PolicyAck and ingress readiness checks. This helper trusts
                # only a live peer in the installed client unit, then renews
                # the lease each heartbeat; static receipts are never used.
                with authority_transaction(state):
                    commit_activation(state, cfg, request, nft_batch)
                peer.sendall(b"ACTIVE\n")
                lease = HeartbeatLease(state, cfg, nft_batch, generation_reader, route_events)
                lease.activate(generation_reader.read())
                route_events.pending()
                while True:
                    packet = reader.readline(513)
                    started = time.monotonic()
                    stat_line = Path(f"/proc/{pid}/stat").read_text()
                    current_start = int(stat_line[stat_line.rfind(")") + 2:].split()[19])
                    poller = select.poll()
                    poller.register(pidfd, select.POLLIN)
                    if len(packet) > 512 or not packet.endswith(b"\n") or current_start != identity or poller.poll(0):
                        break
                    heartbeat = json.loads(packet)
                    if {key: value for key, value in heartbeat.items()
                        if key not in ("boot_id", "deadline_monotonic_ns")} != {
                            "schema": 1, "action": "alive"}:
                        break
                    if not client_cgroup_exact(pid):
                        break
                    if not source_stamps_current(cfg):
                        break
                    if lease.handle(heartbeat) != "ALIVE":
                        break
                    stats.add(lease.last_kind, time.monotonic() - started)
                    peer.sendall(b"ALIVE\n")
            except (OSError, ValueError, Refused, KeyError, TimeoutError) as error:
                # The lease closes below either way; say why for the operator.
                print(f"B-14 authority closed the lease: {type(error).__name__}: {error}",
                      file=sys.stderr)
            finally:
                if lease is not None:
                    lease.supersede()
                    if lease.proof_closed:
                        periodic_close = True
                try:
                    with authority_transaction(state):
                        close(state, emergency=not periodic_close)
                    periodic_close = False
                except Refused as error:
                    print("B-14 authority close after the session: "
                          f"{type(error).__name__}: {error}", file=sys.stderr)
                    if not periodic_close:
                        raise
                start_staged_gateway_client_best_effort(state)
                if reader is not None:
                    reader.close()
                if pidfd is not None:
                    os.close(pidfd)
                peer.close()
    finally:
        stats.report()
        nft_batch.close()
        route_events.close()
        generation_reader.close()
        listener.close()
        socket_path.unlink(missing_ok=True)
        with authority_transaction(state):
            close(state)


def opt_out(state):
    """Authorized removal touches only our own closed nft table and journal."""
    current = json.loads(read_root_file(state, 65536))
    if type(current) is not dict:
        raise Refused("gateway opt-out state is malformed")
    if ((CLIENT_STAGE.exists() or CLIENT_STAGE.is_symlink()) !=
            (IDENTITY_STAGE.exists() or IDENTITY_STAGE.is_symlink())):
        raise Refused("staged gateway units require guarded inverse before policy removal")
    if table_exists(EMERGENCY) or EMERGENCY_INTENT.exists() or EMERGENCY_INTENT.is_symlink():
        if current.get("status") != "closing_units":
            close(state)
        state_raw = read_root_file(state, 65536)
        retire_emergency(json.loads(state_raw), state_raw=state_raw)
        current = json.loads(read_root_file(state, 65536))
    if current.get("status") == "closing_units":
        # Both stage receipts may already have been fsynced away just before
        # a crash. The sealed final intent is the only authority for retry.
        close_staged_units(state)
        return
    if (CLIENT_STAGE.exists() or CLIENT_STAGE.is_symlink()
            or IDENTITY_STAGE.exists() or IDENTITY_STAGE.is_symlink()):
        cfg = current
        if cfg.get("status") != "closing_units":
            if not (CLIENT_STAGE.exists() and IDENTITY_STAGE.exists()
                    and cfg.get("status") in ("closed", "preparing_active", "active")):
                raise Refused("staged gateway units require guarded inverse before policy removal")
            close(state)
        close_staged_units(state)
        return
    close(state)
    cfg = json.loads(read_root_file(state, 65536))
    if cfg.get("status") != "closed":
        raise Refused("gateway must be closed before opt-out")
    # A still-running data client could send unguarded traffic the instant
    # this table disappears, even if the authority and broker have stopped.
    dedicated_client_baseline()
    verify_owned_policy(cfg)
    archive_private_view()
    delete_owned_tables()
    state.unlink()
    finalize_private_view_archive()


def retire_completed_stage(path, digest):
    """Unlink only an exact completed stage receipt after nft is absent."""
    if not path.exists() and not path.is_symlink():
        return
    if hashlib.sha256(read_root_file(path, 65536)).hexdigest() != digest:
        raise Refused("completed gateway stage journal changed")
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.unlink(path.name, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)


def closing_post_table_snapshot(cfg):
    """Permit only final same-boot cleanup after owned table deletion."""
    intent = cfg.get("closing")
    if (cfg.get("status") != "closing_units" or type(intent) is not dict
            or set(intent) != {"schema", "phase", "boot_id", "client_stage_sha256",
                               "identity_stage_sha256", "baseline", "baseline_proof",
                               "client_parent_dev", "client_parent_ino",
                               "identity_parent_dev", "identity_parent_ino"}
            or intent["schema"] != "aegis_b14_closing_final_v1"
            or intent["phase"] != "final"
            or intent["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            or table_exists() or table_exists(EMERGENCY)):
        raise Refused("post-table gateway cleanup is not a final owned phase")
    closing_source_projection(cfg, "final")
    if (dedicated_client_baseline() != intent["baseline"]
            or safe_baseline_client(cfg) != intent["baseline_proof"]):
        raise Refused("post-table client baseline changed")
    for actor in ("aegis-auto-gateway-authority.service",
                  "aegis-auto-gateway-sockets.service",
                  "aegis-auto-gateway-identity.service",
                  "aegis-auto-gateway-identity.timer"):
        if run("systemctl", "show", actor, "-pActiveState", "--value").strip() != "inactive":
            raise Refused("post-table gateway actor remains active")
    for parent, prefix, temps in (
            (CLIENT_DROPIN.parent, "client",
             frozenset({CLIENT_SANDBOX_TEMP, CLIENT_COMMAND_TEMP})),
            (IDENTITY_DROPIN.parent, "identity", frozenset({IDENTITY_DROPIN_TEMP}))):
        if parent.is_symlink():
            raise Refused("post-table gateway unit directory is aliased")
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if (info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o755
                    or (info.st_dev, info.st_ino) !=
                       (intent[prefix + "_parent_dev"], intent[prefix + "_parent_ino"])):
                raise Refused("post-table gateway unit directory is not empty")
            reclaim_exact_temps_fd(
                fd, temps, owner=0,
                reason="post-table gateway unit directory is not empty")
        finally:
            os.close(fd)
    for unit in ("aegis-client.service", "aegis-auto-gateway-identity.service"):
        if closing_pid1_projection(unit) != {"DropInPaths": "", "NeedDaemonReload": "no"}:
            raise Refused("post-table PID1 retained gateway command")
    rules, routes = route_readback()
    if owned_route_rule(rules) or routes.strip():
        raise Refused("post-table gateway marked route remains")
    for path, key in ((CLIENT_STAGE, "client_stage_sha256"),
                      (IDENTITY_STAGE, "identity_stage_sha256")):
        if path.exists() or path.is_symlink():
            if hashlib.sha256(read_root_file(path, 65536)).hexdigest() != intent[key]:
                raise Refused("post-table gateway stage journal changed")
    return intent


def rebind_closing_holder_sources(state, cfg):
    """Publish current exact source map in the held Assessment journal."""
    path = state.with_suffix(".transaction.json")
    journal = json.loads(read_root_file(path, 65536))
    if (type(journal) is not dict or journal.get("schema") != "aegis_b14_transaction_v1"
            or journal.get("action") != "opt-out" or journal.get("pid") != os.getpid()
            or journal.get("state_path") != str(state)
            or journal.get("boot_id") != Path("/proc/sys/kernel/random/boot_id").read_text().strip()):
        raise Refused("closing Assessment holder journal changed")
    phase = cfg["closing"]["phase"]
    closing_source_projection(cfg, phase)
    journal["source_hashes"] = source_hashes(cfg)
    write_state(path, journal)


def close_staged_units(state):
    """Source-bound CLOSED inverse with one durable intent per PID1 leaf."""
    cfg = json.loads(read_root_file(state, 65536))
    if cfg.get("status") == "closed":
        verify_owned_policy(cfg, allow_changed_generation=True)
        closed_policy_pair(cfg)
        intent = closing_step_intent(cfg, "client_41")
        cfg["status"] = "closing_units"
        cfg["closing"] = intent
        write_state(state, cfg)
    elif cfg.get("status") != "closing_units":
        raise Refused("staged gateway opt-out requires a settled CLOSED state")
    phases = ("client_41", "client_40", "identity")
    while cfg["closing"].get("phase") in phases:
        closing_transition_snapshot(cfg)
        inverse_one_closed_leaf(cfg, cfg["closing"])
        index = phases.index(cfg["closing"]["phase"])
        cfg["closing"] = (closing_step_intent(cfg, phases[index + 1])
                          if index + 1 < len(phases) else closing_final_projection(cfg))
        rebind_closing_holder_sources(state, cfg)
        write_state(state, cfg)
    if cfg["closing"].get("phase") != "final":
        raise Refused("gateway closing phase changed")
    archive_private_view()
    if table_exists():
        closing_transition_snapshot(cfg)
        closed_policy_pair(cfg)
        rebind_closing_holder_sources(state, cfg)
        delete_owned_tables()
    intent = closing_post_table_snapshot(cfg)
    retire_completed_stage(CLIENT_STAGE, intent["client_stage_sha256"])
    retire_completed_stage(IDENTITY_STAGE, intent["identity_stage_sha256"])
    closing_post_table_snapshot(cfg)
    fd = os.open(state.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.unlink(state.name, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)
    finalize_private_view_archive()


def optout_client_stop_preflight(state):
    """Bind the unit name to this exact gateway source before PID1 StopUnit."""
    cfg = json.loads(read_root_file(state, 65536))
    if type(cfg) is not dict or cfg.get("status") not in (
            "closed", "active", "preparing_active", "closing_units"):
        raise Refused("opt-out has no exact gateway owner")
    parsed = config(Path(cfg["config_path"]))
    if any(cfg.get(key) != value for key, value in parsed.items()):
        raise Refused("opt-out ADMIN source changed before client stop")
    if cfg["status"] == "closing_units":
        if cfg.get("closing", {}).get("phase") == "final" and not table_exists():
            closing_post_table_snapshot(cfg)
            dedicated_client_baseline()
            return False
        else:
            closing_transition_snapshot(cfg)
    elif source_hashes(cfg) != cfg.get("source_hashes"):
        raise Refused("opt-out source changed before client stop")
    staged = CLIENT_STAGE.exists() and IDENTITY_STAGE.exists()
    if staged:
        if cfg["status"] == "closing_units":
            # Recovery is only reached after a prior StopUnit completed.
            dedicated_client_baseline()
            return False
        if (not all(path.exists() and not path.is_symlink() for path in
                    (CLIENT_DROPIN, CLIENT_CONFIG_DROPIN, IDENTITY_DROPIN))):
            raise Refused("opt-out client stage is incomplete")
        expected = " ".join((str(CLIENT_DROPIN), str(CLIENT_CONFIG_DROPIN)))
        if closing_pid1_projection("aegis-client.service") != {
                "DropInPaths": expected, "NeedDaemonReload": "no"}:
            raise Refused("opt-out PID1 client command differs from staged source")
        return True
    if (CLIENT_STAGE.exists() or CLIENT_STAGE.is_symlink() or
            IDENTITY_STAGE.exists() or IDENTITY_STAGE.is_symlink() or
            any(path.exists() or path.is_symlink() for path in
                (CLIENT_DROPIN, CLIENT_CONFIG_DROPIN, IDENTITY_DROPIN))):
        raise Refused("opt-out found a partial gateway client stage")
    dedicated_client_baseline()
    return False


def optout_pid1_self():
    """A caller-supplied INVOCATION_ID is insufficient authority to stop units."""
    from aegis_gateway_egress import parse_pid1_show
    invocation = os.environ.get("INVOCATION_ID", "")
    if not re.fullmatch(r"[0-9a-f]{32}", invocation):
        raise Refused("opt-out lacks exact PID1 invocation")
    cgroup = "/system.slice/aegis-auto-gateway-optout.service"
    # Type=oneshot: PID1 reports the ExecStart process as MainPID and
    # ControlPID=0 (ControlPID is only ExecStartPre/Post/Stop processes).
    keys = ("ActiveState", "MainPID", "ControlPID", "ControlGroup", "FragmentPath",
            "InvocationID", "DropInPaths", "NeedDaemonReload")
    raw = run("systemctl", "show", "aegis-auto-gateway-optout.service",
              *(part for key in keys for part in ("-p", key)), timeout_s=2)
    observed = parse_pid1_show(raw, keys)
    if (observed != {"ActiveState": "activating", "MainPID": str(os.getpid()), "ControlPID": "0",
                     "ControlGroup": cgroup, "FragmentPath": str(OPTOUT_UNIT),
                     "InvocationID": invocation, "DropInPaths": "",
                     "NeedDaemonReload": "no"}
            or not any(line.split(":", 2)[-1] == cgroup for line in
                       Path("/proc/self/cgroup").read_text().splitlines())):
        raise Refused("opt-out is not its exact loaded PID1 unit")
    read_root_file(OPTOUT_UNIT, 65536)


class ActorTransition(Refused):
    """An actor changed generation while it was being projected."""


OPTOUT_SETTLE_ATTEMPTS = 40  # x 0.2 s between reads


def optout_actor_projection(name, cfg, *, attempts=OPTOUT_SETTLE_ATTEMPTS):
    """Project an actor, re-reading while it changes state (40 reads, 0.2 s apart).

    Opt-out's own transaction lock makes a serving authority close its lease
    and exit; its ExecStopPost close then runs (deactivating/stop-post) and
    Restart=always queues a restart. That close needs the transaction lock,
    so a caller holding it passes attempts=1 and re-reads with the lock
    released (admit_optout_actors). A foreign source refuses on the first read.
    """
    for attempt in range(attempts):
        try:
            return optout_actor_projection_once(name, cfg)
        except ActorTransition:
            if attempt == attempts - 1:
                raise
            time.sleep(0.2)


def optout_actor_projection_once(name, cfg):
    """Admit only the source-owned loaded generation, including inactive units."""
    from aegis_gateway_egress import parse_pid1_show
    client_dropins = ([str(CLIENT_DROPIN), str(CLIENT_CONFIG_DROPIN)]
                      if CLIENT_STAGE.exists() else [])
    client_reload = "no"
    if name == "aegis-client.service" and STATE.exists():
        current = json.loads(read_root_file(STATE, 65536))
        if current.get("status") == "closing_units":
            phase = current["closing"]["phase"]
            if phase == "final" and not table_exists():
                closing_post_table_snapshot(current)
            else:
                closing_transition_snapshot(current)
            if phase in ("client_41", "client_40"):
                client_dropins = [str(CLIENT_DROPIN.parent / leaf)
                                  for leaf in current["closing"]["before"]]
                after = [str(CLIENT_DROPIN.parent / leaf)
                         for leaf in current["closing"]["after"]]
                client_reload = (client_dropins, after)
            else:
                client_dropins = []
    specs = {
        "aegis-client.service": (CLIENT_UNIT, client_dropins,
            "/aegisgateway.slice/aegis-client.service"),
        "aegis-auto-gateway-sockets.service": (BROKER_UNIT, [],
            "/aegisgateway.slice/aegis-auto-gateway-sockets.service"),
        "aegis-auto-gateway-authority.service": (AUTHORITY_UNIT, [],
            "/system.slice/aegis-auto-gateway-authority.service"),
    }
    if name not in specs:
        raise Refused("unknown opt-out actor")
    path, dropins, cgroup = specs[name]
    keys = ("LoadState", "ActiveState", "SubState", "MainPID", "ControlPID",
            "ControlGroup", "FragmentPath", "DropInPaths", "NeedDaemonReload",
            "UnitFileState", "Job", "InvocationID")
    raw = run("systemctl", "show", name,
              *(part for key in keys for part in ("-p", key)), timeout_s=2)
    row = parse_pid1_show(raw, keys)
    paths = row["DropInPaths"].split()
    closing_client = name == "aegis-client.service" and client_reload != "no"
    if (row["LoadState"] != "loaded" or row["FragmentPath"] != str(path)
            or (paths not in client_reload if closing_client else paths != dropins)
            or (row["NeedDaemonReload"] not in ("no", "yes") if closing_client
                else row["NeedDaemonReload"] != "no")
            or row["UnitFileState"] not in ("enabled", "disabled")
            or hashlib.sha256(read_root_file(path, 65536)).hexdigest()
               != cfg["source_hashes"].get(str(path))):
        raise Refused("opt-out target loaded source differs from signed source")
    # The exact source-owned unit, mid-transition: a queued job, stopping
    # (stop-sigterm/stop-post/final-*) or starting. Re-project; never admit.
    if (row["Job"] not in ("", "0") or row["ActiveState"] == "deactivating"
            or (row["ActiveState"] == "activating" and row["SubState"]
                not in ("auto-restart", "auto-restart-queued"))):
        raise ActorTransition("opt-out actor is changing state")
    if row["ActiveState"] == "inactive":
        if row["SubState"] != "dead" or row["MainPID"] != "0" or row["ControlPID"] != "0":
            raise Refused("opt-out inactive actor still has a process")
    elif row["ActiveState"] == "active":
        if (row["SubState"] != "running" or not row["MainPID"].isdigit()
                or int(row["MainPID"]) <= 1 or row["ControlPID"] != "0"
                or row["ControlGroup"] != cgroup
                or not re.fullmatch(r"[0-9a-f]{32}", row["InvocationID"])):
            raise Refused("opt-out active actor is not its source-owned PID1 generation")
        pid = int(row["MainPID"])
        try:
            lines = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
        except (FileNotFoundError, ProcessLookupError) as error:
            # The main process exited between PID1's answer and this read
            # (a crash-looping client); the caller re-projects.
            raise ActorTransition("opt-out actor process exited during projection") from error
        if not any(line.split(":", 2)[-1] == cgroup for line in lines):
            raise Refused("opt-out active actor process left its PID1 cgroup")
    elif (row["ActiveState"], row["SubState"]) in (("failed", "failed"),
                                                   ("activating", "auto-restart"),
                                                   ("activating", "auto-restart-queued")):
        # A crashed or restart-pending actor has no process left. The
        # authorized exit must still retire it (a crash-looping data client
        # otherwise pins the gateway tables), but only with an empty cgroup.
        if row["MainPID"] != "0" or row["ControlPID"] != "0":
            raise Refused("opt-out crashed actor still has a process")
        if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
            raise Refused("opt-out needs the unified cgroup hierarchy to prove an empty actor")
        try:
            events = (Path("/sys/fs/cgroup" + cgroup) / "cgroup.events").read_text()
        except FileNotFoundError:
            events = "populated 0\n"  # PID1 removed the cgroup with its last process
        if "populated 0" not in events.splitlines():
            raise Refused("opt-out crashed actor cgroup still has processes")
    else:
        raise Refused("opt-out actor is transient or failed")
    if name == "aegis-client.service" and row["ActiveState"] != "inactive":
        if not CLIENT_STAGE.exists():
            raise Refused("opt-out will not stop a non-gateway client")
        if row["ActiveState"] == "active" and row["ControlGroup"] != cgroup:
            raise Refused("opt-out client is outside the gateway slice")
    return row


def retire_optout_actor(name, row):
    """Stop a live actor, or cancel a crashed actor's restart and clear it."""
    if row["ActiveState"] == "active":
        run("systemctl", "stop", name, timeout_s=30)
    elif row["ActiveState"] != "inactive":
        run("systemctl", "stop", name, timeout_s=30)
        run("systemctl", "reset-failed", name, timeout_s=10)


def optout_actor_intent(state, cfg):
    """Durably bind pre-stop ownership so each partial stop can be replayed."""
    if state != STATE:
        raise Refused("opt-out actor intent requires fixed installed state")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    admitted = {"schema": "aegis_b14_optout_actors_v1", "boot_id": boot,
                "state_path": str(state), "config_path": cfg["config_path"],
                "client_config": cfg["client_config"],
                "baseline_proof": safe_baseline_client(cfg),
                "source_hashes": cfg["source_hashes"]}
    if OPTOUT_ACTORS.exists() or OPTOUT_ACTORS.is_symlink():
        old = json.loads(read_root_file(OPTOUT_ACTORS, 65536))
        if old != admitted:
            raise Refused("opt-out actor intent changed or is foreign")
    else:
        # This pre-stop journal is published before the first StopUnit. A
        # crash leaves it available for exact same-boot replay.
        write_state(OPTOUT_ACTORS, admitted)
    return admitted


def retire_optout_actor_intent(state, admitted):
    if (type(admitted) is not dict or set(admitted) != {
            "schema", "boot_id", "state_path", "config_path", "client_config",
            "baseline_proof", "source_hashes"}
            or admitted["schema"] != "aegis_b14_optout_actors_v1"
            or admitted["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            or admitted["state_path"] != str(STATE)
            or admitted["config_path"] != str(CONFIG_PATH)
            or safe_baseline_client(admitted) != admitted["baseline_proof"]):
        raise Refused("opt-out actor retirement lacks exact same-boot source")
    dedicated_client_baseline()
    if (state.exists() or state.is_symlink() or table_exists() or
            table_exists(EMERGENCY) or BOOT_RECOVERY_INTENT.exists() or
            BOOT_RECOVERY_INTENT.is_symlink() or any(path.exists() or path.is_symlink() for path in
            (CLIENT_STAGE, IDENTITY_STAGE, CLIENT_DROPIN, CLIENT_CONFIG_DROPIN,
             IDENTITY_DROPIN))):
        raise Refused("opt-out actor intent cannot retire before complete inverse")
    for name in ("aegis-client.service", "aegis-auto-gateway-sockets.service",
                 "aegis-auto-gateway-authority.service"):
        row = optout_actor_projection(name, admitted)
        if row["ActiveState"] != "inactive" or (name != "aegis-client.service" and
                                                row["UnitFileState"] != "disabled"):
            raise Refused("opt-out actor remains enabled or running")
    if json.loads(read_root_file(OPTOUT_ACTORS, 65536)) != admitted:
        raise Refused("opt-out actor intent changed before retirement")
    retire_boot_unit_links(admitted)
    fd = os.open(OPTOUT_ACTORS.parent, os.O_RDONLY | os.O_DIRECTORY |
                 os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.unlink(OPTOUT_ACTORS.name, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)


def retire_boot_unit_links(admitted):
    """Disable only the two exact enrolled boot links after complete inverse."""
    from aegis_gateway_egress import parse_pid1_show
    for unit, link in ((BOOT_RECOVER_UNIT, BOOT_RECOVER_LINK),
                       (BOOT_FENCE_UNIT, BOOT_FENCE_LINK)):
        if hashlib.sha256(read_root_file(unit, 65536)).hexdigest() != admitted[
                "source_hashes"].get(str(unit)):
            raise Refused("boot unit source changed before authorized opt-out")
        if link.exists() or link.is_symlink():
            if not link.is_symlink() or os.readlink(link) not in (
                    str(unit), "../" + unit.name):
                raise Refused("gateway boot unit link is foreign")
        name = unit.name
        keys = ("LoadState", "ActiveState", "FragmentPath", "UnitFileState",
                "NeedDaemonReload", "Job")
        def projection():
            return parse_pid1_show(run("systemctl", "show", name,
                *(part for key in keys for part in ("-p", key)), timeout_s=2), keys)
        # A restarting authority pulls boot-recover in (Requires=); a run or
        # queued start of the exact owned unit is waited out, never admitted.
        for attempt in range(OPTOUT_SETTLE_ATTEMPTS):
            row = projection()
            if (row["LoadState"] != "loaded" or row["FragmentPath"] != str(unit)
                    or row["NeedDaemonReload"] != "no" or
                    row["UnitFileState"] not in ("enabled", "disabled")):
                raise Refused("gateway boot unit is not an inactive owned actor")
            if row["ActiveState"] in ("inactive", "failed") and row["Job"] in ("", "0"):
                break
            if (row["ActiveState"] not in ("inactive", "failed", "activating", "deactivating")
                    or attempt == OPTOUT_SETTLE_ATTEMPTS - 1):
                raise Refused("gateway boot unit is not an inactive owned actor")
            time.sleep(0.2)
        if row["UnitFileState"] == "enabled":
            legacy = link.parent.with_name("sysinit.target.requires") / link.name
            if not (link.is_symlink() or (unit == BOOT_FENCE_UNIT and legacy.is_symlink()
                                          and os.readlink(legacy) in
                                          (str(unit), "../" + unit.name))):
                raise Refused("enabled gateway boot unit lacks exact link")
            run("systemctl", "disable", name, timeout_s=10)
            run("systemctl", "daemon-reload", timeout_s=10)
        row = projection()
        if row["UnitFileState"] != "disabled" or link.exists() or link.is_symlink():
            raise Refused("gateway boot unit did not disable cleanly")


def admit_optout_actors(state):
    """Seal the pre-stop actor intent under the transaction lock.

    Taking the lock makes a serving authority close and exit; its
    ExecStopPost close needs the same lock. An actor seen mid-transition is
    therefore re-read with the lock released (bounded), never waited on
    while holding it; a transaction that close holds meanwhile is waited out
    the same way.
    """
    for attempt in range(OPTOUT_SETTLE_ATTEMPTS):
        try:
            with authority_transaction(state):
                stop_client = optout_client_stop_preflight(state)
                cfg = json.loads(read_root_file(state, 65536))
                for name in ("aegis-client.service", "aegis-auto-gateway-sockets.service",
                             "aegis-auto-gateway-authority.service"):
                    optout_actor_projection(name, cfg, attempts=1)
                return stop_client, optout_actor_intent(state, cfg)
        except (ActorTransition, TransactionBusy):
            if attempt == OPTOUT_SETTLE_ATTEMPTS - 1:
                raise
        time.sleep(0.2)
    raise Refused("opt-out actor admission did not settle")


def stopped_optout_actor(name, admitted):
    """Project an actor after its stop; one that failed meanwhile is reset.

    Opt-out's own lock makes the authority close the lease, so the data
    client (EOF) or the authority can exit 1 while the stop runs and end
    "failed". The projection admits that only process-less with an empty
    cgroup; resetting it is the same inverse as for a crashed actor.
    """
    row = optout_actor_projection(name, admitted)
    if row["ActiveState"] == "failed":
        run("systemctl", "reset-failed", name, timeout_s=10)
        row = optout_actor_projection(name, admitted)
    return row


def settle_optout_actors(state, admitted, stop_client):
    """Replay only owned before/after stop and disable states."""
    if stop_client:
        optout_pid1_self()
        if not optout_client_stop_preflight(state):
            raise Refused("opt-out client stop intent changed")
        row = optout_actor_projection("aegis-client.service", admitted)
        retire_optout_actor("aegis-client.service", row)
        if stopped_optout_actor("aegis-client.service", admitted)["ActiveState"] != "inactive":
            raise Refused("opt-out client stop did not settle")
    for name in ("aegis-auto-gateway-sockets.service",
                 "aegis-auto-gateway-authority.service"):
        optout_pid1_self()
        optout_client_stop_preflight(state)
        row = optout_actor_projection(name, admitted)
        retire_optout_actor(name, row)
        row = stopped_optout_actor(name, admitted)
        if row["ActiveState"] != "inactive":
            raise Refused("opt-out actor stop did not settle")
        if row["UnitFileState"] == "enabled":
            optout_pid1_self()
            optout_client_stop_preflight(state)
            optout_actor_projection(name, admitted)
            run("systemctl", "disable", name, timeout_s=30)
        row = optout_actor_projection(name, admitted)
        if row["UnitFileState"] != "disabled":
            raise Refused("opt-out actor disable did not settle")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("apply", "activate", "close", "status", "opt-out", "serve", "recover", "boot-recover", "boot-fence", "renew-identity"))
    parser.add_argument("--config", type=Path)
    parser.add_argument("--state", type=Path, default=STATE)
    parser.add_argument("--socket", type=Path, default=SOCKET)
    args = parser.parse_args()
    if args.action == "status":
        print(args.state.read_text() if args.state.exists() else '{"status":"not_installed"}')
        return 0
    if os.geteuid() != 0:
        raise Refused("root required")
    if args.action in ("apply", "activate", "serve", "recover", "boot-recover",
                       "renew-identity") and (UPGRADE_READY.exists() or
                                               UPGRADE_READY.is_symlink()):
        raise Refused("gateway package successor handoff keeps actors closed")
    if args.action == "renew-identity":
        if args.state != STATE or args.config is not None or args.socket != SOCKET:
            raise Refused("gateway identity writer uses fixed installed paths")
        renew_identity_closed(args.state)
        return 0
    if args.action == "opt-out":
        if args.state != STATE or args.config is not None or args.socket != SOCKET:
            raise Refused("gateway opt-out requires fixed installed paths")
        optout_pid1_self()
        if not args.state.exists():
            finalize_private_view_archive()
            admitted = json.loads(read_root_file(OPTOUT_ACTORS, 65536))
            retire_optout_actor_intent(args.state, admitted)
            return 0
        # Stop closes the kernel boundary through the authority unit first.
        # Do not hold Assessment while waiting for its ExecStopPost.
        stop_client, admitted = admit_optout_actors(args.state)
        settle_optout_actors(args.state, admitted, stop_client)
        with authority_transaction(args.state):
            opt_out(args.state)
        retire_optout_actor_intent(args.state, admitted)
        return 0
    if args.action == "recover":
        if args.state != STATE or args.config is not None or args.socket != SOCKET:
            raise Refused("gateway recovery uses fixed installed paths")
        if not os.environ.get("INVOCATION_ID"):
            raise Refused("gateway recovery must use installed PID1 unit")
        if not args.state.exists() and not table_exists():
            if CLIENT_STAGE.exists() or CLIENT_STAGE.is_symlink():
                rollback_gateway_client_units_without_gateway()
            if IDENTITY_STAGE.exists() or IDENTITY_STAGE.is_symlink():
                rollback_identity_writer_without_gateway()
            finalize_private_view_archive()
        elif args.state.exists():
            current = json.loads(read_root_file(args.state, 65536))
            if current.get("status") == "preparing_closed":
                with authority_transaction(args.state):
                    recover_closed_apply(args.state)
            elif current.get("status") == "closed":
                # A crash after the CLOSED journal write may have preceded
                # emergency retirement. An exact live deny with no journal is
                # bound to this state file and then retired; anything else stays.
                with authority_transaction(args.state):
                    settled_raw = read_root_file(args.state, 65536)
                    settled = json.loads(settled_raw)
                    retire_emergency(settled, state_raw=settled_raw)
                    require_client_egress_guard(settled, closed=True)
            if json.loads(read_root_file(args.state, 65536)).get("status") in (
                    "closed", "preparing_active", "active", "closing_units"):
                run("systemctl", "start", "aegis-auto-gateway-optout.service",
                    timeout_s=120)
        else:
            raise Refused("gateway recovery found a table without owned state")
        return 0
    if args.action == "boot-recover":
        if args.state != STATE or args.config is not None or args.socket != SOCKET:
            raise Refused("gateway boot recovery uses fixed installed paths")
        boot_recover_pid1_self()
        if not args.state.exists():
            if (args.state.is_symlink() or table_exists() or table_exists(EMERGENCY)
                    or EMERGENCY_INTENT.exists() or EMERGENCY_INTENT.is_symlink()
                    or BOOT_RECOVERY_INTENT.exists() or BOOT_RECOVERY_INTENT.is_symlink()
                    or CLIENT_STAGE.exists() or CLIENT_STAGE.is_symlink()
                    or IDENTITY_STAGE.exists() or IDENTITY_STAGE.is_symlink()
                    or VIEW_ROOT.exists() or VIEW_ROOT.is_symlink()
                    or view_runtime_owner_present()):
                raise Refused("gateway boot recovery found ownerless stage or policy")
            finalize_private_view_archive()
            return 0
        with authority_transaction(args.state):
            recover_cold_boot(args.state)
        return 0
    if args.action == "boot-fence":
        if args.state != STATE or args.config is not None or args.socket != SOCKET:
            raise Refused("gateway early boot fence uses fixed installed paths")
        try:
            boot_fence()
        except BaseException:
            # WantedBy=sysinit.target: a refusal never fails sysinit (or ssh).
            # The unit's ExecStartPre= already loaded the forward/LAN-DNS
            # failsafe before this process ran; re-assert it, unless this
            # boot's journaled emergency deny is already in place, which
            # boot recovery can resume on its own.
            if same_boot_ready_emergency():
                drop_failsafe()
            else:
                boot_failsafe()
            raise
        drop_failsafe()  # the owned emergency/CLOSED policy replaces it
        return 0
    lock_path = args.state.with_suffix(".lock")
    if args.action == "serve":
        serve(args.state, args.socket)
        return 0
    if args.action == "apply":
        if args.config != CONFIG_PATH or not os.environ.get("INVOCATION_ID"):
            raise Refused("gateway apply must use installed PID1 apply unit and fixed config")
        apply_pid1_self()
        require_nonroot_source()
        cfg = config(args.config)
        cfg["config_path"] = str(args.config)
        admit_dedicated_host()
        admit_lan_interfaces(cfg)
        if (args.state.exists() or args.state.is_symlink() or table_exists()
                or CLIENT_STAGE.exists() or CLIENT_STAGE.is_symlink()
                or IDENTITY_STAGE.exists() or IDENTITY_STAGE.is_symlink()):
            raise Refused("gateway apply requires an absent owner and unit stage")
        stage_identity_writer(cfg, args.state)
        stage_gateway_client_units(cfg, args.state)
        run("systemctl", "enable", "aegis-auto-gateway-boot-fence.service",
            timeout_s=10)
        boot_fence_enabled()
        run("systemctl", "enable", "aegis-auto-gateway-boot-recover.service",
            timeout_s=10)
        boot_recover_enabled()
        run("systemctl", "start", "aegisgateway.slice", timeout_s=10)
        require_client_egress_guard(cfg)
        with authority_transaction(args.state, config_path=args.config):
            apply(args.config, args.state)
        # Keep the CLOSED kernel boundary while the separate writer completes
        # any due issuance. No data actor starts until its readback settles.
        run("systemctl", "start", "aegis-auto-gateway-identity.service", timeout_s=150)
        require_client_egress_guard(cfg, closed=True)
        stage_private_view(cfg, args.state)
        verify_private_view()
        run("systemctl", "enable", "--now", "aegis-auto-gateway-authority.service",
            timeout_s=30)
        run("systemctl", "enable", "--now", "aegis-auto-gateway-sockets.service",
            timeout_s=30)
        run("systemctl", "start", "aegis-client.service", timeout_s=30)
        return 0
    if args.action == "close" and os.environ.get("INVOCATION_ID"):
        with authority_transaction(args.state):
            close(args.state)
        return 0
    lock_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with lock_path.open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action == "close":
            close(args.state)
        elif args.action == "serve":
            serve(args.state, args.socket)
        elif args.action == "activate":
            close(args.state)
            raise Refused("AUTO grant/tunnel guardian adapter absent; gateway remains closed")
        else:
            raise Refused("unknown gateway controller action")
    # The authority service also acquires this lock during ExecStartPre, so
    # start it only after the transaction lock is released.
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Refused, OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"B-14 refused: {exc}", file=sys.stderr)
        sys.exit(1)
