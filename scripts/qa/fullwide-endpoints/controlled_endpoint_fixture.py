#!/usr/bin/env python3
"""Independent, finite controlled endpoints for B03 probes (not acceptance).

Run on a disposable, independently owned endpoint host. No Aegis commands,
firewall, routes, or service manager calls occur here. The published JSON is
valid as the ``probes`` object of device_fullwide_acceptance.py only when the
DNS sockets use port 53.
"""
import argparse
import errno
import ipaddress
import json
import os
from pathlib import Path
import selectors
import signal
import socket
import stat
import time


KEYS = ("tcp4", "tcp6", "udp4", "udp6", "dns4", "dns6")
DNS_TCP_KEYS = ("dns_tcp4", "dns_tcp6")
QUESTION = b"\x07example\x03com\x00\x00\x01\x00\x01"
QUESTION_AAAA = b"\x08endpoint\x03b03\x04test\x00\x00\x1c\x00\x01"
DNS_ANSWERS = {
    QUESTION: (b"\x00\x01", ipaddress.IPv4Address("192.0.2.1").packed),
    QUESTION_AAAA: (b"\x00\x1c", ipaddress.IPv6Address("2001:db8:ae63::10").packed),
}
MAX_PEERS_PER_FAMILY = 4
PEER_MAX_SECONDS = 30


def read_question(data):
    # The acceptance operators use exactly these two queries; reject all other
    # packet shapes, compression, fragments, and trailing bytes.
    if (len(data) < 12 or data[2:12] != b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" or
            data[12:] not in DNS_ANSWERS):
        return None
    return data[:2], data[12:]


def dns_answer(data):
    parsed = read_question(data)
    if parsed is None:
        return None
    ident, question = parsed
    rr_type, address = DNS_ANSWERS[question]
    # ID, standard response/no error, one question, one exact A/AAAA answer, TTL 0.
    return (ident + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question +
            b"\xc0\x0c" + rr_type + b"\x00\x01\x00\x00\x00\x00" +
            len(address).to_bytes(2, 'big') + address)


def publish(path, record):
    path = Path(path)
    if not path.is_absolute() or '..' in path.parts or path.name in ('', '.', '..'):
        raise ValueError("absolute, nontraversing ready path required")
    raw = (json.dumps(record, sort_keys=True, indent=2) + "\n").encode()
    directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    created = False
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        info = os.fstat(directory)
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("ready parent must be private and owned by fixture operator")
        fd = os.open(path.name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        created = True
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.fsync(directory)
        except BaseException:
            if created:
                os.unlink(path.name, dir_fd=directory)
            raise
    finally:
        os.close(directory)


def linux_identity():
    """Bind readiness to a Linux boot and process incarnation when available."""
    boot = Path('/proc/sys/kernel/random/boot_id')
    stat_path = Path('/proc/self/stat')
    if not boot.exists() or not stat_path.exists():
        return {'boot_id': None, 'start_ticks': None}
    raw = stat_path.read_text()
    fields = raw[raw.rfind(')') + 2:].split()
    return {'boot_id': boot.read_text().strip(), 'start_ticks': int(fields[19])}


def close_peer(selector, peers, channel):
    # Only sockets accepted by this process are ever retired.
    selector.unregister(channel)
    peers.pop(channel)
    channel.close()


def peer_step(channel, state, mask, selector, now):
    """Nonblocking exact echo with explicit read/write readiness and a 4 KiB cap."""
    if mask & selectors.EVENT_READ:
        try:
            data = channel.recv(4096 - state['total'])
        except BlockingIOError:
            data = None
        if data == b'':
            state['closing'] = True
        elif data:
            state['total'] += len(data)
            if state.get('dns_tcp'):
                state['request'].extend(data)
                request = state['request']
                if len(request) >= 2:
                    size = int.from_bytes(request[:2], 'big')
                    if size not in {12 + len(question) for question in DNS_ANSWERS} or len(request) > size + 2:
                        return False
                    if len(request) == size + 2:
                        answer = dns_answer(bytes(request[2:]))
                        if answer is None:
                            return False
                        state['pending'].extend(len(answer).to_bytes(2, 'big') + answer)
                        state['closing'] = True
            else:
                state['pending'].extend(data)
            state['seen'] = now
            if state['total'] == 4096:
                state['closing'] = True
    if mask & selectors.EVENT_WRITE and state['pending']:
        try:
            sent = channel.send(state['pending'])
        except BlockingIOError:
            sent = None
        if sent == 0:
            raise ConnectionError('accepted peer stopped writing')
        if sent:
            del state['pending'][:sent]
            state['seen'] = now
    if state['closing'] and not state['pending']:
        return False
    wanted = (selectors.EVENT_READ if not state['closing'] and state['total'] < 4096 else 0)
    if state['pending']:
        wanted |= selectors.EVENT_WRITE
    selector.modify(channel, wanted, 'peer')
    return True


def retire_idle(selector, peers, now, seconds):
    for channel, state in list(peers.items()):
        if now - state['seen'] >= seconds or now - state['accepted'] >= PEER_MAX_SECONDS:
            close_peer(selector, peers, channel)


def source_allowed(source, role, allowed):
    family = 4 if role.endswith('4') else 6
    try:
        return ipaddress.ip_address(source[0]) in allowed[family]
    except ValueError:
        return False


def admit_tcp(source, role, allowed, peers):
    family = 4 if role.endswith('4') else 6
    return (source_allowed(source, role, allowed) and len(peers) < 32 and
            sum(state['family'] == family for state in peers.values()) < MAX_PEERS_PER_FAMILY)


def send_datagram(channel, data, source):
    try:
        return channel.sendto(data, source) == len(data)
    except OSError as error:
        if error.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR, errno.ENOBUFS):
            return False  # Drop this one datagram; keep the bounded fixture alive.
        raise


def validate_addresses(ipv4, ipv6, allow_ipv4, allow_ipv6):
    addresses = {}
    allowed = {}
    for family, value in ((4, ipv4), (6, ipv6)):
        address = ipaddress.ip_address(value)
        if address.version != family or address.is_unspecified or address.is_multicast or getattr(address, 'scope_id', None):
            raise ValueError("literal controlled address/family required")
        addresses[family] = str(address)
    if any(not ipaddress.ip_address(value).is_loopback for value in addresses.values()) and (
            allow_ipv4 is None or allow_ipv6 is None):
        raise ValueError("nonloopback binding requires both explicit source allowlist addresses")
    allowed_inputs = ((4, ('127.0.0.1',) if allow_ipv4 is None else allow_ipv4),
                      (6, ('::1',) if allow_ipv6 is None else allow_ipv6))
    for family, values in allowed_inputs:
        if isinstance(values, str):
            values = (values,)  # Preserve the original single-source call contract.
        if not 1 <= len(values) <= 4:
            raise ValueError("one to four literal sources per family required")
        entries = []
        for value in values:
            address = ipaddress.ip_address(value)
            if (address.version != family or address.is_unspecified or address.is_multicast or
                    getattr(address, 'scope_id', None) or address in entries):
                raise ValueError("distinct literal source allowlist/family required")
            entries.append(address)
        allowed[family] = tuple(entries)
    return addresses, allowed


def serve(args):
    if not 5 <= args.seconds <= 1800:
        raise ValueError("fixture lifetime must be 5..1800 seconds")
    if not 1 <= args.peer_idle_seconds <= 30:
        raise ValueError("peer idle lifetime must be 1..30 seconds")
    addresses, allowed = validate_addresses(args.ipv4, args.ipv6, args.allow_ipv4, args.allow_ipv6)
    if not 1 <= args.dns_port <= 65535:
        raise ValueError("invalid DNS port")
    selector = selectors.DefaultSelector()
    sockets = []
    peers = {}
    endpoints = {}
    stop = False

    def mark_stop(_signal, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, mark_stop)
    signal.signal(signal.SIGINT, mark_stop)
    try:
        for key in KEYS + DNS_TCP_KEYS:
            family = socket.AF_INET if key.endswith("4") else socket.AF_INET6
            port = args.dns_port if key.startswith("dns") else 0
            kind = socket.SOCK_STREAM if key.startswith(("tcp", "dns_tcp")) else socket.SOCK_DGRAM
            channel = socket.socket(family, kind)
            sockets.append(channel)
            if family == socket.AF_INET6:
                channel.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            channel.bind((addresses[4 if family == socket.AF_INET else 6], port))
            channel.setblocking(False)
            if kind == socket.SOCK_STREAM:
                channel.listen(8)
            selector.register(channel, selectors.EVENT_READ, key)
            endpoints[key] = {"address": addresses[4 if family == socket.AF_INET else 6], "port": channel.getsockname()[1]}

        record = {"schema": "aegis_b03_six_endpoint_fixture_v1", "fixture_only": True,
                  "pid": os.getpid(), "started_unix": int(time.time()), "expires_unix": int(time.time()) + args.seconds,
                  "operator_compatible": args.dns_port == 53,
                  "allowed_sources": {str(family): [str(value) for value in values]
                                      for family, values in allowed.items()},
                  "tcp_peer_max_seconds": PEER_MAX_SECONDS,
                  "tcp_per_family_limit": MAX_PEERS_PER_FAMILY,
                  "probes": {key: endpoints[key] for key in KEYS},
                  "dns_tcp": {key: endpoints[key] for key in DNS_TCP_KEYS},
                  **linux_identity()}
        publish(args.ready, record)
        deadline = time.monotonic() + args.seconds
        while not stop and time.monotonic() < deadline:
            retire_idle(selector, peers, time.monotonic(), args.peer_idle_seconds)
            for key, mask in selector.select(min(0.2, max(0, deadline - time.monotonic()))):
                channel = key.fileobj
                role = key.data
                if role.startswith(("tcp", "dns_tcp")):
                    conn, source = channel.accept()
                    conn.setblocking(False)
                    if not admit_tcp(source, role, allowed, peers):
                        conn.close()
                        continue
                    now = time.monotonic()
                    peers[conn] = {'pending': bytearray(), 'total': 0, 'closing': False,
                                   'seen': now, 'accepted': now,
                                   'dns_tcp': role.startswith('dns_tcp'), 'request': bytearray(),
                                   'family': 4 if role.endswith('4') else 6}
                    selector.register(conn, selectors.EVENT_READ, "peer")
                elif role == "peer":
                    try:
                        if not peer_step(channel, peers[channel], mask, selector, time.monotonic()):
                            close_peer(selector, peers, channel)
                    except (ConnectionError, OSError):
                        close_peer(selector, peers, channel)
                elif role.startswith("udp"):
                    data, source = channel.recvfrom(4096)
                    if data and source_allowed(source, role, allowed):
                        send_datagram(channel, data, source)
                else:
                    data, source = channel.recvfrom(512)
                    answer = dns_answer(data) if source_allowed(source, role, allowed) else None
                    if answer:
                        send_datagram(channel, answer, source)
    finally:
        for conn in peers:
            conn.close()
        for channel in sockets:
            channel.close()
        selector.close()
        # Keep readiness as an immutable receipt, but it is no longer live.


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ipv4", default="127.0.0.1", help="literal bind address; defaults to loopback")
    parser.add_argument("--ipv6", default="::1", help="literal bind address; defaults to loopback")
    parser.add_argument("--allow-ipv4", action="append", help="literal observed source over IPv4; repeat up to four times; required with nonloopback bind")
    parser.add_argument("--allow-ipv6", action="append", help="literal observed source over IPv6; repeat up to four times; required with nonloopback bind")
    parser.add_argument("--ready", required=True)
    parser.add_argument("--seconds", type=int, default=300)
    parser.add_argument("--peer-idle-seconds", type=int, default=10)
    parser.add_argument("--dns-port", type=int, default=53, help="53 for real operator; alternate port for inert tests only")
    args = parser.parse_args()
    serve(args)


if __name__ == "__main__":
    main()
