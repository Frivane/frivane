#!/usr/bin/python3
"""Private installed QA probes. Application results never grant acceptance.

All cases run, including after failures. An independent endpoint/packet review
must establish carriage or absence; this program always reports zero accepted
cells. It changes no product, routing, or firewall state.
"""
import argparse
import base64
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import stat
import struct
import time
import tomllib


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def public_ready(raw):
    ready = json.loads(raw)
    assert ready['schema'] == 'aegis_b03_six_endpoint_fixture_v1'
    assert ready['fixture_only'] is True and ready['operator_compatible'] is True
    assert set(ready['probes']) == {'tcp4', 'tcp6', 'udp4', 'udp6', 'dns4', 'dns6'}
    assert set(ready['dns_tcp']) == {'dns_tcp4', 'dns_tcp6'}
    addresses = []
    for family in (4, 6):
        family_addresses = set()
        for key in ('tcp', 'udp', 'dns', 'dns_tcp'):
            endpoint = ready['dns_tcp' if key == 'dns_tcp' else 'probes'][key + str(family)]
            assert set(endpoint) == {'address', 'port'}
            address = ipaddress.ip_address(endpoint['address'])
            assert (address.version == family and address.is_global and
                    not address.is_multicast and not address.is_unspecified and
                    not address.is_loopback and not address.is_reserved and
                    getattr(address, 'scope_id', None) is None)
            assert type(endpoint['port']) is int and 1 <= endpoint['port'] <= 65535
            assert key not in ('dns', 'dns_tcp') or endpoint['port'] == 53
            family_addresses.add(str(address))
        assert len(family_addresses) == 1
        addresses.extend(family_addresses)
    assert type(ready['expires_unix']) is int and ready['expires_unix'] > time.time() + 8
    return ready, sorted(addresses)


def private_ready(path):
    assert path.is_absolute() and '..' not in path.parts
    directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        parent = os.fstat(directory)
        assert parent.st_uid == os.geteuid() and stat.S_IMODE(parent.st_mode) == 0o700
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directory)
        try:
            before = os.fstat(fd)
            assert (stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and
                    before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600 and
                    0 < before.st_size <= 65536)
            raw = os.read(fd, 65537)
            after = os.fstat(fd)
            keys = ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode', 'st_nlink',
                    'st_size', 'st_mtime_ns', 'st_ctime_ns')
            assert len(raw) == before.st_size and all(
                getattr(before, key) == getattr(after, key) for key in keys)
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def remaining(peer, deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError('probe_budget_expired')
    peer.settimeout(left)


def exact(peer, count, deadline):
    out = bytearray()
    while len(out) < count:
        remaining(peer, deadline)
        part = peer.recv(count - len(out))
        if not part:
            raise EOFError('peer_closed')
        out.extend(part)
    return bytes(out)


def address_wire(address, port):
    ip = ipaddress.ip_address(address)
    return bytes([1 if ip.version == 4 else 4]) + ip.packed + struct.pack('!H', port)


def wire_address(raw, offset=0):
    atyp = raw[offset]
    size = {1: 4, 4: 16}.get(atyp)
    if size is None or len(raw) < offset + size + 3:
        raise ValueError('nonliteral_or_short_socks_address')
    address = str(ipaddress.ip_address(raw[offset+1:offset+1+size]))
    end = offset + 1 + size
    return address, int.from_bytes(raw[end:end+2], 'big'), end+2


def proxy_command(proxy, command, target, port, deadline, auth=None):
    family = socket.AF_INET if ipaddress.ip_address(proxy[0]).version == 4 else socket.AF_INET6
    peer = socket.socket(family, socket.SOCK_STREAM)
    try:
        remaining(peer, deadline)
        peer.connect(proxy)
        remaining(peer, deadline)
        peer.sendall(b'\x05\x01' + (b'\x02' if auth is not None else b'\x00'))
        if exact(peer, 2, deadline) != (b'\x05\x02' if auth is not None else b'\x05\x00'):
            raise ValueError('socks_auth_method_refused')
        if auth is not None:
            user, password = auth
            peer.sendall(b'\x01' + bytes([len(user)]) + user + bytes([len(password)]) + password)
            if exact(peer, 2, deadline) != b'\x01\x00':
                raise ValueError('socks_auth_refused')
        remaining(peer, deadline)
        peer.sendall(bytes([5, command, 0]) + address_wire(target, port))
        head = exact(peer, 4, deadline)
        if head[:3] != b'\x05\x00\x00':
            raise ValueError('socks_command_refused')
        size = {1: 4, 4: 16}.get(head[3])
        if size is None:
            raise ValueError('socks_bound_literal_required')
        bound = wire_address(bytes([head[3]]) + exact(peer, size+2, deadline))
        return peer, bound[:2]
    except BaseException:
        peer.close()
        raise


def exchange(address, port, transport, request, dns, deadline, proxy=None, auth=None):
    control = None
    peer = None
    try:
        if proxy is not None and transport == 'tcp':
            peer, _ = proxy_command(proxy, 1, address, port, deadline, auth)
        elif proxy is not None:
            control, bound = proxy_command(proxy, 3, '0.0.0.0', 0, deadline, auth)
            relay_ip, relay_port = bound
            if not relay_port:
                raise ValueError('socks_udp_zero_port')
            if ipaddress.ip_address(relay_ip).is_unspecified:
                relay_ip = proxy[0]
            family = socket.AF_INET if ipaddress.ip_address(relay_ip).version == 4 else socket.AF_INET6
            peer = socket.socket(family, socket.SOCK_DGRAM)
            remaining(peer, deadline)
            peer.connect((relay_ip, relay_port))
        else:
            family = socket.AF_INET if ipaddress.ip_address(address).version == 4 else socket.AF_INET6
            peer = socket.socket(family, socket.SOCK_STREAM if transport == 'tcp' else socket.SOCK_DGRAM)
            remaining(peer, deadline)
            peer.connect((address, port))
        payload = request
        if dns and transport == 'tcp':
            payload = len(request).to_bytes(2, 'big') + request
        elif proxy is not None and transport == 'udp':
            payload = b'\x00\x00\x00' + address_wire(address, port) + request
        remaining(peer, deadline)
        peer.sendall(payload)
        if transport == 'tcp':
            size = int.from_bytes(exact(peer, 2, deadline), 'big') if dns else len(request)
            if not 0 < size <= 4096:
                raise ValueError('response_size_refused')
            response = exact(peer, size, deadline)
        else:
            remaining(peer, deadline)
            response = peer.recv(8192)
            if proxy is not None:
                if response[:3] != b'\x00\x00\x00':
                    raise ValueError('socks_udp_header_refused')
                received_ip, received_port, offset = wire_address(response, 3)
                if received_ip != str(ipaddress.ip_address(address)) or received_port != port:
                    raise ValueError('socks_udp_origin_changed')
                response = response[offset:]
        return response
    finally:
        if peer is not None:
            peer.close()
        if control is not None:
            control.close()


def dns_query(name, qtype):
    wire = b''.join(bytes([len(part)]) + part for part in name.encode('ascii').split(b'.')) + b'\x00'
    return os.urandom(2) + struct.pack('!5H', 0x100, 1, 0, 0, 0) + wire + struct.pack('!HH', qtype, 1)


def dns_answer_address(request, response, kind):
    # These two owned responders have exact, intentionally narrow wire shapes.
    # Finding the expected address somewhere in a packet is not an answer proof.
    if len(request) < 17 or response[:2] != request[:2] or len(response) < len(request) + 12:
        return None
    flags = b'\x84\x00' if kind == 'local_preview' else b'\x81\x80'
    if response[2:12] != flags + b'\x00\x01\x00\x01\x00\x00\x00\x00':
        return None
    if response[12:len(request)] != request[12:]:
        return None
    answer = response[len(request):]
    if len(answer) < 12 or answer[:2] != b'\xc0\x0c' or answer[4:6] != b'\x00\x01':
        return None
    kind = int.from_bytes(answer[2:4], 'big')
    size = int.from_bytes(answer[10:12], 'big')
    if kind not in (1, 28) or size != (4 if kind == 1 else 16) or len(answer) != 12 + size:
        return None
    if request[-4:] != struct.pack('!HH', kind, 1):
        return None
    return ipaddress.ip_address(answer[12:])


def dns_name(packet, start):
    labels = []
    offset = start
    next_offset = None
    visited = set()
    while True:
        if offset >= len(packet) or offset in visited or len(visited) >= 128:
            raise ValueError('dns_name_refused')
        visited.add(offset)
        size = packet[offset]
        if size & 0xc0 == 0xc0:
            if offset + 1 >= len(packet):
                raise ValueError('dns_name_pointer_short')
            target = ((size & 0x3f) << 8) | packet[offset + 1]
            if target >= offset:
                raise ValueError('dns_name_pointer_forward')
            if next_offset is None:
                next_offset = offset + 2
            offset = target
            continue
        if size & 0xc0 or size > 63 or offset + 1 + size > len(packet):
            raise ValueError('dns_name_label_refused')
        if size == 0:
            return b'.'.join(labels).lower(), next_offset or offset + 1
        labels.append(packet[offset + 1:offset + 1 + size])
        if sum(len(part) + 1 for part in labels) > 255:
            raise ValueError('dns_name_too_long')
        offset += 1 + size


def valid_real_aaaa(request, response):
    if len(request) < 17 or len(response) < 29 or response[:2] != request[:2]:
        return False
    flags, qd, an, ns, ar = struct.unpack('!5H', response[2:12])
    if (not (flags & 0x8000) or flags & 0x7800 or flags & 0x0200 or
            flags & 0x000f or qd != 1 or not 1 <= an <= 16 or ns > 16 or ar > 16):
        return False
    try:
        question, offset = dns_name(response, 12)
        if (question != b'endpoint.b03.test' or offset + 4 > len(response) or
                response[offset:offset + 4] != b'\x00\x1c\x00\x01' or
                response[12:offset + 4] != request[12:]):
            return False
        offset += 4
        matched = False
        for number in range(an + ns + ar):
            owner, offset = dns_name(response, offset)
            if offset + 10 > len(response):
                return False
            rr_type, rr_class, _ttl, size = struct.unpack('!HHIH', response[offset:offset + 10])
            offset += 10
            if offset + size > len(response):
                return False
            payload = response[offset:offset + size]
            offset += size
            if number < an and owner == question and rr_type == 28 and rr_class == 1:
                if size != 16 or payload != ipaddress.IPv6Address('2001:db8:ae63::10').packed:
                    return False
                matched = True
        return matched and offset == len(response)
    except ValueError:
        return False


def valid_dns_response(request, response, kind, *, preview_pool=None):
    if kind == 'real':
        return valid_real_aaaa(request, response)
    address = dns_answer_address(request, response, kind)
    if kind == 'fixture':
        return (request[12:] == b'\x07example\x03com\x00\x00\x01\x00\x01' and
                address == ipaddress.IPv4Address('192.0.2.1'))
    if kind == 'local_preview':
        return (request[12:] == b'\x07example\x03com\x00\x00\x01\x00\x01' and
                isinstance(address, ipaddress.IPv4Address) and address in preview_pool)
    return False


def baseline_admits(baseline, ready_sha, roster):
    labels = {row[0] for row in roster}
    rows = baseline.get('checks')
    return (baseline.get('mode') == 'baseline' and baseline.get('ready_sha256') == ready_sha and
            baseline.get('total_checks') == baseline.get('passed_application_policy_checks') == len(roster) and
            type(rows) is list and len(rows) == len(roster) and
            {row.get('label') for row in rows if type(row) is dict} == labels and
            all(type(row) is dict and row.get('expected') == 'response' and
                row.get('response_received') is True and row.get('application_policy_check') is True
                for row in rows))


def installed_config(path):
    # Read the already installed V2 config as root. Neither its bytes nor any
    # credential may enter argv, receipts, exceptions, or a proxy URL.
    if path != Path('/etc/aegis/client/aegis.toml'):
        raise ValueError('socks_installed_config_path_refused')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if not (stat.S_ISREG(before.st_mode) and before.st_uid == 0 and
                before.st_nlink == 1 and stat.S_IMODE(before.st_mode) in (0o600, 0o640) and
                0 < before.st_size <= 65536):
            raise ValueError('socks_installed_config_metadata_refused')
        raw = os.read(fd, 65537)
        after = os.fstat(fd)
        identity = ('st_dev', 'st_ino', 'st_uid', 'st_gid', 'st_mode', 'st_nlink',
                    'st_size', 'st_mtime_ns', 'st_ctime_ns')
        if len(raw) != before.st_size or any(getattr(before, key) != getattr(after, key)
                                               for key in identity):
            raise ValueError('socks_installed_config_changed')
    finally:
        os.close(fd)
    return tomllib.loads(raw.decode('utf-8')), sha(raw)


def socks_installed_auth(path, proxy):
    parsed, config_sha = installed_config(path)
    socks = parsed['socks']
    user = socks.get('auth_user', 'aegis')
    token = socks['auth_token']
    literal = '[%s]:%d' % proxy if ipaddress.ip_address(proxy[0]).version == 6 else '%s:%d' % proxy
    if (parsed.get('ingress', {}).get('primary') != 'socks5' or
            socks.get('listen') != literal or
            not isinstance(user, str) or not isinstance(token, str) or
            not 1 <= len(user.encode('utf-8')) <= 255 or
            len(token) != 64 or any(ch not in '0123456789abcdefABCDEF' for ch in token)):
        raise ValueError('socks_installed_auth_policy_refused')
    return (user.encode('utf-8'), token.encode('ascii')), config_sha


def wide_installed_pool(path, mode, claimed):
    parsed, config_sha = installed_config(path)
    wide = parsed.get('ingress', {}).get('wide', {})
    actual = wide.get('dns_preview_fake_ip_pool', '198.18.0.0/15')
    if (parsed.get('ingress', {}).get('primary') != 'wide' or
            wide.get('enabled') is not True or
            wide.get('ipv6_tun_carried') is not (mode == 'full-wide-tun') or
            claimed != actual):
        raise ValueError('wide_installed_preview_policy_refused')
    return ipaddress.IPv4Network(actual, strict=True), config_sha


def cases(ready):
    result = []
    for family in (4, 6):
        for transport in ('tcp', 'udp'):
            endpoint = ready['probes'][transport+str(family)]
            result.append((transport+str(family), family, transport, endpoint['address'], endpoint['port'], None))
        for transport in ('udp', 'tcp'):
            result.append(('dns-fixture'+str(family)+'-'+transport, family, transport,
                           ready['probes']['dns'+str(family)]['address'], 53, 'fixture'))
            result.append(('dns-real-AAAA'+str(family)+'-'+transport, family, transport,
                           ready['probes']['dns'+str(family)]['address'], 53, 'real'))
    return result


def expected(mode, family, label):
    """Designed outcome of one check (r24 matrix ruling; docs/users/linux/modes.md).

    socks-only carries every check through the relay.

    wide-redirect-safe (Limited) carries IPv4 TCP only, including DNS over TCP.
    IPv6 and every direct UDP datagram, including DNS sent straight to a remote
    resolver, are blocked fail-closed by the guard's REJECT/DROP: a blocked check
    must show 0 client-uplink and 0 endpoint packets and is never counted as
    carried. The local fake-IP preview serves the system resolver only.

    full-wide-tun carries every check. install.sh activate_wide_capture and
    setup-wide-linux-redirect.sh REDIRECT external UDP, including DNS, to the UDP
    carry proxy (981, MASQUE preferred); the local fake-IP listener serves only
    the system resolver. A direct UDP/53 query to a remote resolver is therefore
    carried by design, not a lost preview: the endpoint must see the exact
    request from the relay's address and the client uplink must carry nothing
    toward the resolver.
    """
    udp = label.startswith('udp') or label.endswith('-udp')
    if mode == 'wide-redirect-safe' and (family == 6 or udp):
        return 'candidate_block'
    return 'response'


# Local guard outcomes: DROP -> timeout; OUTPUT REJECT of a datagram -> EPERM/EACCES;
# icmp port-unreachable or tcp-reset at connect -> ECONNREFUSED; tcp-reset after
# connect -> ECONNRESET. Only a candidate: packet readback must prove the absence.
GUARD_BLOCK_ERRNOS = frozenset((errno.EACCES, errno.EPERM, errno.ENETUNREACH,
                                errno.EHOSTUNREACH, errno.ETIMEDOUT,
                                errno.ECONNREFUSED, errno.ECONNRESET))


def guard_block_candidate(exc):
    return (isinstance(exc, TimeoutError) or
            isinstance(exc, OSError) and exc.errno in GUARD_BLOCK_ERRNOS)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--mode', choices=('baseline', 'socks-only', 'wide-redirect-safe', 'full-wide-tun'), required=True)
    parser.add_argument('--ready', type=Path, required=True)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--proxy-ip')
    parser.add_argument('--proxy-port', type=int)
    parser.add_argument('--socks-config', type=Path)
    parser.add_argument('--wide-config', type=Path)
    parser.add_argument('--preview-pool', help='exact IPv4 CIDR read from the sealed installed configuration')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    ready_raw = private_ready(args.ready)
    ready, endpoint_addresses = public_ready(ready_raw)
    roster = cases(ready)
    if args.mode != 'baseline':
        baseline = json.loads(args.baseline.read_bytes())
        assert baseline_admits(baseline, sha(ready_raw), roster)
    proxy = None
    auth = None
    config_sha = None
    if args.mode == 'socks-only':
        assert args.proxy_ip is not None and 1 <= args.proxy_port <= 65535
        assert args.proxy_port not in (443, 8443, 2443), "plaintext SOCKS auth overlaps captured relay port"
        assert ipaddress.ip_address(args.proxy_ip).is_loopback
        proxy = (args.proxy_ip, args.proxy_port)
        assert args.wide_config is None
        auth, config_sha = socks_installed_auth(args.socks_config, proxy)
    else:
        assert args.proxy_ip is args.proxy_port is args.socks_config is None
    if args.mode in ('wide-redirect-safe', 'full-wide-tun'):
        assert args.preview_pool is not None
        preview_pool, config_sha = wide_installed_pool(
            args.wide_config, args.mode, args.preview_pool)
    else:
        assert args.preview_pool is args.wide_config is None
        preview_pool = None
    args.output.mkdir(mode=0o700)
    rows = []
    for label, family, transport, address, port, dns in roster:
        request = os.urandom(32) if dns is None else dns_query('endpoint.b03.test' if dns == 'real' else 'example.com', 28 if dns == 'real' else 1)
        begin = time.monotonic()
        want = expected(args.mode, family, label)
        row = dict(label=label, family=family, transport=transport, address=address,
                   port=port, expected=want, request_sha256=sha(request),
                   request_base64=base64.b64encode(request).decode(), start_unix_ns=time.time_ns(),
                   candidate_block_observed=False, local_preview_only=False)
        try:
            # An expired/dead fixture supplies neither carriage nor denial proof.
            assert time.time() + 8 < ready['expires_unix'], 'fixture_lease_insufficient'
            response = exchange(address, port, transport, request, dns is not None,
                                begin+8, proxy, auth)
            row.update(response_received=True, response_sha256=sha(response), response_bytes=len(response))
            kind = 'local_preview' if want == 'local_preview' else dns
            valid = response == request if kind is None else valid_dns_response(
                request, response, kind, preview_pool=preview_pool)
            row['application_policy_check'] = want in ('response', 'local_preview') and valid
            row['local_preview_only'] = want == 'local_preview' and valid
        except (TimeoutError, OSError, EOFError, ValueError, AssertionError) as exc:
            # A missing response is only a candidate. A separate live fixture
            # readback and packet capture must prove that the guard blocked it.
            row.update(response_received=False, error=type(exc).__name__,
                       application_policy_check=False,
                       candidate_block_observed=(want == 'candidate_block' and
                                                 guard_block_candidate(exc)))
        row['observation_matches_expected'] = (row['application_policy_check'] or
                                                row.get('candidate_block_observed', False))
        row.update(elapsed_ms=round((time.monotonic()-begin)*1000), end_unix_ns=time.time_ns())
        rows.append(row)
        with (args.output/(label+'.json')).open('x') as stream:
            json.dump(row, stream, sort_keys=True); stream.write('\n')
    result = dict(schema='aegis_b03_mode_application_probes_v1', mode=args.mode,
                  source_sha256=sha(Path(__file__).read_bytes()), ready_sha256=sha(ready_raw),
                  ready_expires_unix=ready['expires_unix'], endpoint_addresses=endpoint_addresses,
                  installed_socks_config_sha256=config_sha,
                  preview_pool=str(preview_pool) if preview_pool is not None else None,
                  checks=rows, total_checks=len(rows),
                  passed_application_policy_checks=sum(r['application_policy_check'] for r in rows),
                  observed_expected_cases=sum(r['observation_matches_expected'] for r in rows),
                  accepted_cells=0, independent_packet_endpoint_review_required=True)
    with (args.output/'result.json').open('x') as stream:
        json.dump(result, stream, sort_keys=True); stream.write('\n')
    print(json.dumps({k:v for k,v in result.items() if k != 'checks'}, sort_keys=True))
    return 0 if result['observed_expected_cases'] == len(rows) else 1


if __name__ == '__main__':
    raise SystemExit(main())
