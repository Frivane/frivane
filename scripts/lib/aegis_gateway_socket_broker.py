#!/usr/bin/env python3
"""B-14 privileged socket creator, confined to the same flat client slice.

This actor is deliberately not installed or started until the whole gateway
transaction, PID1 privilege split and real packet path are qualified. The
unprivileged client receives only source-scoped transparent socket FDs.
"""
import array
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import select
import socket
import stat
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).parent))
import aegis_gateway_control as gateway

SOCKET = Path('/run/aegis-auto-gateway/fd.sock')
MAX_REQUEST = 1024
MAX_RESPONSE = 32


class Refused(ValueError):
    pass


def _strict_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise Refused('duplicate broker request key')
        value[key] = item
    return value


def endpoint(value, *, allow_unspecified=False):
    if type(value) is not dict or set(value) != {'ip', 'port'}:
        raise Refused('broker endpoint fields changed')
    ip, port = value['ip'], value['port']
    if type(ip) is not str or type(port) is not int or not 1 <= port <= 65535:
        raise Refused('broker endpoint type changed')
    try:
        address = ipaddress.ip_address(ip)
    except ValueError as error:
        raise Refused('broker endpoint is not numeric') from error
    if (address.version != 4 or str(address) != ip or address.is_multicast
            or (address.is_unspecified and not allow_unspecified)):
        raise Refused('broker endpoint family or source changed')
    return (ip, port)


def request_shape(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_REQUEST:
        raise Refused('broker request size changed')
    try:
        request = json.loads(raw.decode('ascii'), object_pairs_hook=_strict_pairs)
    except (UnicodeError, ValueError) as error:
        raise Refused('broker request malformed') from error
    if type(request) is not dict or request.get('schema') != 1:
        raise Refused('broker request schema changed')
    if request.get('action') == 'listener':
        if set(request) != {'schema', 'action', 'transport', 'listen'} or \
                request['transport'] not in ('tcp', 'udp'):
            raise Refused('broker listener request changed')
        endpoint(request['listen'], allow_unspecified=True)
    elif request.get('action') == 'reply':
        if set(request) != {'schema', 'action', 'transport', 'bind', 'peer'} or \
                request['transport'] != 'udp':
            raise Refused('broker reply request changed')
        endpoint(request['bind'])
        endpoint(request['peer'])
    else:
        raise Refused('broker action unavailable')
    return request


def admit_request(request, cfg, now_ns, boot_id):
    # Schema 2 is the same owner with bridge port scopes; the broker's tuple
    # admission below does not depend on the port-scope roster.
    if cfg.get('schema') not in (1, 2) or cfg.get('status') not in ('closed', 'active'):
        raise Refused('broker has no settled owned gateway')
    if request['action'] == 'listener':
        if request['listen'] != {'ip': '0.0.0.0', 'port': cfg['listen_port']}:
            raise Refused('listener differs from signed gateway scope')
        return
    if (cfg['status'] != 'active' or cfg.get('lease_boot_id') != boot_id or
            type(cfg.get('lease_until_monotonic_ns')) is not int or
            not now_ns < cfg['lease_until_monotonic_ns'] <= now_ns + 500_000_000):
        raise Refused('reply socket has no current authenticated ACK lease')
    peer = ipaddress.ip_address(request['peer']['ip'])
    if not any(peer in ipaddress.ip_network(cidr, strict=True)
               for item in cfg['lan'] for cidr in item['client_cidrs']):
        raise Refused('reply peer is outside signed LAN client scope')
    bind = ipaddress.ip_address(request['bind']['ip'])
    if bind.is_unspecified or bind.is_multicast or bind.is_loopback:
        raise Refused('reply original destination is not unicast')
    # With CAP_NET_BIND_SERVICE a reply socket could otherwise take any
    # host-local privileged port. TPROXY only captures host-local DNS.
    if host_local_address(str(bind)) and request['bind']['port'] != 53:
        raise Refused('reply original destination is a host address')


def host_local_address(ip):
    """True when ip is assigned to this host (a plain bind succeeds)."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind((ip, 0))
        return True
    except OSError:
        return False
    finally:
        probe.close()


def _transparent(sock):
    sock.setsockopt(socket.SOL_IP, socket.IP_TRANSPARENT, 1)
    if sock.getsockopt(socket.SOL_IP, socket.IP_TRANSPARENT) != 1:
        raise Refused('IP_TRANSPARENT readback changed')


def create_fd(request):
    if request['action'] == 'listener':
        transport = request['transport']
        sock = socket.socket(socket.AF_INET,
                             socket.SOCK_STREAM if transport == 'tcp' else socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            _transparent(sock)
            if transport == 'udp':
                sock.setsockopt(socket.SOL_IP, 20, 1)  # IP_RECVORIGDSTADDR
            sock.bind(endpoint(request['listen'], allow_unspecified=True))
            if transport == 'tcp':
                sock.listen(1024)
            sock.setblocking(False)
            return sock
        except BaseException:
            sock.close()
            raise
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        _transparent(sock)
        sock.bind(endpoint(request['bind']))
        sock.connect(endpoint(request['peer']))
        sock.setblocking(False)
        return sock
    except BaseException:
        sock.close()
        raise


_FULL = {'at': None, 'key': None, 'events': None}
LEASE_FIELDS = ('lease_until_monotonic_ns', 'lease_boot_id')


def current_state():
    """The owned state; its full source/topology/policy proof is cached.

    Every request still reads the authority's state (status and the ACK-bound
    lease it renews every 200 ms after its own per-renewal checks). The full
    proof reruns when anything but the lease fields changes, on any link,
    address, route or rule event, and at least every FULL_RECHECK_SECONDS.
    """
    cfg = json.loads(gateway.read_root_file(gateway.STATE, 65536))
    key = json.dumps({k: v for k, v in cfg.items() if k not in LEASE_FIELDS},
                     sort_keys=True)
    if _FULL['events'] is None:
        _FULL['events'] = gateway.RouteEvents()
    now = time.monotonic()
    if (_FULL['key'] != key or _FULL['at'] is None or
            now - _FULL['at'] >= gateway.FULL_RECHECK_SECONDS or
            _FULL['events'].pending()):
        _FULL['key'] = None
        if gateway.live_source_hashes(cfg) != cfg.get('source_hashes'):
            raise Refused('broker source generation changed')
        if any(gateway.generation(item['interface']) !=
               cfg['generations'][item['interface']] for item in cfg['lan']):
            raise Refused('broker LAN interface generation changed')
        # A lapsed element is the authority's to close; the broker refuses the
        # request below (expired lease) instead of escalating to an emergency.
        gateway.verify_owned_policy(cfg, allow_expired=True)
        _FULL.update(at=now, key=key)
    return cfg


def handle(peer):
    peer.settimeout(0.5)
    pidfd = None
    created = None
    try:
        pid, start, pidfd = gateway.live_client_peer(peer)
        raw, anc, flags, _ = peer.recvmsg(MAX_REQUEST + 1, socket.CMSG_SPACE(4))
        if anc or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            raise Refused('broker request ancillary or truncation changed')
        request = request_shape(raw)
        cfg = current_state()
        boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        admit_request(request, cfg, time.monotonic_ns(), boot_id)
        stat_line = Path(f'/proc/{pid}/stat').read_text()
        current_start = int(stat_line[stat_line.rfind(')') + 2:].split()[19])
        poller = select.poll()
        poller.register(pidfd, select.POLLIN)
        if current_start != start or poller.poll(0):
            raise Refused('broker client process generation changed')
        created = create_fd(request)
        if request['action'] == 'reply':
            # A queued request must not mint a reply FD from an expired ACK.
            latest = current_state()
            admit_request(request, latest, time.monotonic_ns(), boot_id)
        # Source-owned broker and client must share the flat slice. Socket
        # cgroup classification stays with the creator after SCM_RIGHTS.
        own_group = Path('/proc/self/cgroup').read_text()
        if not any(line.split(':', 2)[-1] ==
                   '/aegisgateway.slice/aegis-auto-gateway-sockets.service'
                   for line in own_group.splitlines()):
            raise Refused('broker socket creator is outside guarded slice')
        peer.sendmsg([b'FD\n'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                    array.array('i', [created.fileno()]))])
    except (OSError, ValueError, KeyError, TypeError, gateway.Refused):
        try:
            peer.sendall(b'NO\n')
        except OSError:
            pass
    finally:
        if created is not None:
            created.close()
        if pidfd is not None:
            os.close(pidfd)
        peer.close()


def reclaim_dead_broker_socket(path):
    """Remove a socket inode left when SIGKILL skips the listener cleanup.

    A listening broker still answers a connect, and that path is refused.
    A symlink or a non-socket is refused too. The owner must be this process.
    """
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if (stat.S_ISLNK(info.st_mode) or not stat.S_ISSOCK(info.st_mode)
            or info.st_uid != os.geteuid()):
        raise Refused('broker socket path already exists')
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        probe.settimeout(0.2)
        try:
            probe.connect(str(path))
        except ConnectionRefusedError:
            pass
        except OSError:
            raise Refused('broker socket path already exists') from None
        else:
            raise Refused('broker socket path already exists')
    finally:
        probe.close()
    path.unlink()
    return True


def main():
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0) != 0 or libc.prctl(3, 0, 0, 0, 0) != 0:
        raise Refused('broker process must be undumpable to the capless client')
    gateway.own_pid1_actor('aegis-auto-gateway-sockets.service', gateway.BROKER_UNIT,
                           '/aegisgateway.slice/aegis-auto-gateway-sockets.service')
    gateway.verify_private_view()
    # Do the first full source/ELF hash and exact closed-policy readback before
    # publishing any FD endpoint. A bounded client bind must not outwait the
    # 500 ms ACK lease while a cold broker hashes its installed executable.
    current_state()
    reclaim_dead_broker_socket(SOCKET)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        listener.bind(str(SOCKET))
        gateway.publish_private_client_socket(SOCKET)
        listener.listen(16)
        while True:
            peer, _ = listener.accept()
            handle(peer)
    finally:
        listener.close()
        SOCKET.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
