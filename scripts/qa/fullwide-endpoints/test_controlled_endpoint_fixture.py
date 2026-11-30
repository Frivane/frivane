#!/usr/bin/env python3
"""Focused fixture regression, with bounded live sockets on Linux only."""
import errno
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import selectors
import socket
import stat
import subprocess
import sys
import tempfile
import time

source = Path(__file__).with_name('controlled_endpoint_fixture.py')
spec = importlib.util.spec_from_file_location('fixture', source)
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


class FakeSelector:
    def __init__(self):
        self.mask = None

    def modify(self, channel, mask, role):
        assert role == 'peer'
        self.mask = mask


class PartialSocket:
    def __init__(self, payload):
        self.payload = payload
        self.sent = bytearray()
        self.calls = 0

    def recv(self, _count):
        result, self.payload = self.payload, b''
        return result

    def send(self, data):
        self.calls += 1
        if self.calls == 2:
            raise BlockingIOError()
        count = 3 if self.calls == 1 else len(data)
        self.sent.extend(data[:count])
        return count


def test_partial():
    payload = bytes(range(32))
    channel = PartialSocket(payload)
    selector = FakeSelector()
    state = {'pending': bytearray(), 'total': 0, 'closing': False, 'seen': 0.0}
    assert fixture.peer_step(channel, state, selectors.EVENT_READ, selector, 1.0)
    assert selector.mask == selectors.EVENT_READ | selectors.EVENT_WRITE
    assert fixture.peer_step(channel, state, selectors.EVENT_WRITE, selector, 2.0)
    assert len(state['pending']) == 29
    assert fixture.peer_step(channel, state, selectors.EVENT_WRITE, selector, 3.0)
    assert len(state['pending']) == 29  # EWOULDBLOCK preserves queued bytes.
    assert fixture.peer_step(channel, state, selectors.EVENT_WRITE, selector, 4.0)
    assert channel.sent == payload and not state['pending']
    assert selector.mask == selectors.EVENT_READ
    assert not fixture.peer_step(channel, state, selectors.EVENT_READ, selector, 5.0)


def test_idle_ownership():
    selector = selectors.DefaultSelector()
    peers = {}
    remote = []
    try:
        for _ in range(32):
            local, other = socket.socketpair()
            remote.append(other)
            selector.register(local, selectors.EVENT_READ, 'peer')
            peers[local] = {'pending': bytearray(), 'total': 0, 'closing': False,
                            'seen': 0.0, 'accepted': 0.0, 'family': 4}
        active = next(iter(peers))
        peers[active]['seen'] = 9.0
        idle = [channel for channel in peers if channel is not active]
        fixture.retire_idle(selector, peers, 10.0, 10)
        assert len(peers) == 1 and active in peers
        assert all(channel.fileno() == -1 for channel in idle)
        fixture.retire_idle(selector, peers, 19.0, 10)
        assert not peers and active.fileno() == -1
        local, other = socket.socketpair()
        remote.append(other)
        selector.register(local, selectors.EVENT_READ, 'peer')
        peers[local] = {'pending': bytearray(), 'total': 0, 'closing': False,
                        'seen': 29.9, 'accepted': 0.0, 'family': 4}
        fixture.retire_idle(selector, peers, 30.0, 10)
        assert not peers and local.fileno() == -1  # Active peer has absolute cap.
    finally:
        for channel in list(peers):
            fixture.close_peer(selector, peers, channel)
        for channel in remote:
            channel.close()
        selector.close()


def test_dns():
    for question, rr_type, address in (
            (fixture.QUESTION, b'\x00\x01', ipaddress.IPv4Address('192.0.2.1').packed),
            (fixture.QUESTION_AAAA, b'\x00\x1c', ipaddress.IPv6Address('2001:db8:ae63::10').packed)):
        request = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + question
        answer = fixture.dns_answer(request)
        assert answer[:2] == request[:2] and answer[2:12] == b'\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00'
        assert answer[12:len(request)] == question
        assert answer[len(request):] == (b'\xc0\x0c' + rr_type + b'\x00\x01\x00\x00\x00\x00' +
                                        len(address).to_bytes(2, 'big') + address)
        assert fixture.dns_answer(request[:-2] + b'\x00\x02') is None  # wrong class
        assert fixture.dns_answer(request + b'extra') is None
        assert fixture.dns_answer(request[:2] + b'\x00' + request[3:]) is None
        assert fixture.dns_answer(request[:12] + b'\xc0\x0c' + question[2:]) is None
    assert fixture.dns_answer(b'bad') is None


def test_tcp_dns_framing():
    for question in (fixture.QUESTION, fixture.QUESTION_AAAA):
        query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + question
        frame = len(query).to_bytes(2, 'big') + query
        selector = FakeSelector()
        state = {'pending': bytearray(), 'total': 0, 'closing': False,
                 'seen': 0.0, 'dns_tcp': True, 'request': bytearray()}
        channel = PartialSocket(frame[:1])
        assert fixture.peer_step(channel, state, selectors.EVENT_READ, selector, 1.0)
        assert not state['pending']  # A fragmented length is not an echo response.
        channel.payload = frame[1:8]
        assert fixture.peer_step(channel, state, selectors.EVENT_READ, selector, 2.0)
        assert not state['pending']
        channel.payload = frame[8:]
        assert fixture.peer_step(channel, state, selectors.EVENT_READ, selector, 3.0)
        answer = fixture.dns_answer(query)
        assert state['pending'] == len(answer).to_bytes(2, 'big') + answer
        assert state['closing'] and selector.mask == selectors.EVENT_WRITE
        for now in (4.0, 5.0):
            assert fixture.peer_step(channel, state, selectors.EVENT_WRITE, selector, now)
        assert not fixture.peer_step(channel, state, selectors.EVENT_WRITE, selector, 6.0)
        assert channel.sent == len(answer).to_bytes(2, 'big') + answer
        for invalid in (b'\xff\xff', frame + b'extra', frame[:-1] + b'X'):
            state = {'pending': bytearray(), 'total': 0, 'closing': False,
                     'seen': 0.0, 'dns_tcp': True, 'request': bytearray()}
            assert not fixture.peer_step(PartialSocket(invalid), state, selectors.EVENT_READ, selector, 1.0)
            assert not state['pending']


def test_admission():
    allowed = {4: (ipaddress.ip_address('192.0.2.10'), ipaddress.ip_address('192.0.2.12')),
               6: (ipaddress.ip_address('2001:db8::10'), ipaddress.ip_address('2001:db8::12'))}
    assert fixture.source_allowed(('192.0.2.10', 12345), 'udp4', allowed)
    assert fixture.source_allowed(('192.0.2.12', 12345), 'udp4', allowed)
    assert fixture.source_allowed(('2001:db8::10', 12345, 0, 0), 'dns6', allowed)
    assert fixture.source_allowed(('2001:db8::12', 12345, 0, 0), 'dns6', allowed)
    assert not fixture.source_allowed(('192.0.2.11', 12345), 'dns4', allowed)
    assert not fixture.source_allowed(('2001:db8::11', 12345, 0, 0), 'udp6', allowed)
    assert not fixture.source_allowed(('bad-source', 12345), 'tcp4', allowed)
    assert fixture.admit_tcp(('192.0.2.10', 12345), 'tcp4', allowed, {})
    assert not fixture.admit_tcp(('192.0.2.11', 12345), 'tcp4', allowed, {})
    peers = {object(): {'family': 4} for _ in range(fixture.MAX_PEERS_PER_FAMILY)}
    assert not fixture.admit_tcp(('192.0.2.10', 12345), 'tcp4', allowed, peers)
    assert fixture.admit_tcp(('2001:db8::10', 12345, 0, 0), 'tcp6', allowed, peers)


def test_binding_defaults():
    addresses, allowed = fixture.validate_addresses('127.0.0.1', '::1', None, None)
    assert addresses == {4: '127.0.0.1', 6: '::1'}
    assert allowed == {4: (ipaddress.ip_address('127.0.0.1'),),
                       6: (ipaddress.ip_address('::1'),)}
    for allow4, allow6 in ((None, None), ('192.0.2.10', None), (None, '2001:db8::10')):
        try:
            fixture.validate_addresses('192.0.2.1', '2001:db8::1', allow4, allow6)
        except ValueError:
            pass
        else:
            raise AssertionError('external bind without both explicit allowlist addresses')
    for allow4, allow6 in (('', '2001:db8::10'), ('192.0.2.10', '')):
        try:
            fixture.validate_addresses('192.0.2.1', '2001:db8::1', allow4, allow6)
        except ValueError:
            pass
        else:
            raise AssertionError('empty explicit allowlist address accepted')
    addresses, allowed = fixture.validate_addresses('192.0.2.1', '2001:db8::1',
                                                    '192.0.2.10', '2001:db8::10')
    assert allowed[4] == (ipaddress.ip_address('192.0.2.10'),)
    assert allowed[6] == (ipaddress.ip_address('2001:db8::10'),)
    addresses, allowed = fixture.validate_addresses('192.0.2.1', '2001:db8::1',
        ['192.0.2.10', '192.0.2.12'], ['2001:db8::10', '2001:db8::12'])
    assert allowed[4] == (ipaddress.ip_address('192.0.2.10'), ipaddress.ip_address('192.0.2.12'))
    assert allowed[6] == (ipaddress.ip_address('2001:db8::10'), ipaddress.ip_address('2001:db8::12'))
    for bad4, bad6 in ((['192.0.2.10', '192.0.2.10'], ['2001:db8::10']),
                       (['192.0.2.10'] * 5, ['2001:db8::10']),
                       (['2001:db8::10'], ['2001:db8::10']),
                       (['192.0.2.10'], ['2001:db8::10', '2001:db8::10']),
                       ([], ['2001:db8::10'])):
        try:
            fixture.validate_addresses('192.0.2.1', '2001:db8::1', bad4, bad6)
        except ValueError:
            pass
        else:
            raise AssertionError('unsafe multi-source allowlist admitted')


class DatagramSocket:
    def __init__(self, result):
        self.result = result

    def sendto(self, data, source):
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


def test_datagram_failures():
    data, source = b'abc', ('192.0.2.10', 12345)
    assert fixture.send_datagram(DatagramSocket(3), data, source)
    assert not fixture.send_datagram(DatagramSocket(2), data, source)
    for code in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR, errno.ENOBUFS):
        assert not fixture.send_datagram(DatagramSocket(OSError(code, 'transient')), data, source)
    try:
        fixture.send_datagram(DatagramSocket(OSError(errno.EBADF, 'fatal')), data, source)
    except OSError as error:
        assert error.errno == errno.EBADF
    else:
        raise AssertionError('fatal socket error was hidden')


def test_private_publication():
    # Resolve the platform temp root: /var is a symlink on macOS.
    with tempfile.TemporaryDirectory(prefix='aegis-b03-ready-', dir=str(Path(tempfile.gettempdir()).resolve())) as name:
        root = Path(name)
        root.chmod(0o700)
        private = root / 'private'
        private.mkdir(mode=0o700)
        ready = private / 'ready.json'
        fixture.publish(ready, {'ready': True})
        assert json.loads(ready.read_text()) == {'ready': True}
        assert stat.S_IMODE(ready.stat().st_mode) == 0o600
        try:
            fixture.publish(ready, {'ready': False})
        except FileExistsError:
            pass
        else:
            raise AssertionError('existing ready file overwritten')
        assert json.loads(ready.read_text()) == {'ready': True}

        public = root / 'public'
        public.mkdir(mode=0o755)
        try:
            fixture.publish(public / 'ready.json', {'ready': True})
        except ValueError:
            pass
        else:
            raise AssertionError('nonprivate parent accepted')
        assert not (public / 'ready.json').exists()

        link = root / 'link'
        link.symlink_to(private, target_is_directory=True)
        try:
            fixture.publish(link / 'redirect.json', {'ready': True})
        except OSError:
            pass
        else:
            raise AssertionError('symlink ancestor accepted')
        assert not (private / 'redirect.json').exists()

        destination = private / 'destination'
        destination.write_text('protected')
        (private / 'final-link').symlink_to(destination)
        try:
            fixture.publish(private / 'final-link', {'ready': True})
        except FileExistsError:
            pass
        else:
            raise AssertionError('existing final symlink accepted')
        assert destination.read_text() == 'protected'

        for unsafe in ('relative.json', str(root / 'private' / '..' / 'unsafe.json')):
            try:
                fixture.publish(unsafe, {'ready': True})
            except ValueError:
                pass
            else:
                raise AssertionError('unsafe path accepted')


def test_live_two_sources_linux():
    if sys.platform != 'linux':
        return 0
    with tempfile.TemporaryDirectory(prefix='aegis-b03-dual-source-') as name:
        parent = Path(name)
        parent.chmod(0o700)
        ready = parent / 'ready.json'
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserved:
            reserved.bind(('127.0.0.1', 0))
            dns_port = reserved.getsockname()[1]
        child = subprocess.Popen([sys.executable, str(source), '--ipv4', '127.0.0.3',
            '--ipv6', '::1', '--allow-ipv4', '127.0.0.1', '--allow-ipv4', '127.0.0.2',
            '--allow-ipv6', '::1', '--dns-port', str(dns_port), '--ready', str(ready),
            '--seconds', '5'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 3
            while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            assert ready.exists(), child.stderr.read(4096)
            record = json.loads(ready.read_text())
            assert record['pid'] == child.pid
            assert record['allowed_sources']['4'] == ['127.0.0.1', '127.0.0.2']
            assert record['allowed_sources']['6'] == ['::1']

            def read_exact(channel, count):
                data = bytearray()
                while len(data) < count:
                    channel.settimeout(1)
                    chunk = channel.recv(count - len(data))
                    assert chunk, 'fixture closed before complete response'
                    data.extend(chunk)
                return bytes(data)

            executed = 0
            for family, suffix, source_address in ((socket.AF_INET, '4', '127.0.0.1'),
                                                    (socket.AF_INET6, '6', '::1')):
                payload = ('real-echo-' + suffix).encode()
                echo = record['probes']['tcp' + suffix]
                with socket.socket(family, socket.SOCK_STREAM) as probe:
                    probe.settimeout(1)
                    probe.bind((source_address, 0))
                    probe.connect((echo['address'], echo['port']))
                    probe.sendall(payload)
                    assert read_exact(probe, len(payload)) == payload
                executed += 1

                echo = record['probes']['udp' + suffix]
                with socket.socket(family, socket.SOCK_DGRAM) as probe:
                    probe.bind((source_address, 0)); probe.settimeout(1)
                    probe.sendto(payload, (echo['address'], echo['port']))
                    response, peer = probe.recvfrom(4096)
                    assert peer[0] == echo['address'] and peer[1] == echo['port']
                    assert response == payload
                executed += 1

                for question_index, question in enumerate((fixture.QUESTION, fixture.QUESTION_AAAA)):
                    query = (0x6200 + 4 * (0 if suffix == '4' else 1) + question_index).to_bytes(2, 'big')
                    query += b'\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + question
                    expected = fixture.dns_answer(query)
                    assert expected is not None

                    dns = record['probes']['dns' + suffix]
                    with socket.socket(family, socket.SOCK_DGRAM) as probe:
                        probe.bind((source_address, 0)); probe.settimeout(1)
                        probe.sendto(query, (dns['address'], dns['port']))
                        response, peer = probe.recvfrom(512)
                        assert peer[0] == dns['address'] and peer[1] == dns['port']
                        assert response == expected
                    executed += 1

                    dns = record['dns_tcp']['dns_tcp' + suffix]
                    with socket.socket(family, socket.SOCK_STREAM) as probe:
                        probe.settimeout(1)
                        probe.bind((source_address, 0))
                        probe.connect((dns['address'], dns['port']))
                        probe.sendall(len(query).to_bytes(2, 'big') + query)
                        size = int.from_bytes(read_exact(probe, 2), 'big')
                        assert size == len(expected)
                        assert read_exact(probe, size) == expected
                    executed += 1

            assert executed == 12
            target = ('127.0.0.3', record['probes']['udp4']['port'])
            for address in ('127.0.0.1', '127.0.0.2'):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.bind((address, 0)); probe.settimeout(1)
                    probe.sendto(address.encode(), target)
                    assert probe.recv(64) == address.encode()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as foreign:
                foreign.bind(('127.0.0.4', 0)); foreign.settimeout(0.3)
                foreign.sendto(b'foreign', target)
                try:
                    foreign.recv(64)
                except socket.timeout:
                    pass
                else:
                    raise AssertionError('foreign IPv4 source was admitted')
            return executed
        finally:
            child.terminate()
            child.wait(timeout=3)
            child.stderr.close()


test_partial()
test_idle_ownership()
test_dns()
test_tcp_dns_framing()
test_admission()
test_binding_defaults()
test_datagram_failures()
test_private_publication()
live_cases = test_live_two_sources_linux()
print(f'LIVE fixture exchanges: {live_cases}/12 executed on Linux' if sys.platform == 'linux'
      else 'LIVE fixture exchanges: 0/12, skipped on non-Linux')
print('PASS partial_send, would_block, idle_and_absolute_peer_retirement, source_allowlist_and_quota, loopback_defaults_and_external_refusal, transient_udp_dns_drop, exact_A_AAAA_dns, tcp_dns_fragmentation_and_invalid_frame_refusal, private_nofollow_ready_custody')
