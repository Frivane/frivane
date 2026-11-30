"""Independent, inert nft serializer for shell lifecycle contracts only.

Not an oracle for comparator correctness: that uses captured nft JSON and
literal mutation controls in test_device_guard_whole_table.py. Never import
the production comparator here (the old signature-only fakes hid F17).
"""
import ipaddress
import json
import pathlib
import re
import sys


def scalar(text):
    text = text.strip()
    if text.startswith('{'):
        return {'set': sorted((scalar(part) for part in text[1:-1].split(',')), key=json.dumps)}
    if text.startswith('"'):
        return text[1:-1]
    if re.fullmatch(r'0x[0-9a-f]+|[0-9]+', text):
        return int(text, 16 if text.startswith('0x') else 10)
    if '/' in text:
        net = ipaddress.ip_network(text)
        return {'prefix': {'addr': str(net.network_address), 'len': net.prefixlen}}
    return text


def expression(text):
    result = []
    original = text
    operand = r'(?:\{[^}]+\}|"[^"]*"|[^ ]+)'
    while text:
        if text.startswith('counter'):
            result.append({'counter': {'packets': 0, 'bytes': 0}})
            text = text[len('counter'):].lstrip(); continue
        if text in ('accept', 'drop'):
            result.append({text: None}); break
        if text.startswith('socket cgroupv2 level '):
            found = re.match(r'socket cgroupv2 level ([0-9]+) ("[^"]*")', text)
            assert found, text
            left = {'socket': {'key': 'cgroupv2'}}
            right = scalar(found[2]); text = text[found.end():].lstrip()
        elif text.startswith('fib daddr type '):
            found = re.match(r'fib daddr type (\w+)', text)
            left = {'fib': {'result': 'type', 'flags': ['daddr']}}
            right = found[1]; text = text[found.end():].lstrip()
        else:
            found = re.match(r'(?:(iifname|oifname)|(meta|ct|ip|ip6|tcp|udp|icmpv6) '
                             r'(?:(original|reply) )?(?:(ip|ip6) )?([a-z0-9-]+)) '
                             r'(?:(set) )?(' + operand + r')', text)
            assert found, text
            iface, kind, direction, family, key, setting, value = found.groups()
            if iface:
                left = {'meta': {'key': iface}}
            elif kind in ('meta', 'ct'):
                left = {kind: {'key': key, **({'dir': direction} if direction else {})}}
            else:
                left = {'payload': {'protocol': kind, 'field': key}}
            right = scalar(value); text = text[found.end():].lstrip()
            if left == {'meta': {'key': 'oif'}}:
                iface = re.search(r'oifname "([^"]+)"', original)
                if iface:
                    right = iface[1]
            if left == {'meta': {'key': 'nfproto'}} and re.search(r'\bip6? (?:[ds]addr|hoplimit) ', original):
                continue
            if left == {'meta': {'key': 'l4proto'}} and re.search(r'\b(?:tcp|udp) (?:sport|dport) ', original):
                continue
            if setting:
                result.append({'mangle': {'key': left, 'value': right}}); continue
        op = 'in' if left in ({'ct': {'key': 'status'}}, {'ct': {'key': 'state'}}) and isinstance(right, str) else '=='
        result.append({'match': {'op': op, 'left': left, 'right': right}})
    return result


def listing(text):
    rows = [{'table': {'name': 'aegis_device_guard', 'family': 'inet', 'handle': 1}}]
    for name, hook, prio, policy in (('incoming', 'prerouting', -190, 'accept'),
                                    ('output', 'output', 2147483647, 'drop'),
                                    ('forward', 'forward', 10, 'drop'),
                                    ('postroute', 'postrouting', 2147483647, 'drop')):
        rows.append({'chain': {'name': name, 'family': 'inet', 'table': 'aegis_device_guard',
                              'handle': len(rows) + 1, 'type': 'filter',
                              'hook': hook, 'prio': prio, 'policy': policy}})
    for line in text.splitlines():
        found = re.fullmatch(r'add rule inet aegis_device_guard (\w+) (.+)', line)
        if not found:
            continue
        body, _, comment = found[2].partition(' comment ')
        rule = {'family': 'inet', 'table': 'aegis_device_guard', 'chain': found[1],
                'handle': len(rows) + 1, 'expr': expression(body)}
        if comment:
            rule['comment'] = json.loads(comment)
        rows.append({'rule': rule})
    return {'nftables': rows}


if __name__ == '__main__':
    print(json.dumps(listing(pathlib.Path(sys.argv[1]).read_text())))
