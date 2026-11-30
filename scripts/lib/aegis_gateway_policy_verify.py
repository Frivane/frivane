"""Strict source-derived B-14 table verifier for the B-02 foreign monitor.

JSON's integer time fields round subsecond nft leases to zero on the native
Linux image. Pair each JSON snapshot with the ordinary text set readback and
admit only exact source-generated structure and <=500 ms sealed members.
"""
import copy
import hashlib
import ipaddress
import json
import re
import time
from pathlib import Path

import aegis_gateway_control as gateway
import aegis_gateway_egress as egress

TABLE = 'aegis_b14_gateway'
PORT_TABLE = 'aegis_b14_ports'
EMERGENCY = 'aegis_b14_emergency'
MARK = 0xb14


class GatewayPolicyRefused(ValueError):
    """An owned gateway table cannot be proven from current source and state."""


def need(ok, why):
    if not ok:
        raise GatewayPolicyRefused(why)


def match(left, right, op='=='):
    return {'match': {'op': op, 'left': left, 'right': right}}


def meta(key, right, op='=='):
    return match({'meta': {'key': key}}, right, op)


def payload(protocol, field, right, op='=='):
    return match({'payload': {'protocol': protocol, 'field': field}}, right, op)


def ct(key, right, op='==', direction=None):
    body = {'key': key}
    if direction is not None:
        body['dir'] = direction
    return match({'ct': body}, right, op)


def fib(flags, result, right):
    return match({'fib': {'result': result, 'flags': flags}}, right)


def scope(cidrs):
    def one(cidr):
        net = ipaddress.ip_network(cidr, strict=True)
        if net.prefixlen == 32:
            return str(net.network_address)
        return {'prefix': {'addr': str(net.network_address), 'len': net.prefixlen}}
    values = [one(cidr) for cidr in cidrs]
    return values[0] if len(values) == 1 else {'set': values}


def rule(chain, expr):
    return {'family': 'inet', 'table': TABLE, 'chain': chain, 'expr': expr}


def emergency_expected(cfg):
    """Exact source expressions from the isolated nft 1.0.9 readback shape."""
    found = {name: [] for name in ('ingress', 'forward', 'reply', 'egress')}
    found['reply'].append([ct('mark', MARK), {'drop': None}])
    found['egress'].append([match({'socket': {'key': 'cgroupv2'}},
                                  'aegisgateway.slice'), {'drop': None}])
    lo = {'prefix': {'addr': '127.0.0.0', 'len': 8}}
    for item in cfg['lan']:
        name = item['interface']
        initial = [meta('iifname', name)]
        found['ingress'].extend([
            initial + [meta('nfproto', 'ipv6'), {'drop': None}],
            initial + [payload('ip', 'saddr', lo), {'drop': None}],
            initial + [payload('ip', 'daddr', lo), {'drop': None}],
            initial + [payload('udp', 'dport', 53), {'drop': None}],
            initial + [payload('tcp', 'dport', 53), {'drop': None}],
            initial + [fib(['daddr'], 'type', 'local'), {'return': None}],
            initial + [fib(['daddr'], 'type', 'broadcast'), {'return': None}],
            initial + [{'drop': None}],
        ])
        found['forward'].append(initial + [{'drop': None}])
    return found


def emergency_text(cfg):
    """Full nft -a spelling; JSON omits the socket ancestor level."""
    lines = ['table inet aegis_b14_emergency {', 'chain ingress {',
             'type filter hook prerouting priority -320; policy accept;']
    for item in cfg['lan']:
        name = item['interface']
        lines.extend((f'iifname "{name}" meta nfproto ipv6 drop',
                      f'iifname "{name}" ip saddr 127.0.0.0/8 drop',
                      f'iifname "{name}" ip daddr 127.0.0.0/8 drop',
                      f'iifname "{name}" udp dport 53 drop',
                      f'iifname "{name}" tcp dport 53 drop',
                      f'iifname "{name}" fib daddr type local return',
                      f'iifname "{name}" fib daddr type broadcast return',
                      f'iifname "{name}" drop'))
    lines += ['}', 'chain forward {',
              'type filter hook forward priority -320; policy accept;']
    lines += [f'iifname "{item["interface"]}" drop' for item in cfg['lan']]
    lines += ['}', 'chain reply {',
              'type filter hook output priority mangle; policy accept;',
              'ct mark 0x00000b14 drop', '}', 'chain egress {',
              'type filter hook output priority 900; policy accept;',
              'socket cgroupv2 level 1 "aegisgateway.slice" drop', '}', '}']
    return lines


def emergency_structure(nft, raw_text, cfg):
    """Require one exact owned emergency table, all rules, and full nft text."""
    need(type(cfg) is dict and type(cfg.get('lan')) is list and cfg['lan'],
         'emergency source LAN scope absent')
    names = [item.get('interface') for item in cfg['lan'] if type(item) is dict]
    need(len(names) == len(cfg['lan']) and len(names) == len(set(names)) and
         all(type(name) is str and gateway.IFACE.fullmatch(name) and name != 'lo'
             for name in names), 'emergency LAN scope malformed')
    need(type(nft) is dict and type(nft.get('nftables')) is list and
         len(nft['nftables']) <= 256, 'emergency nft inventory malformed')
    rows = []
    for item in nft['nftables']:
        need(type(item) is dict and len(item) == 1, 'emergency nft row changed')
        kind, body = next(iter(item.items()))
        if kind == 'metainfo':
            need(type(body) is dict, 'emergency metainfo changed')
            continue
        need(kind in ('table', 'chain', 'rule') and type(body) is dict and
             body.get('family') == 'inet' and
             (body.get('name') if kind == 'table' else body.get('table')) == EMERGENCY,
             'emergency foreign object or table')
        rows.append((kind, body))
    tables = [body for kind, body in rows if kind == 'table']
    need(len(tables) == 1 and set(tables[0]) == {'family', 'name', 'handle'} and
         type(tables[0]['handle']) is int and tables[0]['handle'] > 0,
         'emergency table identity changed')
    specs = {'ingress': ('prerouting', -320), 'forward': ('forward', -320),
             'reply': ('output', -150), 'egress': ('output', 900)}
    chains = [body for kind, body in rows if kind == 'chain']
    need(len(chains) == 4 and [body.get('name') for body in chains] == list(specs),
         'emergency chain inventory changed')
    for body in chains:
        need(set(body) == {'family', 'table', 'name', 'handle', 'type', 'hook',
                           'prio', 'policy'} and body['type'] == 'filter' and
             (body['hook'], body['prio']) == specs[body['name']] and
             body['policy'] == 'accept' and type(body['handle']) is int and
             body['handle'] > 0, 'emergency chain source changed')
    found = {name: [] for name in specs}
    for kind, body in rows:
        if kind != 'rule':
            continue
        need(set(body) == {'family', 'table', 'chain', 'handle', 'expr'} and
             body['chain'] in found and type(body['handle']) is int and
             body['handle'] > 0 and type(body['expr']) is list,
             'emergency rule identity changed')
        found[body['chain']].append(body['expr'])
    need(found == emergency_expected(cfg), 'emergency rule differs from source')
    need(type(raw_text) is bytes and len(raw_text) <= 65536,
         'emergency nft text unavailable')
    try:
        text = raw_text.decode('ascii')
    except UnicodeDecodeError as error:
        raise GatewayPolicyRefused('emergency nft text encoding changed') from error
    actual = []
    for line in text.splitlines():
        if line.strip():
            if ' # handle ' in line:
                need(re.search(r' # handle [1-9][0-9]*$', line) is not None,
                     'emergency nft handle spelling changed')
            actual.append(re.sub(r' # handle [1-9][0-9]*$', '', line).strip())
    need(actual == emergency_text(cfg),
         'emergency text/cgroup ancestor differs from source')
    return True


def expected(cfg, active):
    all_rules = {name: [] for name in ('ingress', 'forward', 'reply', 'listener', 'egress')}
    all_rules['egress'] = [rule('egress', expr) for expr in
                           egress.expected_egress_json(cfg, gateway.egress_pins(cfg))]
    port = cfg['listen_port']
    for proto in ('tcp', 'udp'):
        all_rules['listener'].append(rule('listener', [payload(proto, 'dport', port),
                                                   meta('mark', MARK, '!='), {'drop': None}]))
    for item in cfg['lan']:
        name = item['interface']
        ifindex = cfg['generations'][name]['ifindex']
        scoped = scope(item['client_cidrs'])
        all_rules['reply'].append(rule('reply', [meta('oifname', name), meta('oif', '@live_ifindex'),
                                                 payload('ip', 'daddr', scoped),
                                                 ct('ip saddr', scoped, direction='original'),
                                                 ct('mark', MARK), {'return': None}]))
        all_rules['forward'].append(rule('forward', [meta('iifname', name), {'drop': None}]))
        initial = [meta('iifname', name)]
        if active:
            initial.append(meta('iif', name))
        def add(extra):
            all_rules['ingress'].append(rule('ingress', initial + extra))
        add([meta('nfproto', 'ipv6'), {'drop': None}])
        lo = {'prefix': {'addr': '127.0.0.0', 'len': 8}}
        add([payload('ip', 'saddr', lo), {'drop': None}])
        add([payload('ip', 'daddr', lo), {'drop': None}])
        if not active:
            for proto in ('udp', 'tcp'):
                add([payload(proto, 'dport', 53), {'drop': None}])
            add([fib(['daddr'], 'type', 'local'), {'return': None}])
            add([fib(['daddr'], 'type', 'broadcast'), {'return': None}])
            add([{'drop': None}])
            continue
        for proto in ('udp', 'tcp'):
            add([payload(proto, 'dport', 53), payload('ip', 'saddr', scoped, '!='), {'drop': None}])
        add([fib(['saddr', 'iif'], 'oif', False), {'drop': None}])
        for proto in ('udp', 'tcp'):
            add([meta('iif', '@live_ifindex'), payload(proto, 'dport', 53),
                 {'mangle': {'key': {'ct': {'key': 'mark'}}, 'value': MARK}},
                 {'tproxy': {'port': port}},
                 {'mangle': {'key': {'meta': {'key': 'mark'}}, 'value': MARK}},
                 {'accept': None}])
        for proto in ('udp', 'tcp'):
            add([payload(proto, 'dport', 53), {'drop': None}])
        add([fib(['daddr'], 'type', 'local'), {'return': None}])
        add([fib(['daddr'], 'type', 'broadcast'), {'return': None}])
        add([payload('ip', 'saddr', scoped, '!='), {'drop': None}])
        for proto in ('tcp', 'udp'):
            add([meta('iif', '@live_ifindex'), meta('l4proto', proto),
                 {'mangle': {'key': {'ct': {'key': 'mark'}}, 'value': MARK}},
                 {'tproxy': {'port': port}},
                 {'mangle': {'key': {'meta': {'key': 'mark'}}, 'value': MARK}},
                 {'accept': None}])
        add([{'drop': None}])
        all_rules['ingress'].append(rule('ingress', [meta('iifname', name), {'drop': None}]))
    all_rules['reply'].append(rule('reply', [ct('mark', MARK), {'drop': None}]))
    return all_rules


def trusted_state(state_path):
    """Re-derive the current intent from root-owned files, not journal hashes."""
    try:
        cfg = json.loads(gateway.read_root_file(Path(state_path), 65536))
        need(type(cfg) is dict, 'gateway state shape')
        base = {'schema', 'lan', 'listen_port', 'client_config', 'ip_families'}
        control = {'generations', 'status', 'config_path', 'source_hashes',
                   'policy_sha256', 'port_guard_sha256',
                   'physical_anchors', 'owner_boot_id'}
        active_fields = {'sysctl_baseline', 'lease_boot_id', 'lease_until_monotonic_ns'}
        closing_fields = {'closing'}
        recovered_fields = {'boot_recovery_nonce', 'boot_recovered_from_sha256'}
        allowed = (base | control, base | control | active_fields,
                   base | control | closing_fields)
        need(set(cfg) in allowed + tuple(row | recovered_fields for row in allowed),
             'gateway state fields')
        need(cfg['schema'] in (1, 2) and cfg['status'] in ('closed', 'active', 'closing_units'),
             'gateway state not settled')
        need(type(cfg['owner_boot_id']) is str and
             cfg['owner_boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip() and
             type(cfg['physical_anchors']) is dict and
             set(cfg['physical_anchors']) == {item['interface'] for item in cfg['lan']},
             'gateway owner boot or LAN topology roster changed')
        if recovered_fields <= set(cfg):
            need(type(cfg['boot_recovery_nonce']) is str and
                 re.fullmatch(r'[0-9a-f]{32}', cfg['boot_recovery_nonce']) and
                 type(cfg['boot_recovered_from_sha256']) is str and
                 re.fullmatch(r'[0-9a-f]{64}', cfg['boot_recovered_from_sha256']),
                 'gateway boot recovery lineage malformed')
        need((cfg['status'] == 'active') == (active_fields <= set(cfg)),
             'gateway phase/route journal mismatch')
        need((cfg['status'] == 'closing_units') == ('closing' in cfg),
             'gateway closing intent presence changed')
        parsed = gateway.config(Path(cfg['config_path']))
        need({key: cfg[key] for key in base} == parsed,
             'gateway source configuration differs from journal')
        if cfg['status'] == 'closing_units':
            gateway.closing_transition_snapshot(cfg)
        else:
            need(type(cfg['source_hashes']) is dict and
                 cfg['source_hashes'] == gateway.source_hashes(cfg),
                 'gateway source bytes or client/unit pin changed')
        need(type(cfg['generations']) is dict and
             set(cfg['generations']) == {item['interface'] for item in cfg['lan']},
             'gateway interface generation inventory changed')
        if cfg['status'] == 'active':
            gateway.source_owned_lan_anchors(cfg)
            gateway.admit_bridge_port_scopes(cfg)
            gateway.admit_lan_interfaces(cfg)
            for item in cfg['lan']:
                name = item['interface']
                need(cfg['generations'][name] == gateway.generation(name),
                     'gateway live interface generation changed')
        paths = gateway.sysctl_paths(cfg)
        rules, routes = gateway.route_readback()
        owned_rule = gateway.owned_route_rule(rules)
        if cfg['status'] == 'active':
            need(cfg['lease_boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                 and type(cfg['lease_until_monotonic_ns']) is int and
                 0 < cfg['lease_until_monotonic_ns'] <= time.monotonic_ns() + 500_000_000,
                 'gateway bounded lease journal changed')
            baseline = cfg['sysctl_baseline']
            need(type(baseline) is dict and set(baseline) == set(paths) and
                 all(value in ('0', '1', '2') for value in baseline.values()),
                 'gateway active sysctl journal changed')
            need(all(path.read_text().strip() ==
                     ('2' if key.endswith('rp_filter') else '1')
                     for key, path in paths.items()),
                 'gateway live sysctl state changed')
            need(owned_rule and
                 routes.strip() == 'local default dev lo scope host',
                 'gateway marked local route changed')
        else:
            need(not owned_rule and not routes.strip(),
                 'closed gateway retains marked route')
        digest = cfg['policy_sha256']
        need(type(digest) is str and re.fullmatch(r'[0-9a-f]{64}', digest),
             'gateway policy journal digest malformed')
        need(type(cfg['port_guard_sha256']) is str and
             re.fullmatch(r'[0-9a-f]{64}', cfg['port_guard_sha256']),
             'gateway bridge guard journal digest malformed')
        return cfg
    except (OSError, ValueError, KeyError, TypeError, gateway.Refused) as error:
        raise GatewayPolicyRefused('gateway state/source custody refused') from error


def table_rows(nft):
    need(type(nft) is dict and type(nft.get('nftables')) is list and
         len(nft['nftables']) <= 32768, 'gateway nft inventory bound')
    rows = []
    for item in nft['nftables']:
        need(type(item) is dict and len(item) == 1, 'gateway nft object shape')
        kind, body = next(iter(item.items()))
        if kind == 'metainfo':
            continue
        need(type(body) is dict, 'gateway nft body shape')
        name = body.get('name') if kind == 'table' else body.get('table')
        if name == TABLE:
            need(body.get('family') == 'inet', 'gateway nft family changed')
            rows.append((kind, body))
    return rows


def structure(nft, cfg):
    """Compare every owned object/rule to the source-generated exact policy."""
    rows = table_rows(nft)
    kinds = [kind for kind, _ in rows]
    need(kinds.count('table') == 1 and kinds.count('set') == 1 and
         kinds.count('chain') == 5 and all(kind in ('table', 'set', 'chain', 'rule')
                                           for kind in kinds), 'gateway object inventory changed')
    tables = [body for kind, body in rows if kind == 'table']
    need(set(tables[0]) == {'family', 'name', 'handle'} and
         tables[0]['name'] == TABLE and type(tables[0]['handle']) is int and
         tables[0]['handle'] > 0, 'gateway table identity changed')
    sets = [body for kind, body in rows if kind == 'set']
    live = sets[0]
    need(set(live) in ({'family','name','table','type','handle','flags','timeout'},
                       {'family','name','table','type','handle','flags','timeout','elem'}) and
         live['name'] == 'live_ifindex' and live['type'] == 'iface_index' and
         live['flags'] == ['timeout'] and live['timeout'] == 0 and
         type(live['handle']) is int and live['handle'] > 0,
         'gateway timed set structure changed')
    known = {item['interface'] for item in cfg['lan']}
    members = []
    for entry in live.get('elem', []):
        need(type(entry) is dict and set(entry) == {'elem'} and
             type(entry['elem']) is dict and set(entry['elem']) == {'val','expires'},
             'gateway timed member shape changed')
        member = entry['elem']
        need(type(member['val']) is str and member['val'] in known and
             type(member['expires']) is int and member['expires'] == 0,
             'gateway timed member value/rounded expiry changed')
        members.append(member['val'])
    need(len(members) == len(set(members)) and
         (cfg['status'] == 'active' or not members),
         'gateway lease membership or closed status changed')
    chain_spec = {'ingress': ('prerouting', -150),
                  'forward': ('forward', -310),
                  'reply': ('output', -150),
                  'listener': ('input', -310),
                  'egress': ('output', 1000)}
    chain_names = []
    for kind, body in rows:
        if kind != 'chain':
            continue
        need(set(body) == {'family','table','name','handle','type','hook','prio','policy'} and
             body['name'] in chain_spec and body['type'] == 'filter' and
             (body['hook'], body['prio']) == chain_spec[body['name']] and
             body['policy'] == 'accept' and type(body['handle']) is int and
             body['handle'] > 0, 'gateway base chain structure changed')
        chain_names.append(body['name'])
    need(set(chain_names) == set(chain_spec) and len(chain_names) == 5,
         'gateway chain inventory changed')
    found = {name: [] for name in chain_spec}
    for kind, body in rows:
        if kind != 'rule':
            continue
        need(set(body) == {'family','table','chain','handle','expr'} and
             body['chain'] in found and type(body['handle']) is int and
             body['handle'] > 0 and type(body['expr']) is list,
             'gateway rule structure changed')
        exact = dict(body)
        exact.pop('handle')
        found[body['chain']].append(exact)
    try:
        source_rules = expected(cfg, cfg['status'] == 'active')
    except (egress.Refused, gateway.Refused, KeyError, TypeError) as error:
        raise GatewayPolicyRefused('gateway source pin or scope refused') from error
    need(found == source_rules, 'gateway rules differ from source-generated policy')
    return members


def exact_text_members(raw):
    need(type(raw) is bytes and len(raw) <= 65536, 'gateway set text bound')
    try:
        value = raw.decode('ascii')
    except UnicodeDecodeError as error:
        raise GatewayPolicyRefused('gateway set text encoding') from error
    body = re.fullmatch(
        r'table inet aegis_b14_gateway\s*\{\s*set live_ifindex\s*\{\s*'
        r'# handle [1-9][0-9]*\s*type iface_index\s*timeout 500ms\s*'
        r'(?:elements = \{\s*(.*?)\s*\}\s*)?\}\s*\}\s*',
        value, flags=re.S)
    need(body is not None, 'gateway set text differs from 500ms source policy')
    raw_members = body.group(1)
    if raw_members is None:
        return []
    entries = []
    for part in raw_members.split(','):
        match_obj = re.fullmatch(r'\s*"([A-Za-z0-9_.-]{1,15})"\s+expires\s+([0-9]{1,3})ms\s*', part)
        need(match_obj is not None, 'gateway set member text malformed')
        name, expires = match_obj.groups()
        need(int(expires) <= 500, 'gateway set member exceeds 500ms')
        entries.append(name)
    need(len(entries) == len(set(entries)), 'duplicate gateway set member')
    return entries


def bridge_guard_expected(cfg):
    """Source rules for the bridge input hook, before inet TPROXY routing."""
    active = cfg['status'] == 'active'
    found = []
    if not active:
        return found
    need(cfg.get('schema') == 2, 'gateway active bridge scope is not versioned')
    gateway.admit_bridge_port_scopes(cfg)
    bridges = set(gateway.bridged_lan(cfg))
    for item in cfg['lan']:
        name = item['interface']
        if name not in bridges:
            continue
        members = cfg['generations'][name]['members']
        for entry in sorted(item['port_scopes'], key=lambda row: row['port']):
            port = entry['port']
            index = members[port]['ifindex']
            need(type(index) is int and index > 0,
                 'gateway approved bridge member index malformed')
            for mac in entry['source_macs'] or [None]:
                found.append((name, port, index, mac, 'arp', None, 'accept'))
                for cidr in entry['client_cidrs']:
                    found.append((name, port, index, mac, 'ip', cidr, 'accept'))
        found.append((name, None, None, None, None, None, 'drop'))
    return found


def bridge_guard_snapshot(nft, raw_text, cfg):
    """Verify exact JSON and ordinary text; ignore only live counter values."""
    need(type(nft) is dict and type(nft.get('nftables')) is list and
         len(nft['nftables']) <= 256, 'gateway bridge JSON inventory malformed')
    objects = [item for item in nft['nftables'] if 'metainfo' not in item]
    need(len(objects) >= 2 and all(type(item) is dict and len(item) == 1
                                   for item in objects),
         'gateway bridge object shape changed')
    table, chain = objects[:2]
    need(set(table) == {'table'} and set(chain) == {'chain'} and
         set(table['table']) == {'family', 'name', 'handle'} and
         table['table']['family'] == 'bridge' and
         table['table']['name'] == PORT_TABLE and
         type(table['table']['handle']) is int and table['table']['handle'] > 0 and
         set(chain['chain']) == {'family', 'table', 'name', 'handle',
                                 'type', 'hook', 'prio', 'policy'} and
         {key: chain['chain'][key] for key in
          ('family', 'table', 'name', 'type', 'hook', 'prio', 'policy')} == {
              'family': 'bridge', 'table': PORT_TABLE, 'name': 'ingress',
              'type': 'filter', 'hook': 'input', 'prio': -320,
              'policy': 'accept'} and
         type(chain['chain']['handle']) is int and chain['chain']['handle'] > 0,
         'gateway bridge table or chain changed')
    expected = bridge_guard_expected(cfg)
    need(len(objects) == len(expected) + 2,
         'gateway bridge rule count changed')
    normalized = []
    for item, (name, port, index, mac, protocol, cidr, action) in zip(
            objects[2:], expected):
        need(set(item) == {'rule'}, 'gateway bridge foreign object')
        row = item['rule']
        need(set(row) == {'family', 'table', 'chain', 'handle', 'expr'} and
             (row['family'], row['table'], row['chain']) ==
             ('bridge', PORT_TABLE, 'ingress') and
             type(row['handle']) is int and row['handle'] > 0 and
             type(row['expr']) is list,
             'gateway bridge rule identity changed')
        expr = [meta('ibrname', name)]
        if index is not None:
            # nft JSON resolves an extant ifindex to its name. After a port
            # replacement the same immutable rule reads back as numeric old
            # index; the ordinary text stays numeric in both states.
            need(len(row['expr']) >= 2 and
                 row['expr'][1] in (meta('iif', port), meta('iif', str(index))),
                 'gateway bridge member kernel identity changed')
            expr.append(row['expr'][1])
        if mac is not None:
            expr.append(payload('ether', 'saddr', mac))
        if protocol == 'arp':
            expr.append(payload('ether', 'type', 'arp'))
        elif protocol == 'ip':
            expr.append(payload('ip', 'saddr', scope([cidr])))
        need(len(row['expr']) == len(expr) + 2 and
             row['expr'][:len(expr)] == expr and
             type(row['expr'][-2]) is dict and
             set(row['expr'][-2]) == {'counter'} and
             type(row['expr'][-2]['counter']) is dict and
             set(row['expr'][-2]['counter']) == {'packets', 'bytes'} and
             all(type(row['expr'][-2]['counter'][key]) is int and
                 row['expr'][-2]['counter'][key] >= 0
                 for key in ('packets', 'bytes')) and
             row['expr'][-1] == {action: None},
             'gateway bridge rule differs from source')
        normalized.append((name, port, index, mac, protocol, cidr, action))
    need(type(raw_text) is bytes and len(raw_text) <= 65536,
         'gateway bridge text bound')
    try:
        lines = [line.strip() for line in raw_text.decode('ascii').splitlines()]
    except UnicodeDecodeError as error:
        raise GatewayPolicyRefused('gateway bridge text encoding') from error
    need(len(lines) == len(expected) + 5 and
         re.fullmatch(r'table bridge aegis_b14_ports \{ # handle [1-9][0-9]*',
                      lines[0]) and
         re.fullmatch(r'chain ingress \{ # handle [1-9][0-9]*', lines[1]) and
         lines[2] == 'type filter hook input priority -320; policy accept;' and
         lines[-2:] == ['}', '}'],
         'gateway bridge text table or chain changed')
    for line, (name, port, index, mac, protocol, cidr, action) in zip(
            lines[3:-2], expected):
        source = ('ether saddr ' + re.escape(mac) + ' ' if mac is not None else '')
        if protocol == 'arp':
            source += 'ether type arp '
        elif protocol == 'ip':
            source += 'ip saddr ' + re.escape(str(ipaddress.ip_network(
                cidr).network_address) if ipaddress.ip_network(cidr).prefixlen == 32
                else cidr) + ' '
        # Like JSON, plain text resolves an extant ifindex to its quoted port
        # name; only a replaced/removed port reads back as the numeric index.
        pattern = (r'meta ibrname "' + re.escape(name) + r'" '
                   + (r'iif (?:' + str(index) + r'|"' + re.escape(port) + r'") '
                      if index is not None else '')
                   + source
                   + r'counter packets [0-9]+ bytes [0-9]+ '
                   + action + r' # handle [1-9][0-9]*')
        need(re.fullmatch(pattern, line) is not None,
             'gateway bridge text rule changed')
    raw = json.dumps(normalized, sort_keys=True, separators=(',', ':')).encode()
    return hashlib.sha256(raw).hexdigest()


def projection(nft):
    def stable(value):
        if type(value) is dict:
            return {key: stable(entry) for key, entry in value.items()
                    if key not in ('handle', 'expires')}
        if type(value) is list:
            return [stable(entry) for entry in value]
        return value
    rows = [(kind, stable(body)) for kind, body in table_rows(nft)]
    return hashlib.sha256(json.dumps(rows, sort_keys=True,
        separators=(',', ':')).encode()).hexdigest()


def expired_projection(nft, cfg, current=None):
    """Prove only source-issued timed membership vanished after its deadline.

    Reinsert the exact configured interface keys in a private copy and require
    the previous source-bound digest. This never broadens the kernel set; a
    changed rule, priority, mark, timeout or extra member remains a refusal.
    """
    if (cfg.get('status') != 'active' or
            cfg.get('lease_boot_id') != Path('/proc/sys/kernel/random/boot_id').read_text().strip() or
            type(cfg.get('lease_until_monotonic_ns')) is not int or
            time.monotonic_ns() < cfg['lease_until_monotonic_ns']):
        return False
    if current is None:
        current = projection(nft)
    if current == cfg.get('policy_sha256'):
        return False
    candidate = copy.deepcopy(nft)
    sets = [body for kind, body in table_rows(candidate) if kind == 'set']
    if len(sets) != 1 or sets[0].get('elem'):
        return False
    sets[0]['elem'] = [{'elem': {'val': item['interface'], 'expires': 0}}
                       for item in cfg['lan']]
    return projection(candidate) == cfg.get('policy_sha256')


def verify_snapshot(nft, set_text, table_text, state_path=gateway.STATE):
    cfg = trusted_state(state_path)
    members = structure(nft, cfg)
    try:
        egress.verify_egress_readback(nft, table_text, cfg, gateway.egress_pins(cfg))
    except (egress.Refused, gateway.Refused, KeyError, TypeError) as error:
        raise GatewayPolicyRefused('gateway output guard differs from source') from error
    need(set(members) == set(exact_text_members(set_text)),
         'gateway JSON/text timed membership differs')
    digest = projection(nft)
    need(digest == cfg['policy_sha256'] or expired_projection(nft, cfg, digest),
         'gateway journal policy hash differs from source-verified table')
    need(gateway.port_guard_projection(cfg) == cfg['port_guard_sha256'],
         'gateway bridge port guard differs from source-verified table')
    return cfg


def scrub_verified_expiry(nft):
    """Call only after both independent snapshot verifications succeeded."""
    value = copy.deepcopy(nft)
    for item in value['nftables']:
        set_obj = item.get('set') if type(item) is dict else None
        if (type(set_obj) is dict and set_obj.get('family') == 'inet' and
                set_obj.get('table') == TABLE and set_obj.get('name') == 'live_ifindex'):
            for member in set_obj.get('elem', []):
                member['elem']['expires'] = None
    return value
