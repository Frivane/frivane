#!/usr/bin/env python3
"""Private B03 fixture lifecycle on the server; never autostart."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time

ROOT = Path('/root/b03-fixture-r4')
STATE = ROOT / 'fixture-state.json'
PAIRS = (('echo', '192.0.2.210', '2001:db8:ae63::10'),)
TIMER = 'aegis-b03-fixture-r4-revert'
EXPIRY = 'aegis-b03-fixture-r4-expire'
SERVICE = 'aegis-b03-fixture-r4-echo'
REFUSED_ADDRESS_FLAGS = {'tentative', 'dadfailed', 'optimistic'}


def public_binding(ipv4, ipv6, raw):
    """Admit only the two already configured global eth0 addresses."""
    addresses = (ipaddress.ip_address(ipv4), ipaddress.ip_address(ipv6))
    if (addresses[0].version != 4 or addresses[1].version != 6 or
            any(not address.is_global or address.is_multicast or
                address.is_unspecified or address.is_loopback or address.is_reserved or
                getattr(address, 'scope_id', None) is not None
                for address in addresses)):
        raise RuntimeError('public_address_refused')
    rows = json.loads(raw)
    if (type(rows) is not list or len(rows) != 1 or type(rows[0]) is not dict or
            rows[0].get('ifname') != 'eth0' or
            type(rows[0].get('ifindex')) is not int or rows[0]['ifindex'] <= 0 or
            type(rows[0].get('addr_info')) is not list):
        raise RuntimeError('public_interface_refused')
    row = rows[0]
    bound = {}
    for family, address in ((4, addresses[0]), (6, addresses[1])):
        matches = []
        for item in row['addr_info']:
            if item == {}:
                continue
            if type(item) is not dict or item.get('family') not in ('inet', 'inet6'):
                raise RuntimeError('public_address_shape_refused')
            try:
                local = ipaddress.ip_address(item['local'])
            except (KeyError, ValueError, TypeError):
                raise RuntimeError('public_address_shape_refused') from None
            flags = item.get('flags', [])
            state = {name: item.get(name, False) for name in REFUSED_ADDRESS_FLAGS}
            if (type(flags) is not list or any(type(flag) is not str for flag in flags) or
                    any(type(value) is not bool for value in state.values())):
                raise RuntimeError('public_address_shape_refused')
            if local != address or local.version != family:
                continue
            if (any(state.values()) or
                    item['family'] != ('inet' if family == 4 else 'inet6') or
                    REFUSED_ADDRESS_FLAGS.intersection(flag.lower() for flag in flags) or
                    item.get('scope') != 'global' or
                    type(item.get('prefixlen')) is not int or
                    not 1 <= item['prefixlen'] <= (32 if family == 4 else 128)):
                raise RuntimeError('public_address_state_refused')
            matches.append({'family': str(family), 'ifname': 'eth0',
                            'ifindex': row['ifindex'], 'address': str(address),
                            'prefixlen': item['prefixlen'], 'scope': 'global',
                            'flags': sorted(flags), 'state': state})
        if len(matches) != 1:
            raise RuntimeError('public_address_unique_refused')
        bound[str(family)] = matches[0]
    return {'kind': 'public', 'addresses': bound}


def current_public_binding(ipv4, ipv6):
    return public_binding(ipv4, ipv6,
        run(['/usr/sbin/ip', '-j', 'address', 'show', 'dev', 'eth0']))


def run(argv, timeout=10):
    if argv[0] == '/usr/sbin/ip':
        ip = shutil.which('ip')
        if not ip or not Path(ip).is_absolute():
            raise RuntimeError('iproute2_missing')
        argv = [ip, *argv[1:]]
    return subprocess.run(argv, check=True, capture_output=True, timeout=timeout).stdout.decode()


def source_for(address, family):
    raw = run(['/usr/sbin/ip', '-6' if family == 6 else '-4', 'route', 'get', address])
    match = re.search(r'(?:^|\s)src\s+(\S+)', raw)
    if not match:
        raise RuntimeError('route_source_missing')
    source = ipaddress.ip_address(match.group(1))
    if source.version != family:
        raise RuntimeError('route_source_family')
    return str(source)


def birth(pid):
    raw = Path(f'/proc/{pid}/stat').read_text()
    return int(raw[raw.rfind(')') + 2:].split()[19])


def write_once(path, record):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as out:
        json.dump(record, out, sort_keys=True)
        out.write('\n')
        out.flush()
        os.fsync(out.fileno())


def service_pid():
    fields = {}
    result = subprocess.run(['/usr/bin/systemctl', 'show', SERVICE+'.service',
               '--property=LoadState', '--property=ActiveState', '--property=MainPID',
               '--property=ControlPID', '--property=ControlGroup'],
               capture_output=True, timeout=10, check=False)
    raw = result.stdout.decode()
    for line in raw.splitlines():
        key, sep, value = line.partition('=')
        if sep and key not in fields:
            fields[key] = value
    if fields.get('LoadState') == 'not-found' and fields.get('ActiveState') == 'inactive':
        return None
    if result.returncode or set(fields) != {'LoadState','ActiveState','MainPID','ControlPID','ControlGroup'}:
        raise RuntimeError('fixture_service_readback_refused')
    pid = int(fields['MainPID'])
    if fields['LoadState'] == 'loaded' and fields['ActiveState'] == 'active':
        if not 1 < pid <= 4194304 or fields['ControlPID'] != '0' or fields['ControlGroup'] != '/system.slice/'+SERVICE+'.service':
            raise RuntimeError('fixture_service_identity_refused')
        return pid
    if fields['ActiveState'] in ('inactive','failed') and pid == 0 and fields['ControlPID'] == '0':
        return None
    raise RuntimeError('fixture_service_state_refused')


def start(args):
    if os.geteuid() != 0 or not 60 <= args.seconds <= 1800:
        raise RuntimeError('operator_or_lifetime_refused')
    if ROOT.exists():
        raise RuntimeError('existing_fixture_root_requires_readback')
    script = Path(args.fixture_script)
    if not script.is_absolute() or script.is_symlink() or hashlib.sha256(script.read_bytes()).hexdigest() != args.fixture_sha256:
        raise RuntimeError('fixture_source_refused')
    if (args.public_ipv4 is None) != (args.public_ipv6 is None):
        raise RuntimeError('public_address_pair_required')
    public = args.public_ipv4 is not None
    pairs = (('echo', args.public_ipv4, args.public_ipv6),) if public else PAIRS
    binding = (current_public_binding(args.public_ipv4, args.public_ipv6)
               if public else {'kind': 'vm'})
    client_sources = {}
    for family, value in ((4, args.client_source_ipv4), (6, args.client_source_ipv6)):
        address = ipaddress.ip_address(value)
        if (address.version != family or address.is_unspecified or address.is_multicast or
                address.is_loopback or getattr(address, 'scope_id', None)):
            raise RuntimeError('actual_client_source_required')
        # Require a server route back to the independently observed client
        # source. The route's own src is diagnostic, not an allowlist bypass.
        source_for(str(address), family)
        client_sources[family] = str(address)
    ROOT.mkdir(mode=0o700)
    os.chmod(ROOT, 0o700)
    write_once(ROOT/'fixture-intent.json', {'schema':'aegis_b03_fixture_intent_v1',
        'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        'source_path':str(script),'source_sha256':args.fixture_sha256,
        'client_sources':client_sources,
        'binding':binding,
        'aliases':[{'family':switch,'cidr':address+'/'+prefix}
                   for _,v4,v6 in (() if public else PAIRS) for switch,address,prefix in
                   (('-4',v4,'32'),('-6',v6,'128'))]})
    run(['/usr/bin/systemd-run','--unit='+TIMER,'--on-active=120s',
         '/usr/bin/python3',str(Path(__file__).resolve()),'rollback'])
    added = []
    children = []
    try:
        for _, ipv4, ipv6 in (() if public else PAIRS):
            for address, prefix, switch in ((ipv4, '32', '-4'), (ipv6, '128', '-6')):
                # An existing alias belongs to someone else; never adopt or delete it.
                raw = run(['/usr/sbin/ip', switch, '-o', 'address', 'show', 'dev', 'lo'])
                if re.search(r'(?<![0-9a-fA-F:.])' + re.escape(address) + r'/', raw):
                    raise RuntimeError('alias_already_exists')
                run(['/usr/sbin/ip', switch, 'address', 'add', address + '/' + prefix, 'dev', 'lo'])
                added.append((switch, address + '/' + prefix))
        if public and current_public_binding(args.public_ipv4, args.public_ipv6) != binding:
            raise RuntimeError('public_binding_changed_before_launch')
        for role, ipv4, ipv6 in pairs:
            ready = ROOT / (role + '-ready.json')
            server_sources = {4: source_for(ipv4, 4), 6: source_for(ipv6, 6)}
            allow = []
            for family in (4, 6):
                flag = '--allow-ipv4' if family == 4 else '--allow-ipv6'
                for value in dict.fromkeys((server_sources[family], client_sources[family])):
                    allow.extend((flag, value))
            argv = ['/usr/bin/python3', str(script), '--ipv4', ipv4, '--ipv6', ipv6,
                *allow, '--ready', str(ready), '--seconds', str(args.seconds), '--dns-port', '53']
            write_once(ROOT/(role+'-launch.json'), {'schema':'aegis_b03_fixture_launch_v1',
                'unit':SERVICE+'.service','argv':argv})
            if service_pid() is not None:
                raise RuntimeError('fixture_service_preexisting')
            run(['/usr/bin/systemd-run','--unit='+SERVICE,
                 '--property=Type=exec','--property=KillMode=control-group',
                 '--property=RuntimeMaxSec='+str(args.seconds)+'s',*argv])
            until = time.monotonic() + 5
            pid = service_pid()
            while pid is None and time.monotonic() < until:
                time.sleep(0.05)
                pid = service_pid()
            if pid is None:
                raise RuntimeError('fixture_main_not_published')
            tick = birth(pid)
            write_once(ROOT/(role+'-child.json'), {'schema':'aegis_b03_fixture_child_v1',
                'pid':pid,'birth':tick,'argv_sha256':hashlib.sha256(
                    ('\0'.join(argv)+'\0').encode()).hexdigest()})
            while not ready.exists() and service_pid() is not None and time.monotonic() < until:
                time.sleep(0.05)
            if not ready.exists() or service_pid() != pid or birth(pid) != tick:
                raise RuntimeError('fixture_not_ready')
            data = json.loads(ready.read_text())
            if data.get('pid') != pid or data.get('operator_compatible') is not True:
                raise RuntimeError('fixture_ready_mismatch')
            children.append((role, pid, tick))
        write_once(STATE, {'schema':'aegis_b03_fixture_operator_v1',
            'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'source_sha256':args.fixture_sha256,
            'client_sources':client_sources,
            'server_sources':server_sources,
            'binding':binding,
            'aliases':[{'family':switch,'cidr':cidr} for switch,cidr in added],
            'children':[{'role':role,'pid':pid,'birth':tick} for role,pid,tick in children]})
        run(['/usr/bin/systemd-run','--unit='+EXPIRY,'--on-active='+str(args.seconds)+'s',
             '/usr/bin/python3',str(Path(__file__).resolve()),'rollback'])
        run(['/usr/bin/systemctl','stop',TIMER+'.timer'])
        if (ROOT/'fixture-rollback.json').exists():
            raise RuntimeError('fixture_inverse_raced_success')
        print(json.dumps({'status':'ready','state_sha256':hashlib.sha256(STATE.read_bytes()).hexdigest(),
                          'echo_ready_sha256':hashlib.sha256((ROOT/'echo-ready.json').read_bytes()).hexdigest()},sort_keys=True))
    except BaseException:
        # The armed independent inverse owns cleanup on failure. Keep the
        # protected prefix so an interrupted start can be diagnosed exactly.
        raise


def rollback():
    if os.geteuid() != 0 or ROOT.is_symlink():
        raise RuntimeError('fixture_root_refused')
    path = ROOT/'fixture-intent.json'
    if path.is_symlink() or stat.S_IMODE(path.stat().st_mode) != 0o600:
        raise RuntimeError('fixture_intent_refused')
    record = json.loads(path.read_text())
    script = Path(record['source_path'])
    binding = record.get('binding')
    if binding == {'kind': 'vm'}:
        expected_aliases = [{'family':switch,'cidr':address+'/'+prefix}
            for _,v4,v6 in PAIRS for switch,address,prefix in
            (('-4',v4,'32'),('-6',v6,'128'))]
    elif type(binding) is dict and binding.get('kind') == 'public':
        addresses = binding.get('addresses')
        if (type(addresses) is not dict or set(addresses) != {'4', '6'} or
                type(addresses['4']) is not dict or type(addresses['6']) is not dict):
            raise RuntimeError('public_binding_record_refused')
        expected_aliases = []
        if current_public_binding(addresses['4'].get('address'),
                                  addresses['6'].get('address')) != binding:
            raise RuntimeError('public_binding_changed_before_inverse')
    else:
        raise RuntimeError('fixture_binding_refused')
    if (record.get('schema') != 'aegis_b03_fixture_intent_v1' or
            record.get('boot_id') != Path('/proc/sys/kernel/random/boot_id').read_text().strip() or
            record.get('aliases') != expected_aliases or not script.is_absolute() or
            script.is_symlink() or hashlib.sha256(script.read_bytes()).hexdigest() != record.get('source_sha256') or
            (ROOT/'fixture-rollback.json').exists()):
        raise RuntimeError('fixture_intent_changed')
    observed = {}
    if expected_aliases:
        for switch in ('-4','-6'):
            raw = json.loads(run(['/usr/sbin/ip','-j',switch,'address','show','dev','lo']))
            observed[switch] = {item['local']:item['prefixlen'] for row in raw for item in row['addr_info']}
        for item in expected_aliases:
            address,bits = item['cidr'].split('/')
            if address in observed[item['family']] and observed[item['family']][address] != int(bits):
                raise RuntimeError('fixture_alias_drift')
    launch = ROOT/'echo-launch.json'
    expected_command = None
    if launch.exists() or launch.is_symlink():
        if launch.is_symlink() or stat.S_IMODE(launch.stat().st_mode) != 0o600:
            raise RuntimeError('fixture_launch_refused')
        planned = json.loads(launch.read_text())
        expected_command = planned.get('argv')
        if (planned.get('schema') != 'aegis_b03_fixture_launch_v1' or
            planned.get('unit') != SERVICE+'.service' or
            type(expected_command) is not list or len(expected_command) < 8 or
            expected_command[:2] != ['/usr/bin/python3',str(script)] or
            any(type(value) is not str for value in expected_command)):
            raise RuntimeError('fixture_launch_changed')
    child = ROOT/'echo-child.json'
    live_pid = None
    current_pid = service_pid()
    if current_pid is not None and expected_command is None:
        raise RuntimeError('fixture_service_unaccounted')
    if child.exists() or child.is_symlink():
        if child.is_symlink() or stat.S_IMODE(child.stat().st_mode) != 0o600:
            raise RuntimeError('fixture_child_receipt_refused')
        identity = json.loads(child.read_text())
        if identity.get('schema') != 'aegis_b03_fixture_child_v1':
            raise RuntimeError('fixture_child_schema_refused')
        try:
            tick = birth(identity['pid'])
        except FileNotFoundError:
            tick = None
        if tick == identity['birth']:
            command = Path(f"/proc/{identity['pid']}/cmdline").read_bytes()
            if (expected_command is None or current_pid != identity['pid'] or
                hashlib.sha256(command).hexdigest() != identity['argv_sha256'] or
                command != ('\0'.join(expected_command)+'\0').encode()):
                raise RuntimeError('fixture_child_foreign')
            live_pid = identity['pid']
        elif current_pid is not None:
            raise RuntimeError('fixture_service_successor_refused')
    elif current_pid is not None:
        command = Path(f'/proc/{current_pid}/cmdline').read_bytes()
        if command != ('\0'.join(expected_command)+'\0').encode():
            raise RuntimeError('fixture_unreceipted_child_foreign')
        live_pid = current_pid
    # All current aliases and any live child were authenticated before inverse.
    if live_pid is not None:
        if binding.get('kind') == 'public' and current_public_binding(
                addresses['4']['address'], addresses['6']['address']) != binding:
            raise RuntimeError('public_binding_changed_before_stop')
        run(['/usr/bin/systemctl','stop',SERVICE+'.service'])
        until = time.monotonic()+3
        while time.monotonic()<until:
            try:
                if service_pid() is None:
                    break
            except FileNotFoundError:
                break
            time.sleep(0.05)
        else:
            raise RuntimeError('fixture_child_did_not_retire')
    for item in reversed(expected_aliases):
        address = item['cidr'].split('/')[0]
        if address in observed[item['family']]:
            run(['/usr/sbin/ip',item['family'],'address','del',item['cidr'],'dev','lo'])
    write_once(ROOT/'fixture-rollback.json', {'schema':'aegis_b03_fixture_rollback_v1',
        'intent_sha256':hashlib.sha256(path.read_bytes()).hexdigest()})


def disarm_timer_after_inverse(name):
    unit = name + '.timer'
    def readback():
        raw = run(['/usr/bin/systemctl', 'show', unit, '-p', 'LoadState', '-p', 'ActiveState'])
        fields = dict(line.split('=', 1) for line in raw.splitlines())
        if set(fields) != {'LoadState', 'ActiveState'}:
            raise RuntimeError('fixture_timer_readback_refused')
        return fields
    observed = readback()
    if observed['ActiveState'] == 'active' and observed['LoadState'] == 'loaded':
        run(['/usr/bin/systemctl', 'stop', unit])
        observed = readback()
    if observed['ActiveState'] != 'inactive' or observed['LoadState'] not in ('loaded', 'not-found'):
        raise RuntimeError('fixture_timer_disarm_refused')


def stop(_args):
    if os.geteuid() != 0 or STATE.is_symlink() or stat.S_IMODE(STATE.stat().st_mode) != 0o600:
        raise RuntimeError('state_refused')
    record = json.loads(STATE.read_text())
    if record.get('schema') != 'aegis_b03_fixture_operator_v1' or record.get('boot_id') != Path('/proc/sys/kernel/random/boot_id').read_text().strip():
        raise RuntimeError('state_boot_refused')
    rollback()
    disarm_timer_after_inverse(TIMER)
    disarm_timer_after_inverse(EXPIRY)
    write_once(ROOT/'fixture-stop.json', {'schema':'aegis_b03_fixture_stop_v1','state_sha256':hashlib.sha256(STATE.read_bytes()).hexdigest()})
    print(json.dumps({'status':'stopped','stop_sha256':hashlib.sha256((ROOT/'fixture-stop.json').read_bytes()).hexdigest()}))


if __name__ == '__main__':
    parser=argparse.ArgumentParser()
    sub=parser.add_subparsers(dest='command', required=True)
    s=sub.add_parser('start');s.add_argument('--fixture-script',required=True);s.add_argument('--fixture-sha256',required=True);s.add_argument('--seconds',type=int,default=1200)
    s.add_argument('--client-source-ipv4',required=True)
    s.add_argument('--client-source-ipv6',required=True)
    s.add_argument('--public-ipv4')
    s.add_argument('--public-ipv6')
    sub.add_parser('stop')
    sub.add_parser('rollback')
    args=parser.parse_args()
    {'start':start,'stop':stop,'rollback':lambda _args: rollback()}[args.command](args)
