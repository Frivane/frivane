#!/usr/bin/env python3
"""B+ fixture probe after numeric TUN and DHCP destination corrections (disposable container only).

The committed render() of scripts/aegis-device-egress-guard.sh (through the
repo's render harness) produces each guard batch; the batch is applied to the
kernel in a private network namespace and the raw `nft --json list ruleset`
bytes are kept verbatim. Pruned variants remove the bound cgroup afterwards
and list again (nft then prints the cgroup id). Loosened variants apply one
foreign change to the manager-only deny. Nothing outside the container is read
or written; the output is one JSON document on stdout.
"""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/tests'))
import auto_guard_render_harness as harness  # noqa: E402

CGROUP = pathlib.Path('/sys/fs/cgroup')
CLIENT = 'system.slice/aegis-auto@' + 'a' * 64 + '.service'
MANAGER = 'system.slice/systemd-networkd.service'
BOOT = 'f' * 32
# Binding markers are comments; fixed values keep them equal across variants.
MARKER_INODES = {CLIENT: 1001, MANAGER: 1002}
SCOPED = {'binding': {'interface': 'aegisacp0', 'listen_ipv4': '10.231.80.1', 'listen_port': 15080},
          'mark': 0x12345678, 'marker': 'aegis-auto-scoped-reply-' + 'c' * 64}
LOCAL = (('tcp', 15443), ('udp', 15553))
VARIANTS = (
    # name, profile, client, manager, management ports, scoped, local
    ('fwt-deny', 'full-wide-tun', False, False, '', False, False),
    ('fwt-deny-mgr', 'full-wide-tun', False, True, '22', False, False),
    ('fwt-deny-ports', 'full-wide-tun', False, False, '22', False, False),
    ('fwt-grant', 'full-wide-tun', True, False, '', False, False),
    ('fwt-grant-mgr', 'full-wide-tun', True, True, '22', False, False),
    ('fwt-grant-mgr-scoped-local', 'full-wide-tun', True, True, '22', True, True),
    ('wrs-deny', 'wide-redirect-safe', False, False, '22', False, False),
    ('wrs-deny-mgr', 'wide-redirect-safe', False, True, '22', False, False),
    ('wrs-grant-mgr', 'wide-redirect-safe', True, True, '22', False, False),
    ('wrs-grant-mgr-local', 'wide-redirect-safe', True, True, '22', False, True),
    ('wrs-grant-mgr-scoped', 'wide-redirect-safe', True, True, '22', True, False),
    ('ps-deny', 'prerouting_scoped', False, False, '22', False, False),
    ('ps-deny-mgr', 'prerouting_scoped', False, True, '22', False, False),
    ('ps-grant-mgr-scoped', 'prerouting_scoped', True, True, '22', True, False),
)
LOOSE = {
    'guard-dormant': "add table inet aegis_device_guard { flags dormant; }\n",
    'guard-counter': "add counter inet aegis_device_guard r20q_c0\n",
    'guard-set': "add set inet aegis_device_guard r20q_s0 { type ipv4_addr; }\n",
    'guard-quota': "add quota inet aegis_device_guard r20q_q0 { 25 mbytes }\n",
    'guard-extra-chain': "add chain inet aegis_device_guard r20q_extra\n",
    'guard-policy-accept': ("add chain inet aegis_device_guard output "
                            "{ type filter hook output priority 2147483647; policy accept; }\n"),
    'guard-insert-accept': "insert rule inet aegis_device_guard output counter accept\n",
    'foreign-route-output': ("add table ip r20q_route\n"
                             "add chain ip r20q_route out { type route hook output priority 20; policy accept; }\n"
                             "add rule ip r20q_route out ip daddr 127.0.0.2 udp dport 67 meta mark set 0xa361c002\n"),
    'foreign-nat-output': ("add table ip r20q_nat\n"
                           "add chain ip r20q_nat out { type nat hook output priority -100; policy accept; }\n"),
    'foreign-netdev-ingress': ("add table netdev r20q_netdev\n"
                               "add chain netdev r20q_netdev lo_in { type filter hook ingress device \"lo\" "
                               "priority 0; policy accept; }\n"),
    'foreign-inet-ingress': ("add table inet r20q_ingress\n"
                             "add chain inet r20q_ingress lo_in { type filter hook ingress device \"lo\" "
                             "priority 0; policy accept; }\n"),
    'foreign-filter-output': ("add table inet r20q_filter\n"
                              "add chain inet r20q_filter out { type filter hook output priority 20; policy accept; }\n"
                              "add rule inet r20q_filter out ip daddr 127.0.0.2 counter accept\n"),
}


def binding(path, inode, invocation):
    value = {'schema': 'aegis_device_guard_binding_v1', 'boot_id': BOOT, 'state_sha256': '0' * 64,
            'path': path, 'inode': str(inode), 'invocation': invocation}
    if path == MANAGER:
        value.update(schema='aegis_device_guard_binding_v2', ifindex=2,
                     dhcp4_server='192.0.2.1', dhcp6_server='2001:db8::1')
    return value


def cgroups():
    for path in (CLIENT, MANAGER):
        target = CGROUP / path
        if target.exists():
            target.rmdir()
        target.mkdir(parents=True)
    return {path: (CGROUP / path).stat().st_ino for path in (CLIENT, MANAGER)}


def netns(script, *args):
    result = subprocess.run(['unshare', '--net', '/bin/sh', '-ec', 'ip link add uplink0 type dummy; ' + script, 'probe', *args],
                            capture_output=True, timeout=60)
    if result.returncode:
        raise SystemExit('netns step failed: %r' % result.stderr.decode(errors='replace')[-400:])
    return result.stdout


def main():
    if not pathlib.Path('/.dockerenv').exists() or os.geteuid() != 0:
        raise SystemExit('disposable root container required')
    links = json.loads(subprocess.check_output(['ip', '-j', 'link']))
    if {row['ifname'] for row in links} != {'lo'}:
        raise SystemExit('network-none container required')
    if any((CGROUP / path).exists() for path in (CLIENT, MANAGER)):
        raise SystemExit('fresh private cgroup namespace required')
    out = {'nft': subprocess.run(['nft', '--version'], capture_output=True, text=True).stdout.strip(),
           'kernel': os.uname().release,
           'render_function_sha256': hashlib.sha256(harness.render_function().encode()).hexdigest(),
           'client_path': CLIENT, 'manager_path': MANAGER, 'variants': {}, 'loose': {}}
    work = pathlib.Path(tempfile.mkdtemp(prefix='r20q-'))
    try:
        for name, profile, client, manager, ports, scoped, local in VARIANTS:
            inodes = cgroups()
            code, batch, err = harness.render(
                profile=profile, uplink='uplink0', management_ports=ports,
                client=binding(CLIENT, MARKER_INODES[CLIENT], 'a' * 32) if client else None,
                scoped=SCOPED if scoped else None,
                manager=binding(MANAGER, MARKER_INODES[MANAGER], 'c' * 32) if manager else None,
                dhcp4='1', dhcp6='1', local_dnat=LOCAL if local else None,
                tun_ifindex=37 if client and profile == 'full-wide-tun' else None)
            assert code == 0 and not err and harness.REFUSED not in batch, (name, code, err)
            (work / 'batch.nft').write_text(batch)
            row = {'profile': profile, 'client': client, 'manager': manager, 'ports': ports,
                   'scoped': scoped, 'local': local, 'cgroup_ids': {CLIENT: inodes[CLIENT], MANAGER: inodes[MANAGER]}}
            raw = netns('nft -f "$1"; nft --json list ruleset; echo "@@@@"; '
                        'if [ -n "$2" ]; then rmdir "$2"; nft --json list ruleset; fi; echo "@@@@"; '
                        'if [ -n "$3" ]; then rmdir "$3"; nft --json list ruleset; fi',
                        str(work / 'batch.nft'),
                        str(CGROUP / MANAGER) if manager else '',
                        str(CGROUP / CLIENT) if client else '').decode()
            loaded, pruned_manager, pruned_both = raw.split('@@@@\n')
            row['loaded'] = loaded.strip()
            if manager:
                row['pruned_manager'] = pruned_manager.strip()
            if client:
                row['pruned_client'] = pruned_both.strip()
            out['variants'][name] = row
        for name, change in LOOSE.items():
            inodes = cgroups()
            code, batch, err = harness.render(
                profile='full-wide-tun', uplink='uplink0', management_ports='22', client=None,
                scoped=None, manager=binding(MANAGER, MARKER_INODES[MANAGER], 'c' * 32), dhcp4='1', dhcp6='1')
            assert code == 0 and not err, (name, code, err)
            (work / 'batch.nft').write_text(batch)
            (work / 'change.nft').write_text(change)
            try:
                out['loose'][name] = netns('nft -f "$1"; nft -f "$2"; nft --json list ruleset',
                                           str(work / 'batch.nft'), str(work / 'change.nft')).decode().strip()
            except SystemExit as error:
                out['loose'][name] = {'error': str(error)[:400]}
    finally:
        shutil.rmtree(work)
        for path in (CLIENT, MANAGER):
            if (CGROUP / path).exists():
                (CGROUP / path).rmdir()
    json.dump(out, sys.stdout, sort_keys=True)


if __name__ == '__main__':
    main()
