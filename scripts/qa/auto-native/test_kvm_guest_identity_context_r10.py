#!/usr/bin/env python3
"""Causal D-09 identity fixture for the .134 KVM lane; no VM, root or network.

The host helper signs `vm_directory` into the guest attestation and hands the
guest checkout to the frozen third-boot step. Since D-09 every Python process
derives the operator identity again from its own account and environment.
This fixture runs each process context in its own interpreter with exactly the
environment the helper hands it, never the AEGIS_QA_* of the test process:

- host: the operator runs the helper (default identity or explicit variables);
- root stage: guest systemd-run unit, uid 0, no SUDO_*, plus the stage
  script's `export` lines;
- user stage: the root unit's `sudo -u <guest user> env ...` command;
- step session: the marker/third-boot `sudo -n /usr/bin/env -i ...` command.

The controller in both stage contexts must compute the host-signed VM
directory, and the third-boot step must accept the host's guest checkout.
`python3 -I -B <this file> --report <source-root>` prints the summary for an
arbitrary checkout (for example the pre-fix source) without unittest.
"""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
QA = 'scripts/qa/auto-native/'
HELPER = QA + 'run-kvm-preadmission-r10.py'
CONTROLLER = 'scripts/security/run-installer-auto-native-ci-r10.py'
THIRD_BOOT = QA + 'initrd-normal-boot-guest-r44.py'
OPERATOR_UID = 1000
OPERATOR = 'qaop'
OPERATOR_HOME = '/home/qaop'
UNIT_ENV = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'}
HOSTS = {
    'default': {},
    'explicit': {'AEGIS_QA_GUEST_USER': 'fixture-op', 'AEGIS_QA_OPERATOR_HOME': OPERATOR_HOME},
}

# One interpreter per context: simulated account database and uid, then the
# requested module and action. Only the passed environment is visible.
BOOT = r'''
import json, os, pwd, runpy, sys
from pathlib import Path
spec = json.loads(sys.argv[1])
users = {int(key): value for key, value in spec['users'].items()}
def getpwuid(uid):
    name, home = users[uid]
    return pwd.struct_passwd((name, 'x', uid, uid, '', home, '/bin/bash'))
os.getuid = os.geteuid = lambda: spec['uid']
pwd.getpwuid = getpwuid
module = runpy.run_path(spec['path'], run_name='aegis_identity_context')
action = spec['action']
if action == 'host':
    g = module['step_session'].__globals__
    captured = []
    class Result:
        returncode, stdout, stderr = 0, b'', b''
    def ssh_run(config, text, input_bytes=None, timeout=None):
        captured.append(text)
        return Result()
    g['ssh_run'] = ssh_run
    g['receipt_name'] = lambda out, label, attempt: Path('/nonexistent')
    g['retain'] = lambda *args, **kwargs: None
    marker = g['load_module']('aegis_identity_marker', g['MARKER_PROFILE'])
    values = {'checkout': g['GUEST_CHECKOUT'], 'source_sha': 'a' * 40,
              'files': {name: '0' * 64 for name in spec['third_boot_files']}}
    g['step_session'](None, None, 'third.prepare', 'r1', 'prepare', values, b'', 1, marker)
    print(json.dumps({
        'vm_directory': str(g['EXACT_VM_DIRECTORY']), 'checkout': g['GUEST_CHECKOUT'],
        'guest_user': g['GUEST_USER'], 'guest_home': g['GUEST_HOME'],
        'stage_a': g['stages_script']('A', 'a' * 40, '1', '1', 'r1'),
        'stage_b': g['stages_script']('B', 'a' * 40, '1', '1', 'r1'),
        'step_command': captured[0], 'values': values}))
elif action == 'files':
    print(json.dumps(sorted(module['FILES'])))
elif action == 'controller':
    print(json.dumps({'vm_directory': module['LINUX_KVM_VM_DIRECTORY']}))
elif action == 'third_boot':
    try:
        module['validate_arguments'](spec['values'])
        reason = None
    except ValueError as error:
        reason = str(error)
    print(json.dumps({'checkout': module['QA_GUEST_HOME'] + '/aegis', 'refusal': reason}))
'''


def context(root, relative, action, uid, users, env, **extra):
    spec = {'path': str(Path(root) / relative), 'action': action, 'uid': uid,
            'users': {str(key): value for key, value in users.items()}, **extra}
    result = subprocess.run([sys.executable, '-I', '-B', '-c', BOOT, json.dumps(spec)],
                            env=env, capture_output=True, timeout=60, cwd=str(root))
    if result.returncode:
        raise AssertionError(relative + ' ' + action + ': ' + result.stderr.decode()[-2000:])
    return json.loads(result.stdout.decode().splitlines()[-1])


def assignments(words, base):
    """KEY=VALUE words; $NAME / "$NAME" expand from `base` like bash."""
    found = {}
    for word in words:
        key, sep, value = word.partition('=')
        if not sep or not key.replace('_', '').isalnum():
            continue
        if value.startswith('$'):
            value = base.get(value[1:], '')
        found[key] = value
    return found


def stage_environments(script, guest_user, guest_home):
    root = dict(UNIT_ENV)
    for line in script.splitlines():
        if line.startswith('export '):
            root.update(assignments(shlex.split(line)[1:], root))
    user_line = [line for line in script.splitlines() if line.startswith('U="')]
    if len(user_line) != 1:
        raise AssertionError('one sudo user command expected')
    words = shlex.split(shlex.split(user_line[0][2:])[0])
    if words[:4] != ['sudo', '-u', guest_user, 'env']:
        raise AssertionError('sudo -u <guest user> env expected: ' + ' '.join(words[:4]))
    # sudo's env_reset environment for a root caller, then env's assignments.
    user = {'PATH': UNIT_ENV['PATH'], 'HOME': guest_home, 'USER': guest_user,
            'LOGNAME': guest_user, 'SUDO_USER': 'root', 'SUDO_UID': '0', 'SUDO_GID': '0'}
    user.update(assignments(words[4:], root))
    return root, user


def step_environment(command):
    words = shlex.split(command)
    if words[:4] != ['sudo', '-n', '/usr/bin/env', '-i']:
        raise AssertionError('sudo -n /usr/bin/env -i expected')
    return assignments(words[4:words.index('/usr/bin/python3')], {})


def strip_identity(env):
    return {key: value for key, value in env.items() if not key.startswith('AEGIS_QA_')}


def evaluate(root, host_name, strip=False):
    """Host identity and every guest context for one host environment."""
    host_env = {'PATH': UNIT_ENV['PATH'], **HOSTS[host_name]}
    host_users = {0: ('root', '/root'), OPERATOR_UID: (OPERATOR, OPERATOR_HOME)}
    files = context(root, THIRD_BOOT, 'files', 0, host_users, {'PATH': UNIT_ENV['PATH']})
    host = context(root, HELPER, 'host', OPERATOR_UID, host_users, host_env,
                   third_boot_files=files)
    guest_users = {0: ('root', '/root'), OPERATOR_UID: (host['guest_user'], host['guest_home'])}
    root_env, user_env = stage_environments(host['stage_a'], host['guest_user'],
                                            host['guest_home'])
    step_env = step_environment(host['step_command'])
    if strip:
        root_env, user_env, step_env = map(strip_identity, (root_env, user_env, step_env))
    report = {'host': host_name, 'signed_vm_directory': host['vm_directory'],
              'guest_checkout': host['checkout']}
    for name, uid, env in (('root_stage', 0, root_env), ('user_stage', OPERATOR_UID, user_env)):
        got = context(root, CONTROLLER, 'controller', uid, guest_users, env)['vm_directory']
        report[name] = {'controller_vm_directory': got,
                        'matches_signed': got == host['vm_directory']}
    third = context(root, THIRD_BOOT, 'third_boot', 0, guest_users, step_env,
                    values=host['values'])
    report['third_boot_step'] = {**third, 'accepts_host_checkout': third['refusal'] is None
                                 and third['checkout'] == host['checkout']}
    report['all_match'] = (report['root_stage']['matches_signed']
                           and report['user_stage']['matches_signed']
                           and report['third_boot_step']['accepts_host_checkout'])
    report['stage_b_same_identity'] = (stage_environments(host['stage_b'], host['guest_user'],
                                                          host['guest_home'])
                                       == stage_environments(host['stage_a'], host['guest_user'],
                                                             host['guest_home']))
    return report


class GuestIdentityContextTest(unittest.TestCase):
    def test_every_guest_context_matches_the_host_identity(self):
        for host_name in HOSTS:
            with self.subTest(host=host_name):
                report = evaluate(ROOT, host_name)
                self.assertTrue(report['all_match'], json.dumps(report, sort_keys=True))
                self.assertTrue(report['stage_b_same_identity'])

    def test_explicit_host_identity_is_carried_unchanged(self):
        report = evaluate(ROOT, 'explicit')
        self.assertEqual(report['guest_checkout'], '/home/fixture-op.guest/aegis')
        self.assertTrue(report['signed_vm_directory'].startswith(OPERATOR_HOME + '/.aegis-cold-'))

    def test_fixture_detects_guest_local_derivation(self):
        # Negative control: without the explicit identity each guest context
        # derives its own account/home again and every binding refuses.
        report = evaluate(ROOT, 'default', strip=True)
        self.assertFalse(report['root_stage']['matches_signed'])
        self.assertTrue(report['root_stage']['controller_vm_directory'].startswith('/root/'))
        self.assertFalse(report['user_stage']['matches_signed'])
        self.assertEqual(report['third_boot_step']['refusal'], 'exact_source_binding_required')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--report':
        print(json.dumps([evaluate(Path(sys.argv[2]).resolve(), name) for name in HOSTS],
                         sort_keys=True, indent=1))
    else:
        unittest.main()
