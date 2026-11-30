#!/usr/bin/env python3
"""Bound one signed local Lima stage and stop its VM on every failed transport."""
import argparse
import pwd
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import subprocess
import sys
import time

# Operator-site identity is configuration, never a source literal (public
# export D-09). AEGIS_QA_GUEST_USER names the Lima/KVM guest account (Lima
# mirrors the invoking operator account) and AEGIS_QA_OPERATOR_HOME the
# operator's home (default: the sudo invoker's or the caller's home).
def qa_guest_user():
    user = (os.environ.get('AEGIS_QA_GUEST_USER') or os.environ.get('SUDO_USER')
            or pwd.getpwuid(os.getuid()).pw_name)
    # This value enters generated shell scripts and remote account paths.
    if re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', user) is None:
        raise ValueError('invalid_qa_guest_user')
    return user


def qa_operator_home():
    if os.environ.get('AEGIS_QA_OPERATOR_HOME'):
        home = os.environ['AEGIS_QA_OPERATOR_HOME']
    else:
        uid, sudo_uid = os.getuid(), os.environ.get('SUDO_UID', '')
        home = pwd.getpwuid(int(sudo_uid) if uid == 0 and sudo_uid.isdigit() else uid).pw_dir
    # The path enters generated Python source and shell-backed QA bindings.
    if len(home) > 512 or re.fullmatch(
        r'/[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}(?:/[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}){0,7}',
        home,
    ) is None:
        raise ValueError('invalid_qa_operator_home')
    return home


QA_GUEST_USER = qa_guest_user()
QA_GUEST_HOME = '/home/' + QA_GUEST_USER + '.guest'
QA_HOME = qa_operator_home()

HERE = Path(__file__).resolve().parent
BOUNDARY = runpy.run_path(str(HERE / 'run-local-preadmission-r10.py'))
VM = BOUNDARY['EXACT_VM']
BOUNDS = {'preflight': 90, 'supervisors': 170, 'build': 3700,
          'lists': 130, 'provision': 480, 'native': 930}
ROOT_MODES = {'preflight', 'lists', 'provision', 'native'}
HEX40 = re.compile(r'[0-9a-f]{40}')
# The native stage arms the product device guard (v2) inside this session. Its
# SSH-safe exception accepts replies only on conntrack flows that an inbound
# client packet marked AFTER the table loaded; an idle pre-existing session is
# never marked, so sshd's exit-status/EOF/CLOSE are dropped and the host waits
# for the whole bound (r9, r14). Client keepalives are inbound client packets:
# the unchanged guard then marks this flow. Count*interval stays above every
# host bound, so ssh's own liveness cutoff never ends a stage earlier than today.
KEEPALIVE_SECONDS = 15
NONCE = re.compile(r'[0-9a-f]{32}')


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise RuntimeError('exact_host_receipt_required')
    return json.loads(path.read_text())


def admit(args):
    if sys.platform != 'darwin' or args.vm != VM or not HEX40.fullmatch(args.source_sha):
        raise RuntimeError('exact_darwin_vm_source_required')
    if not re.fullmatch(r'[0-9]{1,20}', args.run_id) or not re.fullmatch(r'[0-9]{1,5}', args.attempt):
        raise RuntimeError('numeric_run_identity_required')
    if args.log.exists() or args.output.exists() or args.stopped_output.exists():
        raise RuntimeError('unique_stage_artifacts_required')
    for target in (args.log, args.output, args.stopped_output):
        parent = target.parent
        if (parent.is_symlink() or not parent.is_dir() or
                parent.stat().st_uid != os.getuid() or parent.stat().st_mode & 0o077):
            raise RuntimeError('private_stage_output_parent_required')
    head = subprocess.run(['git', '-C', str(BOUNDARY['ROOT']), 'rev-parse', 'HEAD'],
                          stdin=subprocess.DEVNULL, capture_output=True,
                          timeout=15, check=True).stdout.decode().strip()
    dirty = subprocess.run(['git', '-C', str(BOUNDARY['ROOT']), 'status', '--porcelain'],
                           stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=15, check=True).stdout
    if head != args.source_sha or dirty:
        raise RuntimeError('clean_exact_host_source_required')
    pre = load(args.preflight_receipt)
    stop = load(args.watchdog_receipt)
    readiness = load(args.readiness_receipt)
    invocation = load(args.readiness_invocation)
    row = BOUNDARY['lima_state'](VM)
    disk = BOUNDARY['host_disk_identity'](row)
    if (pre.get('schema') != 'aegis_auto_lima_host_preflight_v1'
            or pre.get('vm') != VM or pre.get('source_sha') != args.source_sha
            or pre.get('observed_status') != 'Stopped'
            or any(pre.get(key) != value for key, value in disk.items())
            or stop.get('schema') != 'aegis_auto_lima_launchd_stop_v1'
            or stop.get('vm') != VM or stop.get('preflight_sha256') != sha(args.preflight_receipt)
            or stop.get('deadline_epoch', 0) <= time.time() + BOUNDS[args.mode] + 180
            or readiness.get('schema') != 'aegis_auto_lima_fresh_ssh_v1'
            or readiness.get('vm') != VM or readiness.get('source_sha') != args.source_sha
            or readiness.get('disk_identity') != disk
            or readiness.get('stopped_preflight_sha256') != sha(args.preflight_receipt)
            or readiness.get('watchdog_receipt_sha256') != sha(args.watchdog_receipt)
            or invocation.get('status') != 'fresh_ssh_readiness_and_guest_attestation'
            or invocation.get('readiness_sha256') != sha(args.readiness_receipt)
            or invocation.get('boot_id') != readiness.get('boot_id')
            or invocation.get('source_sha') != args.source_sha
            or invocation.get('vm') != VM or not NONCE.fullmatch(invocation.get('nonce', ''))
            or row.get('status') != 'Running'):
        raise RuntimeError('exact_running_signed_stage_required')
    BOUNDARY['launchd_observation'](stop['label'], Path(stop['plist_path']), stop['plist_sha256'])
    return row, invocation['nonce']


def remote_command(args, nonce):
    prefix = f'/tmp/aegis-auto-{args.run_id}-{args.attempt}'
    folder = 'build-receipts' if args.mode == 'build' else args.mode
    transport = 'scripts/qa/auto-native/run-local-transport-r10.py'
    stage = ['/usr/bin/python3', '-I', transport, args.mode,
             '--directory', prefix + '-' + folder]
    if args.mode in ('build', 'lists', 'provision', 'native'):
        stage += ['--build-directory', prefix + '-build']
    env = ['AEGIS_AUTO_DISPOSABLE_CI=lima-local-disposable', 'AEGIS_AUTO_LOCAL_VM=' + VM,
           'AEGIS_EXPECTED_SOURCE_SHA=' + args.source_sha, 'AEGIS_AUTO_LOCAL_NONCE=' + nonce,
           'PYTHONDONTWRITEBYTECODE=1', 'CARGO_BUILD_JOBS=2',
           'CARGO_PROFILE_TEST_DEBUG=0', 'CARGO_PROFILE_DEV_DEBUG=0',
           'CARGO_INCREMENTAL=0',
           'PATH=' + QA_GUEST_HOME + '/.rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin:'
           + QA_GUEST_HOME + '/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin']
    command = ['/usr/bin/nice', '-n', '10', '/usr/bin/env', *env, *stage]
    if args.mode in ROOT_MODES:
        command = ['sudo', '-n', *command]
    return ('cd ' + QA_GUEST_HOME + '/aegis && ') + shlex.join(command)


def signed_failure_stop(args):
    """Request detached Stop, independently force it, then prove stopped disk."""
    signed = False
    try:
        BOUNDARY['request_stop'](args)
        signed = True
    except BaseException:
        # A failed signed request must never bypass independent direct Stop.
        pass
    direct = None
    try:
        direct = subprocess.run(['/opt/homebrew/bin/limactl', 'stop', '--force',
                                 '--tty=false', VM], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=120, check=False).returncode
    except BaseException:
        direct = 124
    proven = False
    deadline = time.monotonic() + 180
    review = argparse.Namespace(preflight_receipt=str(args.preflight_receipt),
        watchdog_receipt=str(args.watchdog_receipt), output=str(args.stopped_output))
    while time.monotonic() < deadline:
        try:
            BOUNDARY['host_stopped'](review)
            proven = True
            break
        except BaseException:
            time.sleep(2)
    return {'signed_stop_requested': signed, 'direct_stop_code': direct,
            'actual_stopped_same_disk': proven}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=BOUNDS)
    for name in ('vm', 'source-sha', 'run-id', 'attempt', 'preflight-receipt',
                 'watchdog-receipt', 'readiness-receipt', 'readiness-invocation',
                 'log', 'output', 'stopped-output'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    for name in ('preflight_receipt', 'watchdog_receipt', 'readiness_receipt',
                 'readiness_invocation', 'log', 'output', 'stopped_output'):
        setattr(args, name, Path(getattr(args, name)))
    os.umask(0o077)
    row, nonce = admit(args)
    ssh = Path(row['sshConfigFile'])
    if ssh.is_symlink() or not ssh.is_file():
        raise RuntimeError('exact_ssh_config_required')
    argv = ['/usr/bin/ssh', '-F', str(ssh), '-o', 'BatchMode=yes',
            '-o', 'ControlMaster=no', '-o', 'ControlPath=none',
            '-o', 'ConnectTimeout=10',
            '-o', 'ServerAliveInterval=' + str(KEEPALIVE_SECONDS),
            '-o', 'ServerAliveCountMax=' + str(BOUNDS[args.mode] // KEEPALIVE_SECONDS + 2),
            row['hostname'], remote_command(args, nonce)]
    reason = 'exit'
    code = None
    with args.log.open('xb') as stream:
        try:
            result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=stream,
                                    stderr=subprocess.STDOUT, timeout=BOUNDS[args.mode],
                                    check=False)
            code = result.returncode
        except subprocess.TimeoutExpired:
            reason = 'ssh_timeout'
            code = 124
        except OSError:
            reason = 'ssh_spawn_error'
            code = 127
        except BaseException:
            # KeyboardInterrupt and injected control exceptions must not
            # abandon a live guest outside the detached Stop deadline.
            reason = 'host_transport_interrupted'
            code = 125
    stop = None
    if code != 0:
        stop = signed_failure_stop(args)
    record = {'schema': 'aegis_r10_local_host_stage_v1', 'mode': args.mode,
              'vm': VM, 'source_sha': args.source_sha,
              'host_bound_seconds': BOUNDS[args.mode], 'transport_exit_code': code,
              'reason': reason, 'host_log_sha256': sha(args.log),
              'guest_transport_log_path': f'/tmp/aegis-auto-{args.run_id}-{args.attempt}-' +
                  ('build-receipts' if args.mode == 'build' else args.mode) + '.transport.log',
              'guest_transport_log_sha256': None,
              'guest_transport_log_hash_pending': True,
              'stop': stop, 'release_acceptance': False}
    BOUNDARY['write_once'](args.output, record)
    print(json.dumps(record, sort_keys=True))
    if code != 0 or (stop is not None and not stop['actual_stopped_same_disk']):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
