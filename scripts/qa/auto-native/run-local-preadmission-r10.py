#!/usr/bin/env python3
"""Scoped ARM64 Lima preadmission helper. It cannot admit hosted CI custody.

Host modes inspect a named stopped VM and arm an independent stop deadline.
Guest modes reuse the frozen six-stage lane with false/null custody, then call
the original retainer. Host stopped-disk review remains a separate requirement.
"""
import argparse
import pwd
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import runpy
import stat
import subprocess
import sys
import time
import traceback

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
ROOT = HERE.parents[2]
LANE = HERE / 'run-lane-r10.py'
ATTESTATION = Path('/run/aegis-auto-local/attestation.json')
MODES = ('preflight', 'supervisors', 'build', 'lists', 'provision', 'native')
ROOT_MODES = ('preflight', 'lists', 'provision', 'native')
VM_NAME = re.compile(r'aegis-[a-z0-9-]{1,56}')
HEX40 = re.compile(r'[0-9a-f]{40}')
EXACT_VM = 'aegis-b03-native39-20261107-r22d'
EXACT_IMAGE = 'sha256:7df0201546f75b8bcc1044594c806c35749421ad3c9bc1be2a3ab806cfae39cc'
KEY = Path((QA_HOME + '/.aegis-reviewer_b-r22-attest/attestation.key'))
PUBLIC_KEY = (b'-----BEGIN PUBLIC KEY-----\n'
              b'MCowBQYDK2VwAyEAjq5uM6dOOUc/ASDzaCYXsw9/73KNG0hayfa8VcIPEgQ=\n'
              b'-----END PUBLIC KEY-----\n')


def fail(reason):
    raise RuntimeError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def command(argv, *, cwd=None, timeout=20):
    return subprocess.run(argv, cwd=cwd, check=True, capture_output=True,
                          timeout=timeout).stdout


def write_once(path, record):
    path = Path(path)
    if path.parent.is_symlink() or not path.parent.is_dir():
        fail('private_output_parent_required')
    parent = path.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        fail('private_output_parent_required')
    with path.open('x', encoding='utf-8') as output:
        json.dump(record, output, sort_keys=True)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())


def lima_state(vm):
    if vm != EXACT_VM:
        fail('explicit_lima_vm_name_required')
    rows = [json.loads(line) for line in command(['/opt/homebrew/bin/limactl',
            'list', '--json'], timeout=20).splitlines() if line.startswith(b'{')]
    selected = [row for row in rows if row.get('name') == vm]
    if len(selected) != 1:
        fail('exact_lima_instance_required')
    row = selected[0]
    if (row.get('vmType') != 'vz' or row.get('arch') != 'aarch64'
            or row.get('HostArch') != 'aarch64' or row.get('HostOS') != 'darwin'
            or row.get('protected') is not False
            or row.get('dir') != str(Path.home() / '.lima' / vm)):
        fail('explicit_arm64_vz_identity_refused')
    images = row.get('config', {}).get('images', [])
    if (len(images) != 1 or images[0].get('arch') != 'aarch64'
            or images[0].get('digest') != EXACT_IMAGE):
        fail('pinned_arm64_guest_image_required')
    return row


def host_disk_identity(row):
    directory = Path(row['dir'])
    config = directory / 'lima.yaml'
    disk = directory / 'disk'
    if (directory.is_symlink() or config.is_symlink() or disk.is_symlink()
            or not config.is_file() or not disk.is_file()):
        fail('lima_config_or_disk_missing')
    info = disk.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size < 4 * (1 << 30):
        fail('lima_disk_identity_refused')
    return {'vm_directory': str(directory), 'vm_config_sha256': sha(config.read_bytes()),
            'disk_path': str(disk), 'disk_dev': info.st_dev, 'disk_ino': info.st_ino,
            'image_digest': EXACT_IMAGE}


def cloud_config_identity(row):
    directory = Path(row['dir'])
    cloud = directory / 'cloud-config.yaml'
    if cloud.is_symlink() or not cloud.is_file():
        fail('first_boot_cloud_config_identity_refused')
    info = cloud.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or info.st_mode & 0o022
            or not 0 < info.st_size <= 65536):
        fail('first_boot_cloud_config_identity_refused')
    return sha(cloud.read_bytes())


def ssh_config_identity(row, *, allow_first_boot_missing=False):
    directory = Path(row['dir'])
    path = Path(row['sshConfigFile'])
    if path != directory / 'ssh.config' or path.is_symlink():
        fail('exact_lima_ssh_config_path_required')
    if not path.exists():
        if not allow_first_boot_missing:
            fail('lima_ssh_config_missing')
        cloud_config_identity(row)
        return None, True, None
    info = path.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > 4096):
        fail('lima_ssh_config_identity_refused')
    raw = path.read_bytes()
    text = raw.decode('utf-8')
    required = (f'Host lima-{EXACT_VM}',
                f'IdentityFile "{Path.home()}/.lima/_config/user"',
                'StrictHostKeyChecking no', 'UserKnownHostsFile /dev/null',
                'NoHostAuthenticationForLocalhost yes',
                'PreferredAuthentications publickey', 'Compression no',
                'BatchMode yes', 'IdentitiesOnly yes',
                'GSSAPIAuthentication no',
                'Ciphers "^aes128-gcm@openssh.com,aes256-gcm@openssh.com"',
                f'User {Path.home().name}', 'ControlMaster auto',
                f'ControlPath "{directory}/ssh.sock"', 'ControlPersist yes',
                'Hostname 127.0.0.1')
    lines = [line.strip() for line in text.splitlines()
             if line.strip() and not line.lstrip().startswith('#')]
    port = row.get('sshLocalPort')
    if (row.get('sshAddress') != '127.0.0.1' or type(port) is not int
            or not 1024 <= port <= 65535
            or sorted(lines) != sorted((*required, f'Port {port}'))):
        fail('lima_ssh_config_identity_refused')
    # Lima assigns a new loopback forwarding port on a later VM start. Bind
    # the stable, strictly validated SSH contract across Stop -> Start while
    # retaining the exact file hash for the stopped and running receipts.
    stable = sorted((*required, 'Port <dynamic>'))
    return sha(raw), False, sha(json.dumps(stable, separators=(',', ':')).encode())


def sign(raw):
    import tempfile
    key_info = KEY.stat()
    if (KEY.is_symlink() or KEY.parent.stat().st_mode & 0o077
            or key_info.st_mode & 0o077 or key_info.st_uid != os.getuid()
            or not stat.S_ISREG(key_info.st_mode) or key_info.st_nlink != 1):
        fail('private_host_signing_key_required')
    if command(['/opt/homebrew/bin/openssl', 'pkey', '-in', str(KEY), '-pubout']) != PUBLIC_KEY:
        fail('pinned_host_signing_key_required')
    with tempfile.TemporaryDirectory(prefix='aegis-r10-sign-', dir=KEY.parent) as directory:
        source = Path(directory) / 'payload.json'
        signature = Path(directory) / 'payload.sig'
        source.write_bytes(raw)
        command(['/opt/homebrew/bin/openssl', 'pkeyutl', '-sign', '-rawin',
                 '-inkey', str(KEY), '-in', str(source), '-out', str(signature)])
        result = signature.read_bytes()
    if len(result) != 64:
        fail('ed25519_signature_shape_refused')
    return result


def verify_host_signature(path, signature):
    import tempfile
    with tempfile.TemporaryDirectory(prefix='aegis-r10-verify-') as directory:
        public = Path(directory) / 'attestation.pub'
        public.write_bytes(PUBLIC_KEY)
        checked = subprocess.run(['/opt/homebrew/bin/openssl', 'pkeyutl',
            '-verify', '-pubin', '-inkey', str(public), '-rawin', '-in', str(path),
            '-sigfile', str(signature)], capture_output=True, timeout=10)
    if checked.returncode != 0:
        fail('signed_host_stop_receipt_required')


def canonical(record):
    return (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()


def host_preflight(args):
    if sys.platform != 'darwin' or not HEX40.fullmatch(args.source_sha):
        fail('darwin_exact_source_required')
    row = lima_state(args.vm)
    if row.get('status') != 'Stopped':
        fail('stopped_disposable_vm_required')
    ssh_sha, ssh_pending, ssh_contract = ssh_config_identity(
        row, allow_first_boot_missing=True)
    cloud_sha = cloud_config_identity(row)
    root = Path(args.source_root).resolve(strict=True)
    if command(['git', 'rev-parse', 'HEAD'], cwd=root).decode().strip() != args.source_sha:
        fail('exact_host_source_required')
    if command(['git', 'status', '--porcelain'], cwd=root):
        fail('clean_host_source_required')
    import shutil
    if shutil.disk_usage(row['dir']).free < 30 * (1 << 30):
        fail('data_volume_below_30gib')
    record = {'schema': 'aegis_auto_lima_host_preflight_v1',
              'vm': args.vm, 'source_sha': args.source_sha,
              'vm_type': 'vz', 'guest_arch': 'aarch64',
              'ssh_config_sha256': ssh_sha,
              'ssh_config_contract_sha256': ssh_contract,
              'ssh_config_pending_first_boot': ssh_pending,
              'cloud_config_sha256': cloud_sha,
              'helper_sha256': sha(Path(__file__).resolve().read_bytes()),
              **host_disk_identity(row), 'observed_status': 'Stopped',
              'observed_epoch': int(time.time()), 'release_acceptance': False}
    write_once(args.output, record)
    print(json.dumps(record, sort_keys=True))


def launchd_observation(label, plist_path, plist_sha):
    if sha(plist_path.read_bytes()) != plist_sha:
        fail('launchd_plist_identity_changed')
    target = 'gui/' + str(os.getuid()) + '/' + label
    observed = ''
    for _ in range(5):
        observed = command(['/bin/launchctl', 'print', target], timeout=15).decode()
        if 'state = running' in observed:
            break
        time.sleep(0.2)
    if label not in observed or str(plist_path) not in observed or 'state = running' not in observed:
        fail('launchd_stop_job_not_running')
    return sha(observed.encode())


def launchd_stop(args):
    # launchd owns and restarts this actor on failure; success is terminal.
    if sys.platform != 'darwin':
        fail('darwin_launchd_stop_required')
    identity = json.loads(Path(args.identity).read_text())
    if identity.get('schema') != 'aegis_auto_lima_host_preflight_v1' or identity.get('vm') != EXACT_VM:
        fail('pinned_stop_identity_required')
    if sha(Path(__file__).resolve().read_bytes()) != identity.get('helper_sha256'):
        fail('detached_stop_actor_source_changed')
    if sha(Path(args.identity).read_bytes()) != args.preflight_sha:
        fail('launchd_preflight_sha_changed')
    if not identity['observed_epoch'] < args.deadline <= int(time.time()) + 7200:
        fail('bounded_host_deadline_required')
    request = Path(args.request_file)
    trigger = 'deadline'
    request_sha = None
    request_refusal = None
    poisoned = False
    while time.time() < args.deadline:
        signature = request.with_suffix('.sig')
        if not poisoned:
            try:
                present, signed = request.exists(), signature.exists()
                if present and signed:
                    if (request.is_symlink() or signature.is_symlink()
                            or request.stat().st_size > 4096
                            or signature.stat().st_size != 64):
                        fail('bounded_signed_stop_request_required')
                    raw = request.read_bytes()
                    value = json.loads(raw)
                    if raw != canonical(value):
                        fail('canonical_signed_stop_request_required')
                    verify_host_signature(request, signature)
                    if (value.get('schema') != 'aegis_auto_lima_stop_request_v1'
                            or value.get('vm') != EXACT_VM or value.get('label') != args.label
                            or value.get('preflight_sha256') != args.preflight_sha
                            or value.get('disk_identity') != host_disk_identity(lima_state(EXACT_VM))
                            or value.get('deadline_epoch') != args.deadline):
                        fail('exact_signed_stop_request_required')
                    trigger = 'signed_request'
                    request_sha = sha(raw)
                    request_refusal = None
                    break
                if present or signed:
                    request_refusal = 'partial_stop_request'
            except Exception:
                # A malformed host request must not prevent deadline rollback.
                # The fixed refusal is retained after the actual stop below.
                request_refusal = 'invalid_signed_stop_request'
                poisoned = True
        time.sleep(min(10, max(0.1, args.deadline - time.time())))
    row = lima_state(EXACT_VM)
    if row.get('status') != 'Stopped':
        command(['/opt/homebrew/bin/limactl', 'stop', EXACT_VM], timeout=180)
        row = lima_state(EXACT_VM)
    if row.get('status') != 'Stopped' or any(host_disk_identity(row)[key] != identity[key]
            for key in ('vm_directory', 'vm_config_sha256', 'disk_path', 'disk_dev',
                        'disk_ino', 'image_digest')):
        fail('actual_stopped_same_disk_required')
    if request_refusal is not None:
        refused = request.with_name(request.stem + '-refusal.json')
        if not refused.exists():
            try:
                write_once(refused, {'schema': 'aegis_auto_lima_stop_request_refusal_v1',
                    'vm': EXACT_VM, 'label': args.label, 'reason': request_refusal,
                    'deadline_epoch': args.deadline, 'actual_stopped': True,
                    'release_acceptance': False})
            except Exception:
                # Preserve the actual Stopped receipt even if diagnostic I/O fails.
                pass
    receipt = {'schema': 'aegis_auto_lima_stopped_disk_v1', 'vm': EXACT_VM,
               'status': 'Stopped', 'deadline_epoch': args.deadline,
               'observed_epoch': int(time.time()),
               'preflight_sha256': sha(Path(args.identity).read_bytes()),
               'trigger': trigger, 'stop_request_sha256': request_sha,
               'disk_identity': host_disk_identity(row),
               'release_acceptance': False}
    raw = canonical(receipt)
    target = Path(args.stopped_receipt)
    if target.parent.stat().st_mode & 0o077:
        fail('private_stopped_receipt_parent_required')
    target.write_bytes(raw)
    target.with_suffix('.sig').write_bytes(sign(raw))


def arm_watchdog(args):
    if sys.platform != 'darwin':
        fail('darwin_launchd_required')
    row = lima_state(args.vm)
    if row.get('status') != 'Stopped':
        fail('arm_before_vm_start_required')
    if not int(time.time()) < args.deadline <= int(time.time()) + 7200:
        fail('bounded_host_deadline_required')
    preflight_raw = Path(args.preflight_receipt).read_bytes()
    preflight = json.loads(preflight_raw)
    if (preflight.get('schema') != 'aegis_auto_lima_host_preflight_v1'
            or preflight.get('vm') != EXACT_VM
            or preflight.get('observed_status') != 'Stopped'
            or any(host_disk_identity(row)[key] != preflight[key]
                   for key in ('vm_directory', 'vm_config_sha256', 'disk_path',
                               'disk_dev', 'disk_ino', 'image_digest'))):
        fail('same_stopped_preflight_required')
    ssh_sha, ssh_pending, ssh_contract = ssh_config_identity(
        row, allow_first_boot_missing=True)
    if (type(preflight.get('ssh_config_pending_first_boot')) is not bool
            or ssh_pending != preflight['ssh_config_pending_first_boot']
            or ssh_sha != preflight.get('ssh_config_sha256')
            or ssh_contract != preflight.get('ssh_config_contract_sha256')
            or cloud_config_identity(row) != preflight.get('cloud_config_sha256')):
        fail('same_stopped_ssh_preflight_required')
    label = 'dev.aegis.qa.r22d.' + os.urandom(16).hex()
    target = Path(args.output)
    plist_path = target.with_suffix('.plist')
    stopped_receipt = target.with_name(target.stem + '-stopped.json')
    request_file = target.with_name(target.stem + '-stop-request.json')
    actor = target.with_suffix('.actor.py')
    source = Path(__file__).resolve().read_bytes()
    if sha(source) != preflight.get('helper_sha256'):
        fail('host_helper_generation_changed')
    with actor.open('xb') as stream:
        stream.write(source)
        stream.flush()
        os.fsync(stream.fileno())
    actor.chmod(0o500)
    program = [sys.executable, '-I', str(actor),
               'launchd-stop', '--identity', str(Path(args.preflight_receipt).resolve()),
               '--preflight-sha', sha(preflight_raw), '--label', label,
               '--request-file', str(request_file), '--deadline', str(args.deadline),
               '--stopped-receipt', str(stopped_receipt)]
    plist = {'Label': label, 'ProgramArguments': program, 'RunAtLoad': True,
             'KeepAlive': {'SuccessfulExit': False},
             'StandardOutPath': str(target.with_suffix('.stdout')),
             'StandardErrorPath': str(target.with_suffix('.stderr'))}
    raw = plistlib.dumps(plist, sort_keys=True)
    with plist_path.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    command(['/bin/launchctl', 'bootstrap', 'gui/' + str(os.getuid()),
             str(plist_path)], timeout=20)
    observed_sha = launchd_observation(label, plist_path, sha(raw))
    record = {'schema': 'aegis_auto_lima_launchd_stop_v1', 'vm': EXACT_VM,
              'deadline_epoch': args.deadline, 'label': label,
              'plist_path': str(plist_path), 'plist_sha256': sha(raw),
              'actor_sha256': sha(source),
              'launchd_print_sha256': observed_sha,
              'preflight_sha256': sha(preflight_raw),
              'request_file': str(request_file),
              'stopped_receipt_path': str(stopped_receipt),
              'armed_epoch': int(time.time()), 'release_acceptance': False}
    write_once(target, record)
    print(json.dumps(record, sort_keys=True))


def request_stop(args):
    if sys.platform != 'darwin':
        fail('darwin_signed_stop_request_required')
    armed = json.loads(Path(args.watchdog_receipt).read_text())
    preflight_raw = Path(args.preflight_receipt).read_bytes()
    preflight = json.loads(preflight_raw)
    row = lima_state(EXACT_VM)
    identity = host_disk_identity(row)
    if (armed.get('schema') != 'aegis_auto_lima_launchd_stop_v1'
            or armed.get('vm') != EXACT_VM
            or armed.get('preflight_sha256') != sha(preflight_raw)
            or preflight.get('vm') != EXACT_VM
            or row.get('status') not in ('Running', 'Stopped')
            or any(identity[key] != preflight[key] for key in identity)
            or not int(time.time()) < armed.get('deadline_epoch', 0)):
        fail('exact_vm_preflight_stop_request_required')
    launchd_observation(armed['label'], Path(armed['plist_path']),
                        armed['plist_sha256'])
    value = {'schema': 'aegis_auto_lima_stop_request_v1', 'vm': EXACT_VM,
             'label': armed['label'], 'preflight_sha256': sha(preflight_raw),
             'disk_identity': identity, 'deadline_epoch': armed['deadline_epoch'],
             'nonce': os.urandom(16).hex(), 'requested_epoch': int(time.time()),
             'release_acceptance': False}
    raw = canonical(value)
    request = Path(armed['request_file'])
    if request.parent.stat().st_mode & 0o077:
        fail('private_stop_request_parent_required')
    signed = sign(raw)
    with request.with_suffix('.sig').open('xb') as stream:
        stream.write(signed)
        stream.flush()
        os.fsync(stream.fileno())
    with request.open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    print(json.dumps({'status': 'signed_stop_requested', 'vm': EXACT_VM,
                      'label': armed['label'], 'request_sha256': sha(raw),
                      'release_acceptance': False}, sort_keys=True))


def host_stopped(args):
    if sys.platform != 'darwin':
        fail('darwin_stopped_verification_required')
    armed = json.loads(Path(args.watchdog_receipt).read_text())
    if armed.get('schema') != 'aegis_auto_lima_launchd_stop_v1' or armed.get('vm') != EXACT_VM:
        fail('exact_launchd_stop_receipt_required')
    stopped_path = Path(armed['stopped_receipt_path'])
    signature = stopped_path.with_suffix('.sig')
    if stopped_path.is_symlink() or signature.is_symlink():
        fail('stopped_receipt_symlink_refused')
    raw = stopped_path.read_bytes()
    stopped = json.loads(raw)
    if raw != canonical(stopped) or len(signature.read_bytes()) != 64:
        fail('canonical_stopped_receipt_required')
    verify_host_signature(stopped_path, signature)
    preflight_raw = Path(args.preflight_receipt).read_bytes()
    preflight = json.loads(preflight_raw)
    row = lima_state(EXACT_VM)
    identity = host_disk_identity(row)
    if (row.get('status') != 'Stopped'
            or stopped.get('schema') != 'aegis_auto_lima_stopped_disk_v1'
            or stopped.get('vm') != EXACT_VM or stopped.get('status') != 'Stopped'
            or stopped.get('deadline_epoch') != armed['deadline_epoch']
            or stopped.get('preflight_sha256') != sha(preflight_raw)
            or stopped.get('trigger') not in ('deadline', 'signed_request')
            or stopped.get('disk_identity') != identity
            or any(identity[key] != preflight[key] for key in identity)
            or stopped.get('release_acceptance') is not False):
        fail('actual_stopped_same_disk_required')
    if stopped['trigger'] == 'signed_request':
        request = Path(armed['request_file'])
        if stopped.get('stop_request_sha256') != sha(request.read_bytes()):
            fail('signed_stop_request_binding_changed')
        verify_host_signature(request, request.with_suffix('.sig'))
    elif stopped.get('stop_request_sha256') is not None:
        fail('deadline_stop_request_binding_refused')
    result = {'schema': 'aegis_auto_lima_host_stopped_review_v1',
              'vm': EXACT_VM, 'source_sha': preflight['source_sha'],
              'stopped_receipt_sha256': sha(raw),
              'stopped_signature_sha256': sha(signature.read_bytes()),
              'disk_identity': identity, 'status': 'Stopped',
              'release_acceptance': False}
    write_once(args.output, result)
    print(json.dumps(result, sort_keys=True))


def fresh_ssh(row, remote, *, input_bytes=None, timeout=25):
    ssh = Path(row['sshConfigFile'])
    if ssh.is_symlink() or not ssh.is_file():
        fail('lima_ssh_config_missing')
    return subprocess.run(['/usr/bin/ssh', '-F', str(ssh), '-o', 'BatchMode=yes',
        '-o', 'ControlMaster=no', '-o', 'ControlPath=none',
        '-o', 'ConnectTimeout=10', row['hostname'], remote], input=input_bytes,
        capture_output=True, check=True, timeout=timeout).stdout


def finish_guest_attestation_permissions(row):
    # One passwordless sudo process. Four serial sudo invocations exceeded the
    # previous 25s whole-SSH bound on the disposable VZ guest; keep one 60s
    # outer transport bound while retaining ConnectTimeout=10 and fresh SSH.
    return fresh_ssh(row, "sudo -n sh -c 'chown 0:0 "
        "/run/aegis-auto-local/attestation.json /run/aegis-auto-local/attestation.sig "
        "&& chmod 0644 /run/aegis-auto-local/attestation.json "
        "/run/aegis-auto-local/attestation.sig'", timeout=60)


def host_readiness(args):
    if sys.platform != 'darwin' or not HEX40.fullmatch(args.source_sha):
        fail('darwin_exact_source_required')
    row = lima_state(args.vm)
    if row.get('status') != 'Running':
        fail('running_lima_guest_required')
    preflight_raw = Path(args.preflight_receipt).read_bytes()
    preflight = json.loads(preflight_raw)
    if (preflight.get('schema') != 'aegis_auto_lima_host_preflight_v1'
            or preflight.get('vm') != args.vm
            or preflight.get('source_sha') != args.source_sha
            or preflight.get('observed_status') != 'Stopped'
            or preflight.get('image_digest') != EXACT_IMAGE
            or any(host_disk_identity(row)[key] != preflight[key]
                   for key in ('vm_directory', 'vm_config_sha256', 'disk_path',
                               'disk_dev', 'disk_ino', 'image_digest'))):
        fail('same_stopped_vm_preflight_required')
    ssh_sha, ssh_pending, ssh_contract = ssh_config_identity(row)
    if (ssh_pending or type(preflight.get('ssh_config_pending_first_boot')) is not bool
            or (preflight['ssh_config_pending_first_boot']
                and (preflight.get('ssh_config_sha256') is not None
                     or preflight.get('ssh_config_contract_sha256') is not None))
            or (not preflight['ssh_config_pending_first_boot']
                and preflight.get('ssh_config_contract_sha256') != ssh_contract)
            or cloud_config_identity(row) != preflight.get('cloud_config_sha256')):
        fail('post_start_ssh_config_identity_refused')
    watchdog_receipt = json.loads(Path(args.watchdog_receipt).read_text())
    if (watchdog_receipt.get('schema') != 'aegis_auto_lima_launchd_stop_v1'
            or watchdog_receipt.get('vm') != args.vm
            or watchdog_receipt.get('preflight_sha256') != sha(preflight_raw)
            or not int(time.time()) < watchdog_receipt.get('deadline_epoch', 0)
            or watchdog_receipt['deadline_epoch'] > int(time.time()) + 7200):
        fail('independent_stop_watchdog_required')
    plist_path = Path(watchdog_receipt['plist_path'])
    launchd_observation(watchdog_receipt['label'], plist_path,
                        watchdog_receipt['plist_sha256'])
    if not re.fullmatch(r'/home/[a-zA-Z0-9_.-]+/aegis', args.guest_root):
        fail('explicit_guest_checkout_required')
    # One new SSH connection proves guest boot, architecture and exact clean
    # checkout. The following write and readback use separate new connections.
    probe = ("set -eu; uname -m; cat /proc/sys/kernel/random/boot_id; "
             "cd " + args.guest_root + "; git rev-parse HEAD; "
             "test -z \"$(git status --porcelain)\"; echo clean")
    lines = fresh_ssh(row, probe).decode().splitlines()
    if (len(lines) != 4 or lines[0] != 'aarch64'
            or not re.fullmatch(r'[0-9a-f-]{36}', lines[1])
            or lines[2] != args.source_sha or lines[3] != 'clean'):
        fail('fresh_ssh_guest_identity_refused')
    readiness = {'schema': 'aegis_auto_lima_fresh_ssh_v1', 'vm': args.vm,
                 'source_sha': args.source_sha, 'boot_id': lines[1],
                 'guest_arch': 'aarch64', 'image_digest': row['config']['images'][0]['digest'],
                 'ssh_config_sha256': ssh_sha,
                 'disk_identity': host_disk_identity(row),
                 'stopped_preflight_sha256': sha(preflight_raw),
                 'watchdog_receipt_sha256': sha(Path(args.watchdog_receipt).read_bytes()),
                 'observed_epoch': int(time.time()), 'release_acceptance': False}
    write_once(args.output, readiness)
    nonce = os.urandom(16).hex()
    attestation = {'schema': 'aegis_auto_lima_disposable_v1',
                   'vm': args.vm, 'source_sha': args.source_sha, 'boot_id': lines[1],
                   'nonce': nonce, 'deadline_epoch': watchdog_receipt['deadline_epoch'],
                   'host_readiness_sha256': sha(Path(args.output).read_bytes()),
                   'stop_job_label': watchdog_receipt['label'],
                   'ssh_config_sha256': readiness['ssh_config_sha256'],
                   **host_disk_identity(row)}
    payload = canonical(attestation)
    signature = sign(payload)
    fresh_ssh(row, 'sudo install -d -o root -g root -m 0755 /run/aegis-auto-local')
    fresh_ssh(row, 'sudo tee /run/aegis-auto-local/attestation.json >/dev/null',
              input_bytes=payload)
    fresh_ssh(row, 'sudo tee /run/aegis-auto-local/attestation.sig >/dev/null',
              input_bytes=signature)
    finish_guest_attestation_permissions(row)
    if (fresh_ssh(row, 'cat /run/aegis-auto-local/attestation.json') != payload
            or fresh_ssh(row, 'cat /run/aegis-auto-local/attestation.sig') != signature):
        fail('guest_attestation_readback_refused')
    print(json.dumps({'status': 'fresh_ssh_readiness_and_guest_attestation',
                      'vm': args.vm, 'source_sha': args.source_sha,
                      'boot_id': lines[1], 'nonce': nonce,
                      'readiness_sha256': attestation['host_readiness_sha256'],
                      'release_acceptance': False}, sort_keys=True))


def require_current_product_pin_roster(selection):
    if len(selection['source_pins']) != 232:
        fail('exact_product_pin_count_required')


def guest_admission(mode):
    if sys.platform != 'linux' or os.environ.get('AEGIS_AUTO_DISPOSABLE_CI') != 'lima-local-disposable':
        fail('truthful_local_disposable_marker_required')
    if (os.geteuid() == 0) != (mode in ROOT_MODES):
        fail('lane_user_role_refused')
    if Path.cwd().resolve() != ROOT:
        fail('guest_checkout_cwd_refused')
    controller = runpy.run_path(str(ROOT / 'scripts/security/run-installer-auto-native-ci-r10.py'))
    controller['disposable_boundary']()
    git = ['git', '-c', 'safe.directory=' + str(ROOT)]
    current = command([*git, 'rev-parse', 'HEAD'], cwd=ROOT).decode().strip()
    if not HEX40.fullmatch(current) or current != os.environ.get('AEGIS_EXPECTED_SOURCE_SHA'):
        fail('exact_guest_source_commit_required')
    if command([*git, 'status', '--porcelain'], cwd=ROOT):
        fail('clean_guest_source_required')
    record = json.loads((HERE / 'recipe-source-custody-r10.json').read_text())
    if (record.get('schema') != 1 or record.get('dispatch_admitted') is not False
            or record.get('accepted_native_evidence', 'missing') is not None):
        fail('false_null_preadmission_custody_required')
    for name, expected in record['frozen_recipe_sha256'].items():
        path = ROOT / name
        if path.is_symlink() or sha(path.read_bytes()) != expected:
            fail('frozen_recipe_source_changed')
    selection = json.loads((ROOT / 'scripts/security/installer-auto-native-selection-r10.json').read_text())
    if sha((HERE / 'cohort-source-binding-r10.json').read_bytes()) != selection['cohort_receipt_sha256']:
        fail('cohort_receipt_binding_changed')
    require_current_product_pin_roster(selection)
    for name, expected in selection['source_pins'].items():
        path = ROOT / name
        if path.is_symlink() or sha(path.read_bytes()) != expected:
            fail('product_source_pin_changed')
    runpy.run_path(str(HERE / 'validate-cohort-r10.py'))['verify']()


def guest_stage(args):
    if args.mode not in MODES:
        fail('closed_six_stage_mode_required')
    guest_admission(args.mode)
    os.environ['GIT_CONFIG_COUNT'] = '1'
    os.environ['GIT_CONFIG_KEY_0'] = 'safe.directory'
    os.environ['GIT_CONFIG_VALUE_0'] = str(ROOT)
    lane = runpy.run_path(str(LANE))
    lane['main'].__globals__['admit'] = lambda: guest_admission(args.mode)
    original = sys.argv
    sys.argv = [str(LANE), args.mode, '--directory', args.directory]
    if args.build_directory:
        sys.argv += ['--build-directory', args.build_directory]
    try:
        lane['main']()
    finally:
        sys.argv = original


def guest_retain(args):
    guest_admission('native')
    os.environ['GIT_CONFIG_COUNT'] = '1'
    os.environ['GIT_CONFIG_KEY_0'] = 'safe.directory'
    os.environ['GIT_CONFIG_VALUE_0'] = str(ROOT)
    if os.geteuid() != 0:
        fail('root_retainer_required')
    if (not re.fullmatch(r'[0-9]{1,20}', args.run_id)
            or not re.fullmatch(r'[0-9]{1,5}', args.attempt)):
        fail('numeric_run_identity_required')
    prefix = '/tmp/aegis-auto-' + args.run_id + '-' + args.attempt
    stages = (
        ('preflight', 'root-readiness', 60),
        ('supervisors', 'original-causal', 70),
        ('supervisors', 'successor-five', 70),
        ('build-receipts', 'locked-all-feature-explicit-native-build', 3600),
        ('lists', 'actual-compiled-lists49', 100),
        ('provision', 'source-built-installed-payloads', 450),
        ('native', 'exact-root-filesystem39', 900),
    )
    receipt_hashes = {}
    for folder, label, bound in stages:
        stage_dir = Path(prefix + '-' + folder)
        info = stage_dir.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
            fail('private_six_stage_directory_required')
        mode = 'build' if folder == 'build-receipts' else folder
        complete = stage_dir / 'lane-stage-complete.json'
        if json.loads(complete.read_text()) != {
                'status': 'pass_scoped_' + mode, 'release_acceptance': False}:
            fail('six_stage_completion_required')
        receipt = stage_dir / (label + '.receipt.json')
        value = json.loads(receipt.read_text())
        expected = 'expected_original_causal_refusal' if label == 'original-causal' else 'pass'
        if (value.get('status') != expected or value.get('bound_seconds') != bound
                or type(value.get('elapsed_seconds')) not in (int, float)
                or not 0 <= value['elapsed_seconds'] <= bound
                or value.get('release_acceptance') is not False):
            fail('six_stage_bounded_receipt_required')
        receipt_hashes[mode + '/' + label] = sha(receipt.read_bytes())
        receipt_hashes[mode + '/complete'] = sha(complete.read_bytes())
    original = sys.argv
    retainer = HERE / 'retain-success-summary-r10.py'
    sys.argv = [str(retainer), '--run-id', args.run_id, '--attempt', args.attempt,
                '--destination', args.destination]
    try:
        runpy.run_path(str(retainer))['main']()
    finally:
        sys.argv = original
    write_once(Path(args.destination) / 'local-six-stage-candidate.json', {
        'schema': 'aegis_auto_lima_preadmission_candidate_v1',
        'source_sha': os.environ['AEGIS_EXPECTED_SOURCE_SHA'],
        'vm': os.environ['AEGIS_AUTO_LOCAL_VM'],
        'six_stage_receipt_sha256': receipt_hashes,
        'retainer_sha256': sha((Path(args.destination) / 'native39-success.json').read_bytes()),
        'stopped_disk_independent_review': False,
        'release_acceptance': False})


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='command', required=True)
    pre = sub.add_parser('host-preflight')
    for item in ('vm', 'source-sha', 'source-root', 'output'):
        pre.add_argument('--' + item, required=True)
    arm = sub.add_parser('arm-watchdog')
    arm.add_argument('--vm', required=True)
    arm.add_argument('--deadline', required=True, type=int)
    arm.add_argument('--preflight-receipt', required=True)
    arm.add_argument('--output', required=True)
    ready = sub.add_parser('host-readiness')
    for item in ('vm', 'source-sha', 'guest-root', 'preflight-receipt', 'watchdog-receipt', 'output'):
        ready.add_argument('--' + item, required=True)
    stop = sub.add_parser('launchd-stop')
    stop.add_argument('--identity', required=True)
    stop.add_argument('--preflight-sha', required=True)
    stop.add_argument('--label', required=True)
    stop.add_argument('--request-file', required=True)
    stop.add_argument('--deadline', required=True, type=int)
    stop.add_argument('--stopped-receipt', required=True)
    request = sub.add_parser('request-stop')
    request.add_argument('--preflight-receipt', required=True)
    request.add_argument('--watchdog-receipt', required=True)
    final = sub.add_parser('host-stopped')
    for item in ('preflight-receipt', 'watchdog-receipt', 'output'):
        final.add_argument('--' + item, required=True)
    stage = sub.add_parser('guest-stage')
    stage.add_argument('mode', choices=MODES)
    stage.add_argument('--directory', required=True)
    stage.add_argument('--build-directory')
    retain = sub.add_parser('guest-retain')
    retain.add_argument('--run-id', required=True)
    retain.add_argument('--attempt', required=True)
    retain.add_argument('--destination', required=True)
    args = parser.parse_args()
    {'host-preflight': host_preflight, 'arm-watchdog': arm_watchdog,
     'host-readiness': host_readiness,
     'launchd-stop': launchd_stop, 'request-stop': request_stop,
     'host-stopped': host_stopped,
     'guest-stage': guest_stage,
     'guest-retain': guest_retain}[args.command](args)


def refusal_token(error):
    return (str(error) if isinstance(error, RuntimeError)
            and re.fullmatch(r'[a-zA-Z0-9_]{1,80}', str(error)) else type(error).__name__)


def sync_exit_streams():
    """Make the guest transport log durable before SSH returns and the host
    forces Stop. Pipes, terminals and closed descriptors are ignored."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            pass
    for fd in (1, 2):
        try:
            os.fsync(fd)
        except OSError:
            pass


if __name__ == '__main__':
    try:
        main()
    except SystemExit:
        raise
    except BaseException as error:
        traceback.print_exc()
        print('AUTO QA stage refused: ' + refusal_token(error), file=sys.stderr)
        raise SystemExit(1)
    finally:
        sync_exit_streams()
