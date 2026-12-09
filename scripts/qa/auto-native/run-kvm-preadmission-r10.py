#!/usr/bin/env python3
"""Scoped x86_64 KVM preadmission helper on the physical Linux host .134.

The Linux counterpart of run-local-preadmission-r10.py; it cannot admit hosted
CI custody and never changes dispatch admission. Host modes create, inspect,
start and stop one exactly named rootless QEMU/KVM guest under transient
systemd units, arm an independent Stop actor with a deadline of at most two
hours and write a host-signed readiness attestation into the guest. Guest
preparation reuses the hosted driver's sanitized checkout, toolchain, NSS and
apt-timer steps, the marker-profile guest step and an admitted third-boot step.
Guest modes reuse the frozen six-stage lane with false/null custody, then call
the original retainer. Nothing here changes the physical host's network,
firewall, routing or packages; QEMU uses user-mode networking with SSH
forwarded on the dedicated loopback address SSH_ADDRESS only, and its unit may
not reach any other host loopback address.
"""
import argparse
import pwd
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import shutil
import socket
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
HOSTED = HERE / 'run-hosted-guest-r10.py'
MARKER_PROFILE = HERE / 'cloud-init-marker-profile-r21.py'
CUSTODY = HERE / 'recipe-source-custody-r10.json'
CONTROLLER = ROOT / 'scripts/security/run-installer-auto-native-ci-r10.py'
ATTESTATION = Path('/run/aegis-auto-kvm/attestation.json')
BOOT_ID = Path('/proc/sys/kernel/random/boot_id')
BOUNDARY = 'linux-local-kvm'
MODES = ('preflight', 'supervisors', 'build', 'lists', 'provision', 'native')
ROOT_MODES = ('preflight', 'lists', 'provision', 'native')
HEX32 = re.compile(r'[0-9a-f]{32}')
HEX40 = re.compile(r'[0-9a-f]{40}')
HEX64 = re.compile(r'[0-9a-f]{64}')
UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
ATTEMPT = re.compile(r'r[0-9]{1,2}')
# Per-attempt identity, pinned in the controller as well. A later attempt
# needs a fresh VM, a new run-only key and an acknowledged recipe audit.
EXACT_VM = 'aegis-b03-kvm39-20261111-r24'
EXACT_BASE = Path(QA_HOME + '/.aegis-cold-execution/'
                  'linux134-r24-20261111-8cb51ad1-reviewer_a')
EXACT_VM_DIRECTORY = EXACT_BASE / 'vm-r24'
# Canonical noble release-20260926 amd64, the hosted driver's IMAGE_SHA256.
IMAGE_SHA256 = '6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2'
GUEST_ARCH = 'x86_64'
# The guest layout mirrors the Lima guest so the frozen marker, third-boot,
# stage and retainer components run byte-for-byte unchanged.
GUEST_USER = QA_GUEST_USER
GUEST_HOME = QA_GUEST_HOME
GUEST_CHECKOUT = GUEST_HOME + '/aegis'
GUEST_ROOT = '/var/lib/aegis-auto-ci'
# D-09 derives the operator identity per process. In the guest, root stage
# units (systemd-run: uid 0, no SUDO_*), `sudo -u` user stages and the
# `sudo -n env -i` step sessions would each derive their own account and home
# and disagree with the host-signed vm_directory and the guest checkout. Every
# guest Python step therefore receives the host's values explicitly.
QA_IDENTITY = ('AEGIS_QA_GUEST_USER=' + GUEST_USER, 'AEGIS_QA_OPERATOR_HOME=' + QA_HOME)
SMP = 4
MEMORY_MIB = 4096
CARGO_JOBS = 2
DISK_GIB = 30
PORTS = range(47300, 48000)
KEY = EXACT_BASE / 'attest' / 'attestation.key'
PUBLIC_KEY = (b'-----BEGIN PUBLIC KEY-----\n'
              b'MCowBQYDK2VwAyEA0Te7JKGCGZiql/9iQOD5GiOWAVEm++SPjJ9UDEQ18Co=\n'
              b'-----END PUBLIC KEY-----\n')
OPENSSL = '/usr/bin/openssl'
SUDO = '/usr/bin/sudo'
SYSTEMCTL = '/usr/bin/systemctl'
SYSTEMD_RUN = '/usr/bin/systemd-run'
SSH = '/usr/bin/ssh'
SCP = '/usr/bin/scp'
LIBVPX_SHA256 = 'd7f22e7ca80ba6cfbe16e867400e9cb28e7349efd1eb823836ab45c23a8ee0b1'
LIBVPX_VERSION = '1.17.0'
# scripts/qa/sfu-libvpx-native-r1.py configure flags, default pkg-config prefix.
# On x86_64 libvpx's runtime-CPU-detected assembly needs nasm (apt, setup).
LIBVPX_CONFIGURE = ('--prefix=/usr/local', '--libdir=/usr/local/lib',
                    '--disable-examples', '--disable-tools', '--disable-docs',
                    '--disable-unit-tests', '--disable-shared', '--enable-static',
                    '--enable-vp8', '--enable-vp9')
# Third-boot steps admitted for this lane: repo path -> the guest checkout the
# step requires. A step must also be frozen in the reviewed recipe custody.
THIRD_BOOT_STEPS = {'scripts/qa/auto-native/initrd-normal-boot-guest-r44.py': GUEST_CHECKOUT}
THIRD_BOOT_SCHEMA = re.compile(r'aegis_r[0-9]{2}_initrd_normal_boot_guest_v1')
STOP_UNIT = re.compile(r'aegis-kvm-stop-[0-9a-f]{32}\.service')
QEMU_UNIT = re.compile(r'aegis-kvm-qemu-[0-9a-f]{32}\.service')
MAX_WINDOW = 7200
START_MARGIN = 900
QEMU_GRACE = 300
# The Stop actor's 20 GiB floor is the host protection. Preflight adds the
# guest growth budget measured on r23a (about 8 GiB with the build) + 2 GiB.
FLOOR_FREE = 20 << 30
PREFLIGHT_FREE = FLOOR_FREE + (10 << 30)
# The physical host is shared: start only with the guest RAM plus 2 GiB free.
MEMORY_HEADROOM = (MEMORY_MIB << 20) + (2 << 30)
# Guest isolation. slirp maps the guest's 10.0.2.2 to host loopback, so the
# QEMU unit may exchange IP packets only with SSH_ADDRESS (its SSH hostfwd and
# the host ssh client's bound source address); every other loopback address,
# IPv4 and IPv6, is denied by the unit's cgroup filter. slirp's DNS forwarder
# reads the unit's private /etc/resolv.conf (public resolvers), never the
# host stub 127.0.0.53.
SSH_ADDRESS = '127.0.0.2'
GUEST_RESOLV_CONF = b'nameserver 1.1.1.1\nnameserver 9.9.9.9\n'
# Stop actor restart bound. Any actor exit moves its unit out of "active" and
# the QEMU unit, which BindsTo= it, stops at once (fail-closed); the restarted
# actor then writes the signed receipt. StartLimit* ends a crash loop.
ACTOR_RESTART_SECONDS = 5
ACTOR_START_LIMIT_BURST = 5
ACTOR_START_LIMIT_SECONDS = 600
CONFIG_SCHEMA = 'aegis_auto_kvm_vm_config_v1'
PREFLIGHT_SCHEMA = 'aegis_auto_kvm_host_preflight_v1'
WATCHDOG_SCHEMA = 'aegis_auto_kvm_systemd_stop_v1'
START_SCHEMA = 'aegis_auto_kvm_start_v1'
REQUEST_SCHEMA = 'aegis_auto_kvm_stop_request_v1'
STOPPED_SCHEMA = 'aegis_auto_kvm_stopped_disk_v1'
ATTESTATION_SCHEMA = 'aegis_auto_linux_kvm_disposable_v1'
ATTESTATION_FIELDS = frozenset((
    'schema', 'vm', 'source_sha', 'boot_id', 'nonce', 'deadline_epoch',
    'host_readiness_sha256', 'stop_unit', 'qemu_unit', 'qemu_invocation_id',
    'qemu_main_pid', 'qmp_dev', 'qmp_ino', 'host_boot_id', 'guest_arch',
    'image_sha256', 'vm_directory', 'disk_path', 'disk_dev', 'disk_ino',
    'vm_config_sha256', 'ssh_host_key_sha256'))
DISK_KEYS = ('vm_directory', 'vm_config_sha256', 'disk_path', 'disk_dev', 'disk_ino',
             'base_image_path', 'base_image_dev', 'base_image_ino',
             'base_image_ctime_ns', 'base_image_size', 'image_sha256')
RUN = {'create': 'create.json', 'preflight': 'preflight.json', 'watchdog': 'watchdog.json',
       'actor': 'watchdog.actor.py', 'start': 'start.json', 'request': 'stop-request.json',
       'stopped': 'stopped.json', 'refusal': 'stop-request-refusal.json',
       'readiness': 'readiness.json', 'attestation': 'attestation.json',
       'host_stopped': 'host-stopped.json'}
STARTED_MARKER = 'started.json'
THIRD_BOOT_VERIFIED = 'networkless_boot_component_verified'


def fail(reason):
    raise RuntimeError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def file_sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def canonical(record):
    return (json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n').encode()


def command(argv, *, cwd=None, timeout=20, input_bytes=None, env=None):
    return subprocess.run(argv, cwd=cwd, check=True, capture_output=True,
                          input=input_bytes, timeout=timeout, env=env).stdout


def private_directory(path, code):
    path = Path(path)
    try:
        info = path.lstat()
    except OSError:
        fail(code)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077):
        fail(code)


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


def write_bytes_once(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as output:
        output.write(raw)
        output.flush()
        os.fsync(output.fileno())


def read_private(path, limit, code='private_receipt_required'):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        fail(code)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.getuid() or info.st_mode & 0o022
                or info.st_size > limit):
            fail(code)
        raw = stream.read(limit + 1)
    if len(raw) != info.st_size:
        fail(code)
    return raw


def load_json(path, code='private_receipt_required'):
    raw = read_private(path, 1 << 20, code)
    return raw, json.loads(raw)


def require_linux_host():
    if sys.platform != 'linux' or os.geteuid() == 0:
        fail('unprivileged_linux_host_required')


def require_base():
    if EXACT_BASE.is_symlink() or Path(os.path.realpath(EXACT_BASE)) != EXACT_BASE:
        fail('exact_private_base_required')
    if EXACT_BASE == Path('/tmp') or Path('/tmp') in EXACT_BASE.parents:
        fail('exact_private_base_required')
    private_directory(EXACT_BASE, 'exact_private_base_required')


def run_dir(value):
    path = Path(value)
    if (not path.is_absolute() or path.parent != EXACT_BASE
            or not re.fullmatch(r'run-[a-z0-9-]{1,40}', path.name)):
        fail('private_run_directory_required')
    private_directory(path, 'private_run_directory_required')
    return path


_HOSTED = {}


def hosted():
    """The hosted driver's reviewed functions, loaded without running main.
    Host-side preparation only; the Stop actor copy must never need them."""
    if not running_from_checkout():
        fail('hosted_driver_requires_checkout')
    if not _HOSTED:
        _HOSTED.update(runpy.run_path(str(HOSTED), run_name='aegis_kvm_hosted_driver'))
    return _HOSTED


def toolkit():
    admitted, manifest_sha = hosted()['local_qemu_toolkit']()
    return admitted, manifest_sha


def toolkit_env(config):
    return {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C',
            'LD_LIBRARY_PATH': config['lib_dir'], 'QEMU_MODULE_DIR': config['module_dir']}


def vm_paths(vm):
    if vm != EXACT_VM:
        fail('explicit_kvm_vm_name_required')
    directory = EXACT_VM_DIRECTORY
    return {'directory': directory, 'config': directory / 'vm.json',
            'disk': directory / 'disk.qcow2', 'base': directory / 'base.img',
            'vars': directory / 'uefi-vars.fd', 'seed': directory / 'seed.img',
            'qmp': directory / 'qmp.sock', 'client_key': directory / 'client-key',
            'host_key': directory / 'host-key', 'known_hosts': directory / 'known_hosts',
            'serial': directory / 'serial.log', 'user_data': directory / 'user-data',
            'meta_data': directory / 'meta-data', 'resolv': directory / 'resolv.conf',
            'started': directory / STARTED_MARKER}


def qemu_argv(config):
    directory = config['vm_directory']
    return [config['qemu_system'], '-L', config['firmware_dir'], '-nodefaults',
            '-no-user-config', '-monitor', 'none', '-name', config['vm'],
            '-machine', 'q35,accel=kvm', '-cpu', 'host', '-smp', str(SMP),
            '-m', str(MEMORY_MIB), '-display', 'none',
            '-serial', 'file:' + directory + '/serial.log',
            '-qmp', 'unix:' + directory + '/qmp.sock,server=on,wait=off',
            '-drive', 'if=pflash,format=raw,readonly=on,file=' + config['ovmf_code'],
            '-drive', 'if=pflash,format=raw,file=' + directory + '/uefi-vars.fd',
            '-drive', 'file=' + directory + '/disk.qcow2,if=virtio,format=qcow2',
            '-drive', 'file=' + directory + '/seed.img,if=virtio,format=raw,readonly=on',
            '-netdev', 'user,id=n0,hostfwd=tcp:' + SSH_ADDRESS + ':' + str(config['ssh_port'])
            + '-:22',
            '-device', 'virtio-net-pci,netdev=n0']


def load_config(vm):
    paths = vm_paths(vm)
    raw = read_private(paths['config'], 65536, 'exact_kvm_vm_config_required')
    config = json.loads(raw)
    if (type(config) is not dict or raw != canonical(config)
            or config.get('schema') != CONFIG_SCHEMA or config.get('vm') != EXACT_VM
            or config.get('vm_directory') != str(EXACT_VM_DIRECTORY)
            or config.get('image_sha256') != IMAGE_SHA256
            or config.get('guest_user') != GUEST_USER or config.get('guest_home') != GUEST_HOME
            or config.get('guest_arch') != GUEST_ARCH
            or config.get('smp') != SMP or config.get('memory_mib') != MEMORY_MIB
            or type(config.get('ssh_port')) is not int or config['ssh_port'] not in PORTS
            or not HEX64.fullmatch(str(config.get('toolkit_manifest_sha256', '')))
            or not HEX64.fullmatch(str(config.get('ssh_host_key_sha256', '')))
            or config.get('ssh_address') != SSH_ADDRESS
            or config.get('resolv_conf_sha256') != sha(GUEST_RESOLV_CONF)
            or config.get('qemu_argv') != qemu_argv(config)):
        fail('exact_kvm_vm_config_required')
    return config, sha(raw)


def host_disk_identity(config):
    directory = Path(config['vm_directory'])
    disk, base = directory / 'disk.qcow2', directory / 'base.img'
    if any(path.is_symlink() for path in (directory, disk, base, directory / 'vm.json')):
        fail('kvm_disk_identity_refused')
    info, base_info = disk.lstat(), base.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.getuid() or info.st_mode & 0o077
            or not stat.S_ISREG(base_info.st_mode) or base_info.st_nlink != 1
            or base_info.st_uid != os.getuid() or stat.S_IMODE(base_info.st_mode) != 0o400):
        fail('kvm_disk_identity_refused')
    return {'vm_directory': str(directory),
            'vm_config_sha256': sha((directory / 'vm.json').read_bytes()),
            'disk_path': str(disk), 'disk_dev': info.st_dev, 'disk_ino': info.st_ino,
            'base_image_path': str(base), 'base_image_dev': base_info.st_dev,
            'base_image_ino': base_info.st_ino, 'base_image_ctime_ns': base_info.st_ctime_ns,
            'base_image_size': base_info.st_size, 'image_sha256': IMAGE_SHA256}


def same_disk(identity, expected):
    return all(identity.get(key) == expected.get(key) for key in DISK_KEYS)


def proc_cmdline(pid):
    try:
        raw = Path('/proc/' + str(int(pid)) + '/cmdline').read_bytes()
    except (OSError, ValueError):
        return None
    return [part.decode('utf-8', 'surrogateescape') for part in raw.split(b'\0')[:-1]]


def disk_holders(config):
    """PIDs whose command line names this VM's disk (QEMU runs as this user)."""
    marker = 'file=' + config['vm_directory'] + '/disk.qcow2'
    holders = []
    for entry in Path('/proc').iterdir():
        if entry.name.isdigit():
            argv = proc_cmdline(entry.name)
            if argv and any(marker in part for part in argv):
                holders.append(int(entry.name))
    return holders


def image_info(config):
    """qemu-img takes the image lock; it fails while any QEMU holds the disk."""
    result = subprocess.run([config['qemu_img'], 'info', '--output=json',
                             config['vm_directory'] + '/disk.qcow2'],
                            capture_output=True, timeout=30, env=toolkit_env(config))
    if result.returncode:
        return None
    return json.loads(result.stdout)


def qmp(socket_path, name):
    """Bounded QMP client (the hosted driver's protocol), kept in this file
    because the Stop actor runs from a byte copy outside the checkout."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        deadline = time.monotonic() + 5
        channel.settimeout(5)
        channel.connect(str(socket_path))
        stream = channel.makefile('rwb', buffering=0)
        if 'QMP' not in json.loads(stream.readline(8193)):
            fail('qmp_greeting_refused')

        def request(execute, identity):
            stream.write(json.dumps({'execute': execute, 'id': identity}).encode() + b'\n')
            for _ in range(16):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    fail('qmp_reply_deadline')
                channel.settimeout(remaining)
                frame = stream.readline(8193)
                if not frame or len(frame) > 8192 or not frame.endswith(b'\n'):
                    fail('qmp_frame_refused')
                answer = json.loads(frame)
                if 'event' in answer and 'id' not in answer:
                    continue
                if answer.get('id') != identity:
                    fail('qmp_reply_identity_refused')
                if 'error' in answer or 'return' not in answer:
                    fail('qmp_command_refused')
                return answer['return']
            fail('qmp_event_bound')

        request('qmp_capabilities', 'aegis-capabilities')
        return request(name, 'aegis-command')


def qmp_alive(config):
    path = config['vm_directory'] + '/qmp.sock'
    if not os.path.lexists(path):
        return False
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(2)
        try:
            probe.connect(path)
        except OSError:
            return False
    return True


def stopped_state(config):
    info = image_info(config)
    expected_backing = config['vm_directory'] + '/base.img'
    stopped = (info is not None and not disk_holders(config) and not qmp_alive(config))
    shape = (info is not None and info.get('format') == 'qcow2'
             and info.get('virtual-size') == DISK_GIB << 30
             and info.get('backing-filename') == expected_backing
             and info.get('backing-filename-format') == 'qcow2')
    return stopped, shape


def require_stopped(config, code='stopped_disposable_vm_required'):
    stopped, shape = stopped_state(config)
    if not stopped:
        fail(code)
    if not shape:
        fail('kvm_disk_backing_identity_refused')


def systemctl_show(unit):
    raw = command([SYSTEMCTL, 'show', unit, '--property=Id,LoadState,ActiveState,SubState,'
                   'MainPID,InvocationID,UID,Result'], timeout=15).decode()
    return dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)


def unit_active(unit):
    return systemctl_show(unit).get('ActiveState') in (
        'active', 'activating', 'deactivating', 'reloading')


def observe_unit(unit, program):
    """A running transient unit of this user whose main process is `program`."""
    show = {}
    for _ in range(10):
        show = systemctl_show(unit)
        if show.get('ActiveState') == 'active' and show.get('SubState') == 'running':
            break
        time.sleep(0.5)
    pid = int(show.get('MainPID') or 0)
    if (show.get('Id') != unit or show.get('ActiveState') != 'active'
            or show.get('SubState') != 'running' or pid <= 1
            or show.get('UID') != str(os.getuid())
            or proc_cmdline(pid) != list(program)):
        fail('exact_running_unit_required')
    return show, pid


def host_free(config):
    space = os.statvfs(config['vm_directory'])
    return space.f_bavail * space.f_frsize


def host_memory_available():
    for line in Path('/proc/meminfo').read_text().splitlines():
        key, _, value = line.partition(':')
        if key == 'MemAvailable':
            amount, unit = value.split()
            if unit != 'kB':
                break
            return int(amount) * 1024
    fail('host_memory_headroom_required')


def host_boot_id():
    value = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if not UUID.fullmatch(value):
        fail('host_boot_identity_refused')
    return value


def running_from_checkout():
    """False for the Stop actor, a byte copy in the private run directory."""
    return HERE == ROOT / 'scripts' / 'qa' / 'auto-native'


TEMPORARY_ROOTS = ('/tmp', '/var/tmp', '/dev/shm')


def under_temporary_root(path):
    resolved = Path(os.path.realpath(path))
    return any(Path(root) in Path(path).parents
               or Path(os.path.realpath(root)) in resolved.parents
               for root in TEMPORARY_ROOTS)


def key_custody():
    """The run-only key lives under the private base, never in /tmp or Git."""
    if (KEY.is_symlink() or KEY.parent.is_symlink()
            or under_temporary_root(KEY)
            or (running_from_checkout() and ROOT in KEY.parents)
            or Path(os.path.realpath(KEY)) != KEY):
        fail('private_host_signing_key_required')
    try:
        key_info, parent = KEY.lstat(), KEY.parent.lstat()
    except OSError:
        fail('private_host_signing_key_required')
    if (parent.st_mode & 0o077 or parent.st_uid != os.getuid()
            or key_info.st_mode & 0o077 or key_info.st_uid != os.getuid()
            or not stat.S_ISREG(key_info.st_mode) or key_info.st_nlink != 1):
        fail('private_host_signing_key_required')
    public = command([OPENSSL, 'pkey', '-in', str(KEY), '-pubout'],
                     env={'PATH': '/usr/bin:/bin', 'OPENSSL_CONF': '/dev/null'})
    if public != PUBLIC_KEY:
        fail('pinned_host_signing_key_required')


def sign(raw):
    import tempfile
    key_custody()
    with tempfile.TemporaryDirectory(prefix='aegis-kvm-sign-', dir=KEY.parent) as directory:
        source = Path(directory) / 'payload.json'
        signature = Path(directory) / 'payload.sig'
        source.write_bytes(raw)
        command([OPENSSL, 'pkeyutl', '-sign', '-rawin', '-inkey', str(KEY),
                 '-in', str(source), '-out', str(signature)],
                env={'PATH': '/usr/bin:/bin', 'OPENSSL_CONF': '/dev/null'})
        result = signature.read_bytes()
    if len(result) != 64:
        fail('ed25519_signature_shape_refused')
    return result


def verify_host_signature(raw, signature, code):
    import tempfile
    if len(signature) != 64:
        fail(code)
    with tempfile.TemporaryDirectory(prefix='aegis-kvm-verify-') as directory:
        public = Path(directory) / 'attestation.pub'
        payload = Path(directory) / 'payload.json'
        detached = Path(directory) / 'payload.sig'
        public.write_bytes(PUBLIC_KEY)
        payload.write_bytes(raw)
        detached.write_bytes(signature)
        checked = subprocess.run([OPENSSL, 'pkeyutl', '-verify', '-pubin', '-inkey',
            str(public), '-rawin', '-in', str(payload), '-sigfile', str(detached)],
            capture_output=True, timeout=10,
            env={'PATH': '/usr/bin:/bin', 'OPENSSL_CONF': '/dev/null'})
    if checked.returncode != 0:
        fail(code)


def signed_file(path, code):
    path = Path(path)
    signature = path.with_suffix('.sig')
    if path.is_symlink() or signature.is_symlink():
        fail(code)
    raw = read_private(path, 65536, code)
    signed = read_private(signature, 64, code)
    value = json.loads(raw)
    if raw != canonical(value):
        fail(code)
    verify_host_signature(raw, signed, code)
    return raw, value


def write_signed(path, record):
    raw = canonical(record)
    signature = sign(raw)
    write_bytes_once(Path(path).with_suffix('.sig'), signature)
    write_bytes_once(path, raw)
    return raw


def source_identity(source_root, source_sha):
    root = Path(source_root).resolve(strict=True)
    if root != ROOT or not HEX40.fullmatch(source_sha):
        fail('exact_host_source_required')
    if command(['git', 'rev-parse', 'HEAD'], cwd=root).decode().strip() != source_sha:
        fail('exact_host_source_required')
    if command(['git', 'status', '--porcelain'], cwd=root, timeout=60):
        fail('clean_host_source_required')


def free_port():
    for port in PORTS:
        with socket.socket() as probe:
            try:
                probe.bind((SSH_ADDRESS, port))
            except OSError:
                continue
            return port
    fail('free_loopback_port_required')


def host_create(args):
    require_linux_host()
    paths = vm_paths(args.vm)
    require_base()
    out = run_dir(args.run_dir)
    if os.path.lexists(paths['directory']):
        fail('fresh_kvm_vm_directory_required')
    admitted, manifest_sha = toolkit()
    image = Path(args.image)
    info = image.lstat()
    if not stat.S_ISREG(info.st_mode) or file_sha(image) != IMAGE_SHA256:
        fail('pinned_guest_image_required')
    paths['directory'].mkdir(mode=0o700)
    env = {'PATH': str(admitted['iso_maker'].parent) + ':/usr/bin:/bin', 'LANG': 'C',
           'LD_LIBRARY_PATH': str(admitted['lib_dir']),
           'QEMU_MODULE_DIR': str(admitted['module_dir'])}
    with image.open('rb') as source:
        fd = os.open(paths['base'], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as target:
            shutil.copyfileobj(source, target, 1 << 20)
            target.flush()
            os.fsync(target.fileno())
    os.chmod(paths['base'], 0o400)
    if file_sha(paths['base']) != IMAGE_SHA256:
        fail('pinned_guest_image_copy_changed')
    command([str(admitted['qemu_img']), 'create', '-q', '-f', 'qcow2', '-F', 'qcow2',
             '-b', str(paths['base']), str(paths['disk']), str(DISK_GIB) + 'G'],
            timeout=30, env=env)
    os.chmod(paths['disk'], 0o600)
    write_bytes_once(paths['vars'], admitted['ovmf_vars'].read_bytes())
    for name in ('client_key', 'host_key'):
        command(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'aegis-kvm-' + name,
                 '-f', str(paths[name])], timeout=15)
    client_public = Path(str(paths['client_key']) + '.pub').read_text().strip()
    host_public = Path(str(paths['host_key']) + '.pub').read_text().strip()
    host_private = paths['host_key'].read_text().rstrip('\n')
    user_data = ('#cloud-config\nssh_deletekeys: true\nusers:\n'
                 '  - name: ' + GUEST_USER + '\n    homedir: ' + GUEST_HOME + '\n'
                 '    groups: [sudo]\n    sudo: ALL=(ALL) NOPASSWD:ALL\n'
                 '    lock_passwd: true\n    shell: /bin/bash\n'
                 '    ssh_authorized_keys:\n      - ' + client_public + '\n'
                 'ssh_keys:\n  ed25519_private: |\n' +
                 '\n'.join('    ' + line for line in host_private.splitlines()) + '\n'
                 '  ed25519_public: ' + host_public + '\n')
    write_bytes_once(paths['user_data'], user_data.encode())
    write_bytes_once(paths['meta_data'], ('instance-id: ' + EXACT_VM + '\nlocal-hostname: '
                                          'aegis-kvm-guest\n').encode())
    command([str(admitted['cloud_localds']), str(paths['seed']), str(paths['user_data']),
             str(paths['meta_data'])], timeout=30, env=env)
    os.chmod(paths['seed'], 0o400)
    write_bytes_once(paths['resolv'], GUEST_RESOLV_CONF, 0o400)
    port = args.port if args.port is not None else free_port()
    if port not in PORTS:
        fail('free_loopback_port_required')
    write_bytes_once(paths['known_hosts'], ('[' + SSH_ADDRESS + ']:' + str(port) + ' ' +
                                            ' '.join(host_public.split()[:2]) + '\n').encode())
    config = {'schema': CONFIG_SCHEMA, 'vm': EXACT_VM,
              'vm_directory': str(paths['directory']), 'image_sha256': IMAGE_SHA256,
              'guest_arch': GUEST_ARCH, 'guest_user': GUEST_USER, 'guest_home': GUEST_HOME,
              'smp': SMP, 'memory_mib': MEMORY_MIB, 'disk_gib': DISK_GIB, 'ssh_port': port,
              'ssh_address': SSH_ADDRESS, 'resolv_conf_sha256': sha(GUEST_RESOLV_CONF),
              'qemu_system': str(admitted['qemu_system']),
              'qemu_system_sha256': file_sha(admitted['qemu_system']),
              'qemu_img': str(admitted['qemu_img']),
              'firmware_dir': str(admitted['firmware_dir']),
              'ovmf_code': str(admitted['ovmf_code']),
              'ovmf_code_sha256': file_sha(admitted['ovmf_code']),
              'lib_dir': str(admitted['lib_dir']), 'module_dir': str(admitted['module_dir']),
              'toolkit_manifest_sha256': manifest_sha,
              'seed_sha256': file_sha(paths['seed']),
              'user_data_sha256': file_sha(paths['user_data']),
              'ssh_host_public_key': ' '.join(host_public.split()[:2]),
              'ssh_host_key_sha256': sha(' '.join(host_public.split()[:2]).encode()),
              'ssh_client_public_key': ' '.join(client_public.split()[:2]),
              'release_acceptance': False}
    config['qemu_argv'] = qemu_argv(config)
    write_bytes_once(paths['config'], canonical(config))
    record = {'schema': 'aegis_auto_kvm_create_v1', 'vm': EXACT_VM,
              'vm_config_sha256': file_sha(paths['config']), 'ssh_port': port,
              'host_boot_id': host_boot_id(), 'created_epoch': int(time.time()),
              'release_acceptance': False}
    write_once(out / RUN['create'], record)
    print(json.dumps(record, sort_keys=True))


def host_preflight(args):
    require_linux_host()
    if not HEX40.fullmatch(args.source_sha):
        fail('exact_source_required')
    out = run_dir(args.run_dir)
    config, config_sha = load_config(args.vm)
    require_never_started(config)
    require_stopped(config)
    source_identity(args.source_root, args.source_sha)
    _admitted, manifest_sha = toolkit()
    if (manifest_sha != config['toolkit_manifest_sha256']
            or file_sha(config['qemu_system']) != config['qemu_system_sha256']
            or file_sha(config['ovmf_code']) != config['ovmf_code_sha256']):
        fail('admitted_kvm_toolkit_changed')
    require_seed_and_resolver(config)
    identity = host_disk_identity(config)
    if file_sha(identity['base_image_path']) != IMAGE_SHA256:
        fail('pinned_guest_image_required')
    free = host_free(config)
    if free < PREFLIGHT_FREE:
        fail('host_free_space_below_preflight_floor')
    record = {'schema': PREFLIGHT_SCHEMA, 'vm': args.vm, 'source_sha': args.source_sha,
              'guest_arch': GUEST_ARCH, 'helper_sha256': sha(Path(__file__).resolve().read_bytes()),
              'toolkit_manifest_sha256': manifest_sha, 'host_boot_id': host_boot_id(),
              **identity, 'observed_status': 'Stopped', 'free_bytes': free,
              'observed_epoch': int(time.time()), 'release_acceptance': False}
    if record['vm_config_sha256'] != config_sha:
        fail('kvm_vm_config_changed')
    write_once(out / RUN['preflight'], record)
    print(json.dumps(record, sort_keys=True))


def require_never_started(config):
    """A VM is single-use: start-vm leaves an O_EXCL marker before QEMU runs."""
    if os.path.lexists(Path(config['vm_directory']) / STARTED_MARKER):
        fail('single_use_kvm_vm_already_started')


def require_seed_and_resolver(config):
    directory = Path(config['vm_directory'])
    if (file_sha(directory / 'seed.img') != config.get('seed_sha256')
            or read_private(directory / 'resolv.conf', 4096, 'kvm_seed_or_resolver_changed')
            != GUEST_RESOLV_CONF):
        fail('kvm_seed_or_resolver_changed')


TIMESPAN = {'us': 1e-6, 'ms': 1e-3, 's': 1, 'min': 60, 'h': 3600, 'd': 86400, 'w': 604800}


def timespan_seconds(text):
    """Parse systemd's formatted time span (e.g. '2h 5min 3s') to seconds."""
    total = 0.0
    parts = text.split()
    if not parts:
        fail('unit_property_timespan_refused')
    for part in parts:
        match = re.fullmatch(r'([0-9]+(?:\.[0-9]+)?)(us|ms|s|min|h|d|w)', part)
        if match is None:
            fail('unit_property_timespan_refused')
        total += float(match.group(1)) * TIMESPAN[match.group(2)]
    return total


def unit_properties(unit, names):
    raw = command([SYSTEMCTL, 'show', unit, '--property=' + ','.join(names)],
                  timeout=15).decode()
    return dict(line.split('=', 1) for line in raw.splitlines() if '=' in line)


def require_actor_properties(unit, runtime_max):
    """Read back the restart bound actually applied to the Stop actor."""
    show = unit_properties(unit, ('Restart', 'RestartUSec', 'StartLimitBurst',
                                  'StartLimitIntervalUSec', 'RuntimeMaxUSec'))
    try:
        if (show.get('Restart') != 'on-failure'
                or timespan_seconds(show.get('RestartUSec', '')) != ACTOR_RESTART_SECONDS
                or show.get('StartLimitBurst') != str(ACTOR_START_LIMIT_BURST)
                or timespan_seconds(show.get('StartLimitIntervalUSec', ''))
                != ACTOR_START_LIMIT_SECONDS
                or abs(timespan_seconds(show.get('RuntimeMaxUSec', '')) - runtime_max) > 1):
            fail('stop_actor_unit_properties_refused')
    except RuntimeError:
        fail('stop_actor_unit_properties_refused')
    return show


def qemu_unit_properties(config, armed, runtime_max):
    directory = str(config['vm_directory'])
    return ('SupplementaryGroups=kvm', 'KillMode=mixed', 'TimeoutStopSec=60',
            'WorkingDirectory=' + directory,
            'BindsTo=' + armed['stop_unit'], 'After=' + armed['stop_unit'],
            'IPAddressDeny=localhost', 'IPAddressAllow=' + SSH_ADDRESS + '/32',
            'BindReadOnlyPaths=' + directory + '/resolv.conf:/etc/resolv.conf')


def require_qemu_properties(config, armed, runtime_max):
    """Read back the isolation, binding and deadline applied to QEMU."""
    show = unit_properties(armed['qemu_unit'], (
        'RuntimeMaxUSec', 'BindsTo', 'After', 'IPAddressDeny', 'IPAddressAllow',
        'BindReadOnlyPaths', 'SupplementaryGroups'))
    try:
        if (show.get('BindsTo') != armed['stop_unit']
                or armed['stop_unit'] not in show.get('After', '').split()
                or show.get('IPAddressDeny') != '127.0.0.0/8 ::1/128'
                or show.get('IPAddressAllow') != SSH_ADDRESS + '/32'
                or show.get('BindReadOnlyPaths') != (str(config['vm_directory'])
                                                     + '/resolv.conf:/etc/resolv.conf:rbind')
                or show.get('SupplementaryGroups') != 'kvm'
                or abs(timespan_seconds(show.get('RuntimeMaxUSec', '')) - runtime_max) > 1):
            fail('qemu_unit_properties_refused')
    except RuntimeError:
        fail('qemu_unit_properties_refused')
    return show


def actor_program(out, preflight_sha, stop_unit, qemu_unit, deadline):
    return [sys.executable, '-I', '-B', str(out / RUN['actor']), 'kvm-stop',
            '--run-dir', str(out), '--preflight-sha', preflight_sha,
            '--unit', stop_unit, '--qemu-unit', qemu_unit, '--deadline', str(deadline)]


def transient_unit(unit, program, runtime_max, stdout, stderr, properties=(), env=None):
    argv = [SUDO, '-n', '--', SYSTEMD_RUN, '--quiet', '--unit=' + unit,
            '--uid=' + str(os.getuid()), '--gid=' + str(os.getgid()),
            '--property=RuntimeMaxSec=' + str(int(runtime_max)),
            '--property=StandardOutput=append:' + str(stdout),
            '--property=StandardError=append:' + str(stderr),
            *('--property=' + item for item in properties),
            *('--setenv=' + key + '=' + value for key, value in sorted((env or {}).items())),
            '--', *program]
    command(argv, timeout=30)
    return argv


def check_preflight(out, config, *, require_helper=True):
    raw, preflight = load_json(out / RUN['preflight'])
    if (preflight.get('schema') != PREFLIGHT_SCHEMA or preflight.get('vm') != EXACT_VM
            or preflight.get('observed_status') != 'Stopped'
            or not same_disk(host_disk_identity(config), preflight)
            or (require_helper and preflight.get('helper_sha256') !=
                sha(Path(__file__).resolve().read_bytes()))):
        fail('same_stopped_preflight_required')
    return raw, preflight


def arm_watchdog(args):
    require_linux_host()
    out = run_dir(args.run_dir)
    config, _ = load_config(args.vm)
    require_never_started(config)
    require_stopped(config, 'arm_before_vm_start_required')
    now = int(time.time())
    if not now < args.deadline <= now + MAX_WINDOW:
        fail('bounded_host_deadline_required')
    preflight_raw, preflight = check_preflight(out, config)
    require_seed_and_resolver(config)
    stop_unit = 'aegis-kvm-stop-' + os.urandom(16).hex() + '.service'
    qemu_unit = 'aegis-kvm-qemu-' + os.urandom(16).hex() + '.service'
    source = Path(__file__).resolve().read_bytes()
    actor = out / RUN['actor']
    write_bytes_once(actor, source, 0o500)
    program = actor_program(out, sha(preflight_raw), stop_unit, qemu_unit, args.deadline)
    runtime = args.deadline - now + 900
    transient_unit(stop_unit, program, runtime,
                   out / 'watchdog.stdout', out / 'watchdog.stderr',
                   ('Restart=on-failure', 'RestartSec=' + str(ACTOR_RESTART_SECONDS),
                    'StartLimitIntervalSec=' + str(ACTOR_START_LIMIT_SECONDS),
                    'StartLimitBurst=' + str(ACTOR_START_LIMIT_BURST)), toolkit_env(config))
    show, pid = observe_unit(stop_unit, program)
    require_actor_properties(stop_unit, runtime)
    record = {'schema': WATCHDOG_SCHEMA, 'vm': EXACT_VM, 'deadline_epoch': args.deadline,
              'stop_unit': stop_unit, 'qemu_unit': qemu_unit,
              'actor_sha256': sha(source), 'actor_program': program,
              'stop_unit_invocation_id': show.get('InvocationID'), 'stop_unit_main_pid': pid,
              'stop_unit_runtime_max_sec': runtime,
              'preflight_sha256': sha(preflight_raw),
              'armed_epoch': int(time.time()), 'release_acceptance': False}
    write_once(out / RUN['watchdog'], record)
    print(json.dumps(record, sort_keys=True))


def check_watchdog(out, preflight_raw):
    raw, armed = load_json(out / RUN['watchdog'])
    now = int(time.time())
    if (armed.get('schema') != WATCHDOG_SCHEMA or armed.get('vm') != EXACT_VM
            or armed.get('preflight_sha256') != sha(preflight_raw)
            or not STOP_UNIT.fullmatch(str(armed.get('stop_unit')))
            or not QEMU_UNIT.fullmatch(str(armed.get('qemu_unit')))
            or type(armed.get('deadline_epoch')) is not int
            or not now < armed['deadline_epoch'] <= now + MAX_WINDOW
            or armed.get('actor_program') != actor_program(
                out, sha(preflight_raw), armed['stop_unit'], armed['qemu_unit'],
                armed['deadline_epoch'])
            or sha((out / RUN['actor']).read_bytes()) != armed.get('actor_sha256')
            or type(armed.get('stop_unit_runtime_max_sec')) is not int):
        fail('independent_stop_watchdog_required')
    observe_unit(armed['stop_unit'], armed['actor_program'])
    require_actor_properties(armed['stop_unit'], armed['stop_unit_runtime_max_sec'])
    return raw, armed


def launched_identity(out, config, armed, runtime, directory, preflight_raw, watchdog_raw):
    require_qemu_properties(config, armed, runtime)
    qmp_path = directory / 'qmp.sock'
    for _ in range(60):
        if qmp_path.exists():
            break
        time.sleep(0.25)
    show, pid = observe_unit(armed['qemu_unit'], config['qemu_argv'])
    if os.readlink('/proc/' + str(pid) + '/exe') != config['qemu_system']:
        fail('exact_qemu_executable_required')
    qmp_info = qmp_path.lstat()
    if not stat.S_ISSOCK(qmp_info.st_mode) or qmp_info.st_uid != os.getuid():
        fail('host_qmp_boundary_missing')
    status = qmp(qmp_path, 'query-status')
    if status.get('running') is not True:
        fail('kvm_guest_qmp_not_running')
    record = {'schema': START_SCHEMA, 'vm': EXACT_VM, 'qemu_unit': armed['qemu_unit'],
              'invocation_id': show.get('InvocationID'), 'main_pid': pid,
              'qmp_dev': qmp_info.st_dev, 'qmp_ino': qmp_info.st_ino,
              'qemu_argv_sha256': sha(canonical(config['qemu_argv'])),
              'runtime_max_sec': runtime, 'deadline_epoch': armed['deadline_epoch'],
              'started_marker_sha256': file_sha(directory / STARTED_MARKER),
              'preflight_sha256': sha(preflight_raw), 'watchdog_sha256': sha(watchdog_raw),
              'disk_identity': host_disk_identity(config),
              'started_epoch': int(time.time()), 'release_acceptance': False}
    if not HEX32.fullmatch(str(record['invocation_id'])):
        fail('exact_running_unit_required')
    return record


def start_vm(args):
    require_linux_host()
    out = run_dir(args.run_dir)
    config, _ = load_config(args.vm)
    require_never_started(config)
    require_stopped(config)
    preflight_raw, _preflight = check_preflight(out, config)
    watchdog_raw, armed = check_watchdog(out, preflight_raw)
    now = int(time.time())
    if armed['deadline_epoch'] - now < START_MARGIN:
        fail('deadline_margin_before_start_required')
    if host_memory_available() < MEMORY_HEADROOM:
        fail('host_memory_headroom_required')
    if (file_sha(config['qemu_system']) != config['qemu_system_sha256']
            or file_sha(config['ovmf_code']) != config['ovmf_code_sha256']):
        fail('admitted_kvm_toolkit_changed')
    require_seed_and_resolver(config)
    directory = Path(config['vm_directory'])
    runtime = armed['deadline_epoch'] - now + QEMU_GRACE
    # Single use: the marker exists before QEMU can, so no later preflight,
    # watchdog or start can reuse this disk, even if this start fails.
    write_bytes_once(directory / STARTED_MARKER, canonical({
        'schema': 'aegis_auto_kvm_started_marker_v1', 'vm': EXACT_VM,
        'qemu_unit': armed['qemu_unit'], 'preflight_sha256': sha(preflight_raw),
        'watchdog_sha256': sha(watchdog_raw), 'epoch': int(time.time()),
        'release_acceptance': False}))
    transient_unit(armed['qemu_unit'], config['qemu_argv'], runtime,
                   directory / 'qemu.stdout', directory / 'qemu.stderr',
                   qemu_unit_properties(config, armed, runtime),
                   {'LD_LIBRARY_PATH': config['lib_dir'], 'QEMU_MODULE_DIR': config['module_dir']})
    try:
        record = launched_identity(out, config, armed, runtime, directory,
                                   preflight_raw, watchdog_raw)
    except BaseException:
        # Fail closed: a QEMU whose isolation, binding, executable, QMP socket
        # or run state was not proved is stopped before the refusal returns.
        command([SUDO, '-n', '--', SYSTEMCTL, 'stop', armed['qemu_unit']], timeout=150)
        raise
    write_once(out / RUN['start'], record)
    print(json.dumps(record, sort_keys=True))


def qmp_identity(config, start):
    path = Path(config['vm_directory']) / 'qmp.sock'
    try:
        info = path.lstat()
    except OSError:
        return None
    if (stat.S_ISSOCK(info.st_mode) and
            (info.st_dev, info.st_ino) == (start['qmp_dev'], start['qmp_ino'])):
        return path
    return None


def require_running(out, config, preflight_raw, watchdog_raw, armed):
    start_raw, start = load_json(out / RUN['start'])
    if (start.get('schema') != START_SCHEMA or start.get('vm') != EXACT_VM
            or start.get('qemu_unit') != armed['qemu_unit']
            or start.get('preflight_sha256') != sha(preflight_raw)
            or start.get('watchdog_sha256') != sha(watchdog_raw)
            or start.get('deadline_epoch') != armed['deadline_epoch']):
        fail('exact_start_receipt_required')
    show, pid = observe_unit(armed['qemu_unit'], config['qemu_argv'])
    if show.get('InvocationID') != start['invocation_id'] or pid != start['main_pid']:
        fail('kvm_guest_restarted_or_replaced')
    require_qemu_properties(config, armed, start['runtime_max_sec'])
    path = qmp_identity(config, start)
    if path is None:
        fail('host_qmp_identity_changed')
    status = qmp(path, 'query-status')
    if status.get('running') is not True:
        fail('kvm_guest_qmp_not_running')
    if not same_disk(host_disk_identity(config), start['disk_identity']):
        fail('kvm_disk_identity_changed')
    return start_raw, start


def host_state(args):
    """Common running-guest checks for every host step after start-vm."""
    require_linux_host()
    out = run_dir(args.run_dir)
    config, config_sha = load_config(args.vm)
    preflight_raw, preflight = check_preflight(out, config)
    watchdog_raw, armed = check_watchdog(out, preflight_raw)
    start_raw, start = require_running(out, config, preflight_raw, watchdog_raw, armed)
    return {'out': out, 'config': config, 'config_sha': config_sha,
            'preflight_raw': preflight_raw, 'preflight': preflight,
            'watchdog_raw': watchdog_raw, 'armed': armed,
            'start_raw': start_raw, 'start': start}


def ssh_argv(config):
    directory = config['vm_directory']
    return [SSH, '-i', directory + '/client-key', '-p', str(config['ssh_port']),
            '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + directory + '/known_hosts',
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=10',
            '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'LogLevel=ERROR',
            # The QEMU unit exchanges packets only with SSH_ADDRESS.
            '-o', 'BindAddress=' + SSH_ADDRESS, GUEST_USER + '@' + SSH_ADDRESS]


def ssh_run(config, remote, *, input_bytes=None, timeout=25):
    try:
        return subprocess.run(ssh_argv(config) + [remote], input=input_bytes,
                              capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        return subprocess.CompletedProcess(error.cmd, 124, error.stdout or b'',
                                           error.stderr or b'')


def fresh_ssh(config, remote, *, input_bytes=None, timeout=25):
    result = ssh_run(config, remote, input_bytes=input_bytes, timeout=timeout)
    if result.returncode:
        fail('fresh_ssh_command_failed')
    return result.stdout


def push(config, local, remote, timeout=900):
    if not re.fullmatch(re.escape(GUEST_HOME) + r'/[A-Za-z0-9._-]{1,80}', remote):
        fail('guest_transfer_path_refused')
    digest = file_sha(local)
    directory = config['vm_directory']
    command([SCP, '-q', '-i', directory + '/client-key', '-P', str(config['ssh_port']),
             '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
             '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + directory + '/known_hosts',
             '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=10',
             '-o', 'BindAddress=' + SSH_ADDRESS,
             str(local), GUEST_USER + '@' + SSH_ADDRESS + ':' + remote], timeout=timeout)
    observed = fresh_ssh(config, 'sha256sum ' + shlex.quote(remote), timeout=120).split()
    if not observed or observed[0].decode() != digest:
        fail('guest_transfer_digest_refused')
    return digest


def finish_guest_attestation_permissions(config):
    return fresh_ssh(config, "sudo -n sh -c 'chown 0:0 "
        "/run/aegis-auto-kvm/attestation.json /run/aegis-auto-kvm/attestation.sig "
        "&& chmod 0644 /run/aegis-auto-kvm/attestation.json "
        "/run/aegis-auto-kvm/attestation.sig'", timeout=60)


def attestation_record(*, source_sha, boot_id, nonce, deadline, readiness_sha, armed,
                       start, config, identity):
    return {'schema': ATTESTATION_SCHEMA, 'vm': EXACT_VM, 'source_sha': source_sha,
            'boot_id': boot_id, 'nonce': nonce, 'deadline_epoch': deadline,
            'host_readiness_sha256': readiness_sha, 'stop_unit': armed['stop_unit'],
            'qemu_unit': armed['qemu_unit'], 'qemu_invocation_id': start['invocation_id'],
            'qemu_main_pid': start['main_pid'], 'qmp_dev': start['qmp_dev'],
            'qmp_ino': start['qmp_ino'], 'host_boot_id': host_boot_id(),
            'guest_arch': GUEST_ARCH, 'image_sha256': IMAGE_SHA256,
            'vm_directory': identity['vm_directory'], 'disk_path': identity['disk_path'],
            'disk_dev': identity['disk_dev'], 'disk_ino': identity['disk_ino'],
            'vm_config_sha256': identity['vm_config_sha256'],
            'ssh_host_key_sha256': config['ssh_host_key_sha256']}


def latest_record(out, prefix):
    """The receipt with the highest numeric attempt (r10 after r9), or None."""
    found = []
    for path in out.glob(prefix + '.r*.json'):
        match = re.fullmatch(re.escape(prefix) + r'\.r([0-9]{1,2})\.json', path.name)
        if match:
            found.append((int(match.group(1)), path))
    if not found:
        return None
    return load_json(max(found)[1])


def third_boot_state(out, boot_id):
    """The verified third boot is mandatory: the latest prepare is pending, the
    latest attest verified exactly that preparation, and readiness runs in the
    attested boot."""
    prepared, attested = latest_record(out, 'third.prepare'), latest_record(out, 'third.attest')
    if prepared is None or attested is None:
        fail('verified_third_boot_required')
    prepare_raw, prepare = prepared
    attest_raw, attest = attested
    receipt = attest.get('receipt') or {}
    preparation = prepare.get('receipt') or {}
    if (prepare.get('exit') != 0 or attest.get('exit') != 0
            or preparation.get('status') != 'networkless_initrd_reboot_pending'
            or receipt.get('status') != THIRD_BOOT_VERIFIED
            or prepare.get('step') not in THIRD_BOOT_STEPS
            or attest.get('step') != prepare.get('step')
            or (attest.get('args') or {}).get('prepared') != preparation
            or (receipt.get('identity') or {}).get('boot_id') != boot_id):
        fail('verified_third_boot_required')
    return {'phase': 'attest', 'status': THIRD_BOOT_VERIFIED, 'step': attest['step'],
            'boot_id': boot_id, 'prepare_receipt_sha256': sha(prepare_raw),
            'receipt_sha256': sha(attest_raw)}


def host_readiness(args):
    state = host_state(args)
    out, config, armed, start = state['out'], state['config'], state['armed'], state['start']
    if not HEX40.fullmatch(args.source_sha) or state['preflight'].get('source_sha') != args.source_sha:
        fail('same_stopped_vm_preflight_required')
    now = int(time.time())
    if not now + 300 < armed['deadline_epoch'] <= now + MAX_WINDOW:
        fail('independent_stop_watchdog_required')
    if args.guest_root != GUEST_CHECKOUT:
        fail('explicit_guest_checkout_required')
    probe = ("set -eu; uname -m; cat /proc/sys/kernel/random/boot_id; "
             "cd " + GUEST_CHECKOUT + "; git rev-parse HEAD; "
             "test -z \"$(git status --porcelain)\"; echo clean")
    lines = fresh_ssh(config, probe).decode().splitlines()
    if (len(lines) != 4 or lines[0] != GUEST_ARCH or not UUID.fullmatch(lines[1])
            or lines[2] != args.source_sha or lines[3] != 'clean'):
        fail('fresh_ssh_guest_identity_refused')
    third_boot = third_boot_state(out, lines[1])
    require_seed_and_resolver(config)
    identity = host_disk_identity(config)
    readiness = {'schema': 'aegis_auto_kvm_fresh_ssh_v1', 'vm': EXACT_VM,
                 'source_sha': args.source_sha, 'boot_id': lines[1], 'guest_arch': GUEST_ARCH,
                 'image_sha256': IMAGE_SHA256, 'ssh_host_key_sha256': config['ssh_host_key_sha256'],
                 'disk_identity': identity, 'stopped_preflight_sha256': sha(state['preflight_raw']),
                 'watchdog_receipt_sha256': sha(state['watchdog_raw']),
                 'start_receipt_sha256': sha(state['start_raw']),
                 'third_boot': third_boot,
                 'observed_epoch': int(time.time()), 'release_acceptance': False}
    write_once(out / RUN['readiness'], readiness)
    nonce = os.urandom(16).hex()
    attestation = attestation_record(
        source_sha=args.source_sha, boot_id=lines[1], nonce=nonce,
        deadline=armed['deadline_epoch'],
        readiness_sha=sha((out / RUN['readiness']).read_bytes()),
        armed=armed, start=start, config=config, identity=identity)
    if set(attestation) != ATTESTATION_FIELDS:
        fail('attestation_shape_refused')
    payload = write_signed(out / RUN['attestation'], attestation)
    signature = (out / RUN['attestation']).with_suffix('.sig').read_bytes()
    fresh_ssh(config, 'sudo -n install -d -o root -g root -m 0755 /run/aegis-auto-kvm')
    fresh_ssh(config, 'sudo -n tee /run/aegis-auto-kvm/attestation.json >/dev/null',
              input_bytes=payload)
    fresh_ssh(config, 'sudo -n tee /run/aegis-auto-kvm/attestation.sig >/dev/null',
              input_bytes=signature)
    finish_guest_attestation_permissions(config)
    if (fresh_ssh(config, 'cat /run/aegis-auto-kvm/attestation.json') != payload
            or fresh_ssh(config, 'cat /run/aegis-auto-kvm/attestation.sig') != signature):
        fail('guest_attestation_readback_refused')
    print(json.dumps({'status': 'fresh_ssh_readiness_and_guest_attestation', 'vm': EXACT_VM,
                      'source_sha': args.source_sha, 'boot_id': lines[1], 'nonce': nonce,
                      'readiness_sha256': attestation['host_readiness_sha256'],
                      'release_acceptance': False}, sort_keys=True))


def stop_vm(config, qemu_unit, start):
    """ACPI power-down, then QMP quit, then a systemd stop/kill of the unit."""
    if not unit_active(qemu_unit):
        return 'already_stopped'
    steps = []
    path = qmp_identity(config, start) if start is not None else None
    if path is not None:
        steps += [('acpi_powerdown', lambda: qmp(path, 'system_powerdown'), 120),
                  ('qmp_quit', lambda: qmp(path, 'quit'), 20)]
    steps += [('systemctl_stop', lambda: command([SUDO, '-n', '--', SYSTEMCTL, 'stop',
                                                  qemu_unit], timeout=150), 30),
              ('systemctl_kill', lambda: command([SUDO, '-n', '--', SYSTEMCTL, 'kill',
                                                  '--signal=SIGKILL', qemu_unit], timeout=30), 30)]
    for method, action, seconds in steps:
        try:
            action()
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            pass
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            if not unit_active(qemu_unit):
                return method
            time.sleep(1)
    if unit_active(qemu_unit):
        fail('kvm_guest_stop_refused')
    return 'systemctl_kill'


def read_request(request, args, preflight_raw, config):
    signature = request.with_suffix('.sig')
    present, signed = request.exists(), signature.exists()
    if not (present and signed):
        return None, ('partial_stop_request' if present or signed else None)
    if (request.is_symlink() or signature.is_symlink() or request.stat().st_size > 4096
            or signature.stat().st_size != 64):
        fail('bounded_signed_stop_request_required')
    raw = request.read_bytes()
    value = json.loads(raw)
    if raw != canonical(value):
        fail('canonical_signed_stop_request_required')
    verify_host_signature(raw, signature.read_bytes(), 'signed_host_stop_request_required')
    if (value.get('schema') != REQUEST_SCHEMA or value.get('vm') != EXACT_VM
            or value.get('stop_unit') != args.unit or value.get('qemu_unit') != args.qemu_unit
            or value.get('preflight_sha256') != sha(preflight_raw)
            or value.get('disk_identity') != host_disk_identity(config)
            or value.get('deadline_epoch') != args.deadline):
        fail('exact_signed_stop_request_required')
    return sha(raw), None


def kvm_stop(args):
    # systemd owns and restarts this actor on failure; success is terminal.
    if sys.platform != 'linux':
        fail('linux_kvm_stop_required')
    out = Path(args.run_dir)
    preflight_raw = (out / RUN['preflight']).read_bytes()
    identity = json.loads(preflight_raw)
    if identity.get('schema') != PREFLIGHT_SCHEMA or identity.get('vm') != EXACT_VM:
        fail('pinned_stop_identity_required')
    if sha(Path(__file__).resolve().read_bytes()) != identity.get('helper_sha256'):
        fail('detached_stop_actor_source_changed')
    if sha(preflight_raw) != args.preflight_sha:
        fail('stop_preflight_sha_changed')
    if not STOP_UNIT.fullmatch(args.unit) or not QEMU_UNIT.fullmatch(args.qemu_unit):
        fail('exact_kvm_units_required')
    if not identity['observed_epoch'] < args.deadline <= int(time.time()) + MAX_WINDOW:
        fail('bounded_host_deadline_required')
    config, config_sha = load_config(EXACT_VM)
    if config_sha != identity.get('vm_config_sha256'):
        fail('kvm_vm_config_changed')
    stopped_path = out / RUN['stopped']
    if stopped_path.exists() or stopped_path.is_symlink():
        # A restart after a completed stop only re-verifies the signed receipt.
        _raw, value = signed_file(stopped_path, 'signed_host_stop_receipt_required')
        if value.get('schema') != STOPPED_SCHEMA or value.get('deadline_epoch') != args.deadline:
            fail('signed_host_stop_receipt_required')
        return
    request = out / RUN['request']
    trigger, request_sha, request_refusal, poisoned = 'deadline', None, None, False
    while time.time() < args.deadline:
        if not poisoned:
            try:
                request_sha, partial = read_request(request, args, preflight_raw, config)
                if request_sha is not None:
                    trigger, request_refusal = 'signed_request', None
                    break
                request_refusal = partial or request_refusal
            except Exception:
                # A malformed request must not prevent the deadline Stop.
                request_refusal, poisoned = 'invalid_signed_stop_request', True
        try:
            if host_free(config) < FLOOR_FREE:
                trigger = 'host_floor'
                break
        except OSError:
            trigger = 'host_floor'
            break
        # After start-vm, a QEMU unit that is no longer active (guest power-off,
        # BindsTo after an actor exit, RuntimeMaxSec) ends the watch at once.
        if (out / RUN['start']).exists() and not unit_active(args.qemu_unit):
            trigger = 'qemu_inactive'
            break
        time.sleep(min(10, max(0.1, args.deadline - time.time())))
    start = None
    try:
        _start_raw, start = load_json(out / RUN['start'])
        if start.get('qemu_unit') != args.qemu_unit:
            start = None
    except (RuntimeError, OSError, ValueError):
        start = None
    method = stop_vm(config, args.qemu_unit, start)
    stopped, shape = stopped_state(config)
    disk = host_disk_identity(config)
    if not stopped or not shape or not same_disk(disk, identity):
        fail('actual_stopped_same_disk_required')
    if request_refusal is not None and not (out / RUN['refusal']).exists():
        try:
            write_once(out / RUN['refusal'], {
                'schema': 'aegis_auto_kvm_stop_request_refusal_v1', 'vm': EXACT_VM,
                'stop_unit': args.unit, 'reason': request_refusal,
                'deadline_epoch': args.deadline, 'actual_stopped': True,
                'release_acceptance': False})
        except Exception:
            pass  # Preserve the actual Stopped receipt even if diagnostic I/O fails.
    result = systemctl_show(args.qemu_unit)
    receipt = {'schema': STOPPED_SCHEMA, 'vm': EXACT_VM, 'status': 'Stopped',
               'deadline_epoch': args.deadline, 'observed_epoch': int(time.time()),
               'preflight_sha256': sha(preflight_raw), 'trigger': trigger,
               'stop_request_sha256': request_sha, 'stop_method': method,
               'stop_unit': args.unit, 'qemu_unit': args.qemu_unit,
               'qemu_unit_active_state': result.get('ActiveState'),
               'qemu_unit_result': result.get('Result'),
               'disk_identity': disk, 'release_acceptance': False}
    write_signed(stopped_path, receipt)


def request_stop(args):
    require_linux_host()
    out = run_dir(args.run_dir)
    config, _ = load_config(args.vm)
    preflight_raw, _preflight = check_preflight(out, config, require_helper=False)
    _watchdog_raw, armed = check_watchdog(out, preflight_raw)
    identity = host_disk_identity(config)
    value = {'schema': REQUEST_SCHEMA, 'vm': EXACT_VM, 'stop_unit': armed['stop_unit'],
             'qemu_unit': armed['qemu_unit'], 'preflight_sha256': sha(preflight_raw),
             'disk_identity': identity, 'deadline_epoch': armed['deadline_epoch'],
             'nonce': os.urandom(16).hex(), 'requested_epoch': int(time.time()),
             'release_acceptance': False}
    raw = write_signed(out / RUN['request'], value)
    print(json.dumps({'status': 'signed_stop_requested', 'vm': EXACT_VM,
                      'stop_unit': armed['stop_unit'], 'request_sha256': sha(raw),
                      'release_acceptance': False}, sort_keys=True))


def host_stopped(args):
    require_linux_host()
    out = run_dir(args.run_dir)
    config, _ = load_config(args.vm)
    preflight_raw, preflight = check_preflight(out, config, require_helper=False)
    _armed_raw, armed = load_json(out / RUN['watchdog'])
    if armed.get('schema') != WATCHDOG_SCHEMA or armed.get('vm') != EXACT_VM:
        fail('exact_stop_actor_receipt_required')
    raw, stopped = signed_file(out / RUN['stopped'], 'signed_host_stop_receipt_required')
    require_stopped(config, 'actual_stopped_same_disk_required')
    identity = host_disk_identity(config)
    if (unit_active(armed['qemu_unit'])
            or stopped.get('schema') != STOPPED_SCHEMA or stopped.get('vm') != EXACT_VM
            or stopped.get('status') != 'Stopped'
            or stopped.get('deadline_epoch') != armed['deadline_epoch']
            or stopped.get('preflight_sha256') != sha(preflight_raw)
            or stopped.get('stop_unit') != armed['stop_unit']
            or stopped.get('qemu_unit') != armed['qemu_unit']
            or stopped.get('trigger') not in ('deadline', 'signed_request', 'host_floor',
                                              'qemu_inactive')
            or stopped.get('disk_identity') != identity
            or not same_disk(identity, preflight)
            or stopped.get('release_acceptance') is not False):
        fail('actual_stopped_same_disk_required')
    if stopped['trigger'] == 'signed_request':
        request_raw, _request = signed_file(out / RUN['request'], 'signed_stop_request_binding_changed')
        if stopped.get('stop_request_sha256') != sha(request_raw):
            fail('signed_stop_request_binding_changed')
    elif stopped.get('stop_request_sha256') is not None:
        fail('deadline_stop_request_binding_refused')
    result = {'schema': 'aegis_auto_kvm_host_stopped_review_v1', 'vm': EXACT_VM,
              'source_sha': preflight['source_sha'], 'stopped_receipt_sha256': sha(raw),
              'stopped_signature_sha256': sha((out / RUN['stopped']).with_suffix('.sig').read_bytes()),
              'trigger': stopped['trigger'], 'stop_method': stopped.get('stop_method'),
              'disk_identity': identity, 'status': 'Stopped', 'release_acceptance': False}
    write_once(out / RUN['host_stopped'], result)
    print(json.dumps(result, sort_keys=True))


# ---- Guest preparation over fresh SSH (host side) -------------------------

def receipt_name(out, label, attempt):
    if not ATTEMPT.fullmatch(attempt):
        fail('attempt_name_required')
    return out / (label + '.' + attempt)


def retain(base, stdout, stderr, record):
    write_bytes_once(Path(str(base) + '.stdout'), stdout)
    write_bytes_once(Path(str(base) + '.stderr'), stderr)
    write_once(Path(str(base) + '.json'), record)


def rebind_verifier(text):
    """The hosted sparse-checkout verifier with the Lima-equivalent guest home."""
    if text.count('/home/ubuntu/') != 2:
        fail('hosted_source_verifier_shape_changed')
    rebound = text.replace('/home/ubuntu/', GUEST_HOME + '/')
    if '/home/ubuntu' in rebound:
        fail('hosted_source_verifier_shape_changed')
    return rebound


def source_script(head, archive_sha, manifest_sha, verifier_sha):
    return f'''#!/bin/bash
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin PYTHONDONTWRITEBYTECODE=1
G={GUEST_ROOT}
H={GUEST_HOME}
test ! -e $G && test ! -L $G
mkdir -m 0700 $G
echo "{archive_sha}  $H/checkout.tar" | sha256sum -c - >/dev/null
echo "{manifest_sha}  $H/source-manifest.json" | sha256sum -c - >/dev/null
echo "{verifier_sha}  $H/source-verify.py" | sha256sum -c - >/dev/null
test ! -e {GUEST_CHECKOUT} && test ! -L {GUEST_CHECKOUT}
mkdir -m 0755 {GUEST_CHECKOUT}
tar --no-same-owner -C {GUEST_CHECKOUT} -xf $H/checkout.tar
chown -R {GUEST_USER}:{GUEST_USER} {GUEST_CHECKOUT}
cd {GUEST_CHECKOUT}
sudo -u {GUEST_USER} /usr/bin/python3 -I $H/source-verify.py $H/source-manifest.json {manifest_sha} {head} > $G/profile-source-custody.json
test "$(sudo -u {GUEST_USER} git rev-parse HEAD)" = {head}
test -z "$(sudo -u {GUEST_USER} git status --porcelain)"
cat $G/profile-source-custody.json
'''


def guest_source(args):
    state = host_state(args)
    out, config = state['out'], state['config']
    head = state['preflight']['source_sha']
    work = receipt_name(out, 'source', args.attempt)
    work.mkdir(mode=0o700)
    functions = hosted()
    archive, archive_sha, manifest, manifest_sha = functions['source_checkout'](work)
    if json.loads(manifest.read_bytes()).get('head') != head:
        fail('exact_host_source_required')
    verifier = work / 'source-verify.py'
    write_bytes_once(verifier, rebind_verifier(functions['source_verifier']()).encode())
    for local, remote in ((archive, '/checkout.tar'), (manifest, '/source-manifest.json'),
                          (verifier, '/source-verify.py')):
        push(config, local, GUEST_HOME + remote)
    script = source_script(head, archive_sha, manifest_sha, file_sha(verifier))
    write_bytes_once(work / 'bootstrap.sh', script.encode())
    result = ssh_run(config, 'sudo -n bash -s', input_bytes=script.encode(), timeout=600)
    record = {'schema': 'aegis_auto_kvm_guest_source_v1', 'head': head,
              'checkout_tar_sha256': archive_sha, 'manifest_sha256': manifest_sha,
              'verifier_sha256': file_sha(verifier), 'bootstrap_sha256': sha(script.encode()),
              'exit': result.returncode, 'release_acceptance': False}
    retain(work / 'bootstrap', result.stdout, result.stderr, record)
    if result.returncode:
        fail('guest_source_bootstrap_failed')
    print(json.dumps(record, sort_keys=True))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def guest_step_command(marker, phase, values):
    """The frozen marker profile's `sudo -n /usr/bin/env -i ... python3` step
    command with QA_IDENTITY added to its otherwise cleared environment."""
    parts = shlex.split(marker.remote_command(phase, values))
    if parts[:4] != ['sudo', '-n', '/usr/bin/env', '-i'] or parts.count('/usr/bin/python3') != 1:
        fail('marker_remote_command_shape_refused')
    at = parts.index('/usr/bin/python3')
    return ' '.join(shlex.quote(part) for part in parts[:at] + list(QA_IDENTITY) + parts[at:])


def step_session(config, out, label, attempt, phase, values, step, timeout, marker,
                 step_path=None):
    base = receipt_name(out, label, attempt)
    started = time.time()
    result = ssh_run(config, guest_step_command(marker, phase, values), input_bytes=step,
                     timeout=timeout)
    first = result.stdout.split(b'\n')[0] if result.stdout else b''
    try:
        receipt = json.loads(first)
    except ValueError:
        receipt = None
    record = {'phase': phase, 'exit': result.returncode, 'seconds': round(time.time() - started, 1),
              'step': step_path, 'step_sha256': sha(step), 'args': values, 'receipt': receipt,
              'stdout_sha256': sha(result.stdout), 'stderr_sha256': sha(result.stderr)}
    retain(base, result.stdout, result.stderr, record)
    return result.returncode, receipt


def latest(out, prefix):
    found = latest_record(out, prefix)
    if found is None:
        fail('missing_receipt_' + prefix.replace('.', '_').replace('-', '_'))
    return found[1]


def wait_boot(state, label, attempt, before):
    """A changed boot ID inside the same QEMU invocation (in-place reboot)."""
    config, out = state['config'], state['out']
    log = []
    until = time.monotonic() + 600
    while time.monotonic() < until:
        observed = None
        result = ssh_run(config, 'cat /proc/sys/kernel/random/boot_id', timeout=20)
        if result.returncode == 0:
            observed = result.stdout.decode().strip()
            if not UUID.fullmatch(observed):
                fail('boot_id_shape_refused')
        log.append({'t': int(time.time()), 'exit': result.returncode, 'boot_id': observed})
        if observed and observed != before:
            require_running(out, config, state['preflight_raw'], state['watchdog_raw'],
                            state['armed'])
            write_once(Path(str(receipt_name(out, label, attempt)) + '.json'),
                       {'before': before, 'after': observed, 'log': log,
                        'same_qemu_invocation': True})
            print(json.dumps({'before': before, 'after': observed}))
            return observed
        time.sleep(5)
    write_once(Path(str(receipt_name(out, label, attempt)) + '.json'),
               {'before': before, 'after': None, 'log': log})
    fail('no_changed_boot')


def marker_expected(marker):
    return {name: file_sha(ROOT / name) for name in marker.BOUND_FILES}


def guest_marker(args):
    state = host_state(args)
    out, config = state['out'], state['config']
    marker = load_module('aegis_kvm_marker_profile', MARKER_PROFILE)
    step = marker.GUEST_STEP.read_bytes()
    if args.phase == 'phase-a':
        values = {'checkout': GUEST_CHECKOUT, 'expected_files': marker_expected(marker)}
        code, receipt = step_session(config, out, 'marker.phase-a', args.attempt, 'phase-a',
                                     values, step, 1100, marker)
        if (code != 0 or not receipt or receipt.get('status') != 'marker_created_reboot_pending'
                or config['ssh_host_public_key'] not in
                receipt['identity']['host_public_keys'].values()):
            fail('marker_phase_a_refused')
    elif args.phase == 'phase-b':
        first = latest(out, 'marker.phase-a')['receipt']
        values = {'before_boot_id': first['identity']['boot_id'],
                  'marker_ino': first['marker']['ino'],
                  'marker_ctime_ns': first['marker']['ctime_ns']}
        code, receipt = step_session(config, out, 'marker.phase-b', args.attempt, 'phase-b',
                                     values, step, 45, marker)
        if code not in (0, 255) or not receipt or receipt.get('status') != 'reboot_requested':
            fail('marker_phase_b_refused')
    elif args.phase == 'wait-boot':
        first = latest(out, 'marker.phase-a')['receipt']
        wait_boot(state, 'marker.reboot', args.attempt, first['identity']['boot_id'])
        return
    else:
        first = latest(out, 'marker.phase-a')['receipt']
        values = {'checkout': GUEST_CHECKOUT, 'expected_files': marker_expected(marker),
                  'before_boot_id': first['identity']['boot_id'],
                  'marker_ino': first['marker']['ino']}
        code, receipt = step_session(config, out, 'marker.attest', args.attempt, 'attest',
                                     values, step, 300, marker)
        if code != 0 or not receipt or receipt.get('status') != 'attested_disabled_by_marker':
            fail('marker_attest_refused')
        marker.check_attestation({'before_boot_id': first['identity']['boot_id'],
                                  'marker': first['marker'], 'profile': first['profile'],
                                  **first['identity']}, receipt)
    print(json.dumps({'phase': args.phase, 'exit': code, 'status': receipt.get('status')}))


def admitted_third_boot_step(path):
    """Exact, committed, independently frozen third-boot step and its FILES."""
    if path not in THIRD_BOOT_STEPS or THIRD_BOOT_STEPS[path] != GUEST_CHECKOUT:
        fail('admitted_third_boot_step_required')
    raw = (ROOT / path).read_bytes()
    custody = json.loads(CUSTODY.read_text())
    if custody.get('frozen_recipe_sha256', {}).get(path) != sha(raw):
        fail('reviewed_third_boot_step_required')
    if command(['git', 'show', 'HEAD:' + path], cwd=ROOT, timeout=15) != raw:
        fail('third_boot_step_differs_from_commit')
    tree = ast.parse(raw)
    files = next((ast.literal_eval(node.value) for node in tree.body
                  if isinstance(node, ast.Assign) and any(
                      isinstance(target, ast.Name) and target.id == 'FILES'
                      for target in node.targets)), None)
    if type(files) is not tuple or not files:
        fail('admitted_third_boot_step_required')
    return raw, {name: file_sha(ROOT / name) for name in files}


def third_receipt_ok(receipt, phase, step_sha):
    return (type(receipt) is dict and THIRD_BOOT_SCHEMA.fullmatch(str(receipt.get('schema')))
            and receipt.get('phase') == phase and receipt.get('step_sha256') == step_sha
            and all(receipt.get(key) is False for key in (
                'release_acceptance', 'installed_auto_acceptance', 'native39_acceptance')))


def guest_third_boot(args):
    state = host_state(args)
    out, config = state['out'], state['config']
    marker = load_module('aegis_kvm_marker_profile', MARKER_PROFILE)
    step, files = admitted_third_boot_step(args.step)
    step_sha = sha(step)
    values = {'checkout': GUEST_CHECKOUT, 'source_sha': state['preflight']['source_sha'],
              'files': files}
    if args.phase == 'wait-boot':
        prepared = latest(out, 'third.prepare')['receipt']
        wait_boot(state, 'third.wait', args.attempt, prepared['identity']['boot_id'])
        return
    if args.phase == 'prepare':
        attest = latest(out, 'marker.attest')['receipt']
        values['marker_identity'] = attest['identity']
        want, codes, timeout = 'networkless_initrd_reboot_pending', (0,), 650
    else:
        values['prepared'] = latest(out, 'third.prepare')['receipt']
        want = ('normal_reboot_requested' if args.phase == 'reboot'
                else 'networkless_boot_component_verified')
        codes = (0, 255) if args.phase == 'reboot' else (0,)
        timeout = 180
    code, receipt = step_session(config, out, 'third.' + args.phase, args.attempt, args.phase,
                                 values, step, timeout, marker, args.step)
    print(json.dumps({'phase': args.phase, 'step': args.step, 'exit': code,
                      'status': receipt and receipt.get('status'),
                      'reason': receipt and receipt.get('reason')}))
    if code not in codes or not third_receipt_ok(receipt, args.phase, step_sha) or \
            receipt.get('status') != want:
        fail('third_boot_' + args.phase + '_refused')


def setup_script(toolchain_sha, nss_sha, label):
    if not ATTEMPT.fullmatch(label):
        fail('attempt_name_required')
    configure = ' '.join(LIBVPX_CONFIGURE)
    return f'''#!/bin/bash
# KVM lane guest setup (root): the hosted R10 guest recipe's environment.
set -Eeuo pipefail
umask 077
G={GUEST_ROOT}
H={GUEST_HOME}
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin PYTHONDONTWRITEBYTECODE=1
mkdir -m 0700 $G/setup
step() {{ printf '%s %s\\n' "$(date -u +%FT%TZ)" "$1" >> $G/setup/progress; }}
finish() {{ rc=$?; trap - EXIT; printf '{{"schema":1,"attempt":"{label}","setup_exit_code":%d,"finished":"%s"}}\\n' "$rc" "$(date -u +%FT%TZ)" > $G/setup/status.json; sync; exit "$rc"; }}
trap finish EXIT
step apt
apt-get update -qq > $G/setup/apt-update.log 2>&1
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends git sudo iproute2 iptables nftables kmod curl openssl ca-certificates build-essential pkg-config libssl-dev clang libclang-dev cmake ninja-build perl nasm > $G/setup/apt.log 2>&1
# Test VMs only: no unattended package or kernel change during the run.
systemctl mask --now apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service > $G/setup/apt-mask.log 2>&1
modprobe tun
test -c /dev/net/tun
step toolchain
echo "{toolchain_sha}  $H/toolchain.tar" | sha256sum -c - >/dev/null
mkdir -m 0755 /opt/aegis-ci-toolchain
tar --no-same-owner -C /opt/aegis-ci-toolchain --strip-components=1 -xf $H/toolchain.tar
/opt/aegis-ci-toolchain/bin/rustc --version | grep -Eq '^rustc 1[.]97[.]1 '
# The controller passes cargo only PATH/HOME/CARGO_HOME/RUSTUP_HOME, so a
# CARGO_BUILD_JOBS export never reaches it. The hosted (2 vCPU) and Lima
# (2 CPU) guests ran cargo at full parallelism; this 4 vCPU / 4 GiB guest caps
# it at 2 jobs in the build user's cargo config to bound memory.
install -d -o {GUEST_USER} -g {GUEST_USER} -m 0755 $H/.cargo
printf '[build]\\njobs = {CARGO_JOBS}\\n' > $H/.cargo/config.toml
chown {GUEST_USER}:{GUEST_USER} $H/.cargo/config.toml
chmod 0644 $H/.cargo/config.toml
step libvpx
echo "{LIBVPX_SHA256}  $H/libvpx-{LIBVPX_VERSION}-source.tar" | sha256sum -c - >/dev/null
V=$G/libvpx-{LIBVPX_VERSION}
mkdir -m 0700 $V $V/src $V/build
tar --no-same-owner -C $V/src -xf $H/libvpx-{LIBVPX_VERSION}-source.tar
(umask 022; cd $V/build && $V/src/configure {configure} && nice -n 10 make -j2 && make install) > $G/setup/libvpx.log 2>&1
test "$(sudo -u {GUEST_USER} env -i PATH=/usr/bin:/bin pkg-config --modversion vpx)" = {LIBVPX_VERSION}
test "$(stat -c %a /usr/local/lib/pkgconfig/vpx.pc)" = 644
step nss
echo "{nss_sha}  $H/nss-normalize.py" | sha256sum -c - >/dev/null
(umask 022; /usr/bin/python3 -I $H/nss-normalize.py)
test "$(stat -c %a /etc/nsswitch.conf)" = 644
step done
'''


def stages_script(part, source_sha, run_id, attempt, label):
    if part not in ('A', 'B') or not HEX40.fullmatch(source_sha):
        fail('closed_stage_part_required')
    if not ATTEMPT.fullmatch(label):
        fail('attempt_name_required')
    prefix = '/tmp/aegis-auto-' + run_id + '-' + attempt
    user = (f'sudo -u {GUEST_USER} env HOME=$H PATH=$PATH PYTHONDONTWRITEBYTECODE=1 '
            f'AEGIS_AUTO_DISPOSABLE_CI={BOUNDARY} AEGIS_AUTO_LOCAL_VM=$AEGIS_AUTO_LOCAL_VM '
            'AEGIS_EXPECTED_SOURCE_SHA=$AEGIS_EXPECTED_SOURCE_SHA AEGIS_AUTO_LOCAL_NONCE=$NONCE '
            'AEGIS_QA_GUEST_USER=$AEGIS_QA_GUEST_USER '
            'AEGIS_QA_OPERATOR_HOME=$AEGIS_QA_OPERATOR_HOME '
            'CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 '
            'CARGO_BUILD_JOBS=2')
    identity = ' '.join(shlex.quote(item) for item in QA_IDENTITY)
    head = f'''#!/bin/bash
# KVM lane stages part {part} (root): R10 six-stage lane via run-kvm-preadmission-r10.py.
set -Eeuo pipefail
umask 077
NONCE="$1"
[[ "$NONCE" =~ ^[0-9a-f]{{32}}$ ]]
H={GUEST_HOME}
G={GUEST_ROOT}
S=$G/kvm-stages
P={prefix}
L=scripts/qa/auto-native/run-kvm-preadmission-r10.py
export PYTHONDONTWRITEBYTECODE=1 AEGIS_AUTO_DISPOSABLE_CI={BOUNDARY}
export AEGIS_AUTO_LOCAL_VM={EXACT_VM} AEGIS_EXPECTED_SOURCE_SHA={source_sha} AEGIS_AUTO_LOCAL_NONCE="$NONCE"
export {identity}
export PATH=/opt/aegis-ci-toolchain/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
mkdir -m 0700 -p $S
step() {{ printf '%s %s\\n' "$(date -u +%FT%TZ)" "$1" >> $S/progress-{part}; }}
finish() {{ rc=$?; trap - EXIT; printf '{{"schema":1,"part":"{part}","attempt":"{label}","exit_code":%d,"head":"{source_sha}","finished":"%s"}}\\n' "$rc" "$(date -u +%FT%TZ)" > $S/status-{part}.json; sync; exit "$rc"; }}
trap finish EXIT
cd {GUEST_CHECKOUT}
test "$(sudo -u {GUEST_USER} git rev-parse HEAD)" = {source_sha}
test -z "$(sudo -u {GUEST_USER} git status --porcelain)"
U="{user}"
modprobe tun
test -c /dev/net/tun
test "$(sudo -u {GUEST_USER} env -i PATH=/usr/bin:/bin pkg-config --modversion vpx)" = {LIBVPX_VERSION}
'''
    if part == 'A':
        return head + '''step preflight
/usr/bin/python3 -I $L guest-stage preflight --directory $P-preflight > $S/preflight.log 2>&1
step supervisors
$U /usr/bin/python3 -I $L guest-stage supervisors --directory $P-supervisors > $S/supervisors.log 2>&1
step build
$U /usr/bin/python3 -I $L guest-stage build --directory $P-build-receipts --build-directory $P-build > $S/build.log 2>&1
step lists
/usr/bin/python3 -I $L guest-stage lists --directory $P-lists --build-directory $P-build > $S/lists.log 2>&1
step provision
/usr/bin/python3 -I $L guest-stage provision --directory $P-provision --build-directory $P-build > $S/provision.log 2>&1
step done
'''
    return head + f'''step native
rc=0
/usr/bin/python3 -I $L guest-stage native --directory $P-native --build-directory $P-build > $S/native.log 2>&1 || rc=$?
if [ "$rc" -eq 0 ]; then
  step retain-success
  /usr/bin/python3 -I $L guest-retain --run-id {run_id} --attempt {attempt} --destination $G/success-kvm > $S/retain.log 2>&1
else
  step retain-failed
  /usr/bin/python3 -I {GUEST_CHECKOUT}/scripts/qa/auto-native/retain-failed-diagnostics.py --run-id {run_id} --attempt {attempt} --runner-uid "$(id -u {GUEST_USER})" --destination $G/failed-kvm > $S/retain-failed.log 2>&1 || true
  exit "$rc"
fi
step done
'''


def detached(state, label, attempt, script, arguments, status_path, bound, expected):
    """Run a root-owned copy of `script` as a guest systemd unit; poll status.
    A status file left by an earlier attempt is removed before the start, and
    the new one must name this attempt (and head/part where given)."""
    config, out = state['config'], state['out']
    base = receipt_name(out, label, attempt)
    local = Path(str(base) + '.sh')
    write_bytes_once(local, script.encode())
    remote = GUEST_HOME + '/' + label + '-' + attempt + '.sh'
    digest = push(config, local, remote)
    installed = GUEST_ROOT + '/' + label + '-' + attempt + '.sh'
    unit = 'aegis-kvm-' + label + '-' + attempt + '.service'
    fresh_ssh(config, 'sudo -n rm -f -- ' + status_path + ' && sudo -n test ! -e ' + status_path
              + ' && sudo -n install -o root -g root -m 0500 ' + remote + ' ' + installed
              + ' && echo "' + digest + '  ' + installed + '" | sudo -n sha256sum -c - >/dev/null'
              + ' && sudo -n systemd-run --quiet --no-block --unit=' + unit
              + ' --property=Type=oneshot /bin/bash ' + installed
              + ''.join(' ' + shlex.quote(item) for item in arguments), timeout=60)
    started = time.time()
    until = min(time.monotonic() + bound, time.monotonic() + state['armed']['deadline_epoch']
                - time.time() - 60)
    status = None
    while time.monotonic() < until:
        result = ssh_run(config, 'sudo -n cat ' + status_path, timeout=30)
        if result.returncode == 0 and result.stdout.endswith(b'\n'):
            try:
                status = json.loads(result.stdout)
                break
            except ValueError:
                pass
        time.sleep(20)
    record = {'label': label, 'unit': unit, 'script_sha256': digest,
              'seconds': round(time.time() - started, 1), 'status': status,
              'release_acceptance': False}
    write_once(Path(str(base) + '.json'), record)
    print(json.dumps(record, sort_keys=True))
    if status is not None and any(status.get(key) != value for key, value in expected.items()):
        fail('guest_status_identity_refused')
    return status


def guest_setup(args):
    state = host_state(args)
    config, out = state['config'], state['out']
    archive = Path(args.libvpx_archive)
    if (archive.is_symlink() or not archive.is_file()
            or file_sha(archive) != LIBVPX_SHA256):
        fail('pinned_libvpx_source_archive_required')
    work = receipt_name(out, 'setup-inputs', args.attempt)
    work.mkdir(mode=0o700)
    functions = hosted()
    toolchain, toolchain_sha = functions['toolchain'](work)
    nss = work / 'nss-normalize.py'
    write_bytes_once(nss, functions['nss_source']().encode())
    push(config, toolchain, GUEST_HOME + '/toolchain.tar', timeout=1800)
    push(config, archive, GUEST_HOME + '/libvpx-' + LIBVPX_VERSION + '-source.tar')
    push(config, nss, GUEST_HOME + '/nss-normalize.py')
    status = detached(state, 'setup', args.attempt,
                      setup_script(toolchain_sha, file_sha(nss), args.attempt),
                      (), GUEST_ROOT + '/setup/status.json', 2700, {'attempt': args.attempt})
    if not status or status.get('setup_exit_code') != 0:
        fail('guest_setup_refused')


def readiness_nonce(out):
    raw, attestation = signed_file(out / RUN['attestation'], 'signed_attestation_required')
    readiness_raw, _ = load_json(out / RUN['readiness'])
    if (attestation.get('schema') != ATTESTATION_SCHEMA or attestation.get('vm') != EXACT_VM
            or attestation.get('host_readiness_sha256') != sha(readiness_raw)
            or not HEX32.fullmatch(str(attestation.get('nonce')))):
        fail('signed_attestation_required')
    return attestation


def guest_stages(args):
    state = host_state(args)
    attestation = readiness_nonce(state['out'])
    if (not re.fullmatch(r'[0-9]{1,20}', args.run_id)
            or not re.fullmatch(r'[0-9]{1,5}', args.run_attempt)):
        fail('numeric_run_identity_required')
    script = stages_script(args.part, attestation['source_sha'], args.run_id, args.run_attempt,
                           args.attempt)
    status = detached(state, 'stages-' + args.part, args.attempt, script,
                      (attestation['nonce'],),
                      GUEST_ROOT + '/kvm-stages/status-' + args.part + '.json',
                      5400 if args.part == 'A' else 1500,
                      {'attempt': args.attempt, 'part': args.part,
                       'head': attestation['source_sha']})
    if not status or status.get('exit_code') != 0:
        fail('guest_stages_' + args.part.lower() + '_refused')


# ---- Offline stopped-disk extraction ---------------------------------------

EXTRACT_DIRECTORIES = ('preflight', 'supervisors', 'build-receipts', 'lists', 'provision',
                       'native')
EXTRACT_NAME = re.compile(r'[A-Za-z0-9._-]{1,120}')


def host_extract(args):
    """Read allowlisted receipts from the stopped disk only, read-only."""
    require_linux_host()
    out = run_dir(args.run_dir)
    config, _ = load_config(args.vm)
    _review_raw, review = load_json(out / RUN['host_stopped'])
    require_stopped(config, 'actual_stopped_same_disk_required')
    if (review.get('schema') != 'aegis_auto_kvm_host_stopped_review_v1'
            or review.get('disk_identity') != host_disk_identity(config)):
        fail('host_stopped_review_required')
    if (not re.fullmatch(r'[0-9]{1,20}', args.run_id)
            or not re.fullmatch(r'[0-9]{1,5}', args.run_attempt)):
        fail('numeric_run_identity_required')
    target = receipt_name(out, 'extract', args.attempt)
    target.mkdir(mode=0o700)
    admitted, _ = toolkit()
    # As in the hosted driver: the loader reads LD_LIBRARY_PATH at start-up.
    if (os.environ.get('LD_LIBRARY_PATH') != str(admitted['lib_dir'])
            or os.environ.get('LIBGUESTFS_PATH') != str(admitted['appliance_dir'])):
        fail('local_qemu_library_launch_environment_refused')
    os.environ.update({'QEMU_MODULE_DIR': str(admitted['module_dir']),
                       'LIBGUESTFS_HV': str(admitted['guestfs_hv']),
                       'LIBGUESTFS_BACKEND': 'direct',
                       'PATH': str(admitted['qemu_system'].parent) + ':/usr/bin:/bin'})
    hosted()['local_guestfs_library_binding'](admitted)
    import guestfs
    guest = guestfs.GuestFS(python_return_dict=True)
    manifest, copied = [], 0
    prefix = '/tmp/aegis-auto-' + args.run_id + '-' + args.run_attempt
    roots = [(GUEST_ROOT + '/kvm-stages', 'kvm-stages'), (GUEST_ROOT + '/setup', 'setup'),
             (GUEST_ROOT + '/success-kvm', 'success-kvm'), (GUEST_ROOT + '/failed-kvm', 'failed-kvm'),
             (prefix + '-build', 'build')]
    roots += [(prefix + '-' + name, name) for name in EXTRACT_DIRECTORIES]
    try:
        guest.set_backend('direct')
        guest.add_drive_opts(config['vm_directory'] + '/disk.qcow2', readonly=1, format='qcow2')
        guest.launch()
        os_roots = guest.inspect_os()
        if len(os_roots) != 1:
            fail('guest_offline_root_refused')
        for mountpoint, device in sorted(guest.inspect_get_mountpoints(os_roots[0]).items(),
                                         key=lambda item: len(item[0])):
            try:
                guest.mount_ro(device, mountpoint)
            except RuntimeError:
                if mountpoint == '/':
                    fail('offline_guest_mount')
        for source, label in roots:
            if not guest.is_dir(source):
                continue
            destination = target / label
            destination.mkdir(mode=0o700)
            for name in sorted(guest.ls(source)):
                path = source + '/' + name
                if not EXTRACT_NAME.fullmatch(name):
                    continue
                info = guest.lstatns(path)
                if (not stat.S_ISREG(info['st_mode']) or info['st_nlink'] != 1
                        or not 0 <= info['st_size'] <= 16 << 20
                        or copied + info['st_size'] > 256 << 20):
                    manifest.append({'path': path, 'skipped': True, 'size': info['st_size']})
                    continue
                staged = destination / name
                guest.download(path, str(staged))
                if staged.lstat().st_size != info['st_size']:
                    fail('guest_offline_copy_changed')
                copied += info['st_size']
                manifest.append({'path': path, 'sha256': file_sha(staged),
                                 'size': info['st_size']})
    finally:
        guest.close()
    binding = verify_success_boot_binding(
        out, target / 'success-kvm' / 'local-six-stage-candidate.json')
    record = {'schema': 'aegis_auto_kvm_stopped_extract_v1', 'vm': EXACT_VM,
              'disk_identity': host_disk_identity(config), 'files': manifest,
              'success_boot_binding': binding,
              'bytes': copied, 'release_acceptance': False}
    write_once(target / 'manifest.json', record)
    print(json.dumps({'status': 'stopped_disk_extracted', 'files': len(manifest),
                      'bytes': copied}, sort_keys=True))


# ---- Guest modes (inside the disposable guest) -----------------------------

def require_current_product_pin_roster(selection):
    if len(selection['source_pins']) != 232:
        fail('exact_product_pin_count_required')


def guest_admission(mode):
    if sys.platform != 'linux' or os.environ.get('AEGIS_AUTO_DISPOSABLE_CI') != BOUNDARY:
        fail('truthful_kvm_disposable_marker_required')
    if (os.geteuid() == 0) != (mode in ROOT_MODES):
        fail('lane_user_role_refused')
    if Path.cwd().resolve() != ROOT:
        fail('guest_checkout_cwd_refused')
    controller = runpy.run_path(str(CONTROLLER))
    controller['disposable_boundary']()
    git = ['git', '-c', 'safe.directory=' + str(ROOT)]
    current = command([*git, 'rev-parse', 'HEAD'], cwd=ROOT).decode().strip()
    if not HEX40.fullmatch(current) or current != os.environ.get('AEGIS_EXPECTED_SOURCE_SHA'):
        fail('exact_guest_source_commit_required')
    if command([*git, 'status', '--porcelain'], cwd=ROOT, timeout=60):
        fail('clean_guest_source_required')
    record = json.loads(CUSTODY.read_text())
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


def trust_exact_checkout():
    """Root stages run from a guest systemd unit, not under sudo, so git has no
    SUDO_UID to accept the build user's checkout. Trust exactly ROOT, before
    admission (the validator's server closure runs git), as the Lima helper
    did after it."""
    os.environ['GIT_CONFIG_COUNT'] = '1'
    os.environ['GIT_CONFIG_KEY_0'] = 'safe.directory'
    os.environ['GIT_CONFIG_VALUE_0'] = str(ROOT)


def guest_stage(args):
    if args.mode not in MODES:
        fail('closed_six_stage_mode_required')
    trust_exact_checkout()
    guest_admission(args.mode)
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


STAGES = (
    ('preflight', 'root-readiness', 60),
    ('supervisors', 'original-causal', 70),
    ('supervisors', 'successor-five', 70),
    ('build-receipts', 'locked-all-feature-explicit-native-build', 3600),
    ('lists', 'actual-compiled-lists49', 100),
    ('provision', 'source-built-installed-payloads', 450),
    ('native', 'exact-root-filesystem39', 900),
)


def attested_boot_binding():
    """Bind the retained success to the attested boot it ran in."""
    raw = ATTESTATION.read_bytes()
    signature = ATTESTATION.with_suffix('.sig').read_bytes()
    record = json.loads(raw)
    boot_id = BOOT_ID.read_text().strip()
    if (record.get('boot_id') != boot_id
            or record.get('nonce') != os.environ.get('AEGIS_AUTO_LOCAL_NONCE')
            or record.get('vm') != os.environ.get('AEGIS_AUTO_LOCAL_VM')
            or record.get('source_sha') != os.environ.get('AEGIS_EXPECTED_SOURCE_SHA')):
        fail('attested_boot_binding_refused')
    return {'attestation_sha256': sha(raw), 'attestation_signature_sha256': sha(signature),
            'nonce': record['nonce'], 'boot_id': boot_id}


def verify_success_boot_binding(out, candidate_path):
    """host-extract: the retained success names this run's signed attestation."""
    if not candidate_path.exists():
        return 'no_success_candidate'
    raw, attestation = signed_file(out / RUN['attestation'], 'signed_attestation_required')
    signature = (out / RUN['attestation']).with_suffix('.sig').read_bytes()
    candidate = json.loads(candidate_path.read_bytes())
    if (candidate.get('schema') != 'aegis_auto_kvm_preadmission_candidate_v1'
            or candidate.get('attestation_sha256') != sha(raw)
            or candidate.get('attestation_signature_sha256') != sha(signature)
            or candidate.get('nonce') != attestation.get('nonce')
            or candidate.get('boot_id') != attestation.get('boot_id')
            or candidate.get('vm') != attestation.get('vm')
            or candidate.get('source_sha') != attestation.get('source_sha')):
        fail('stopped_success_boot_binding_refused')
    return 'verified'


def guest_retain(args):
    trust_exact_checkout()
    guest_admission('native')
    if os.geteuid() != 0:
        fail('root_retainer_required')
    if (not re.fullmatch(r'[0-9]{1,20}', args.run_id)
            or not re.fullmatch(r'[0-9]{1,5}', args.attempt)):
        fail('numeric_run_identity_required')
    prefix = '/tmp/aegis-auto-' + args.run_id + '-' + args.attempt
    receipt_hashes = {}
    for folder, label, bound in STAGES:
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
        'schema': 'aegis_auto_kvm_preadmission_candidate_v1', 'boundary': BOUNDARY,
        'source_sha': os.environ['AEGIS_EXPECTED_SOURCE_SHA'],
        'vm': os.environ['AEGIS_AUTO_LOCAL_VM'],
        **attested_boot_binding(),
        'six_stage_receipt_sha256': receipt_hashes,
        'retainer_sha256': sha((Path(args.destination) / 'native39-success.json').read_bytes()),
        'stopped_disk_independent_review': False,
        'release_acceptance': False})


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='command', required=True)

    def host(name, *extra):
        item = sub.add_parser(name)
        item.add_argument('--vm', required=True)
        item.add_argument('--run-dir', required=True)
        for flag in extra:
            item.add_argument('--' + flag, required=True)
        return item

    create = host('host-create', 'image')
    create.add_argument('--port', type=int)
    host('host-preflight', 'source-sha', 'source-root')
    arm = host('arm-watchdog')
    arm.add_argument('--deadline', required=True, type=int)
    host('start-vm')
    host('host-readiness', 'source-sha', 'guest-root')
    host('request-stop')
    host('host-stopped')
    host('host-extract', 'attempt', 'run-id', 'run-attempt')
    host('guest-source', 'attempt')
    marker = host('guest-marker', 'attempt')
    marker.add_argument('phase', choices=('phase-a', 'phase-b', 'wait-boot', 'attest'))
    third = host('guest-third-boot', 'attempt', 'step')
    third.add_argument('phase', choices=('prepare', 'reboot', 'wait-boot', 'attest'))
    host('guest-setup', 'attempt', 'libvpx-archive')
    stages = host('guest-stages', 'attempt', 'run-id', 'run-attempt')
    stages.add_argument('part', choices=('A', 'B'))
    stop = sub.add_parser('kvm-stop')
    stop.add_argument('--run-dir', required=True)
    stop.add_argument('--preflight-sha', required=True)
    stop.add_argument('--unit', required=True)
    stop.add_argument('--qemu-unit', required=True)
    stop.add_argument('--deadline', required=True, type=int)
    stage = sub.add_parser('guest-stage')
    stage.add_argument('mode', choices=MODES)
    stage.add_argument('--directory', required=True)
    stage.add_argument('--build-directory')
    retain_parser = sub.add_parser('guest-retain')
    retain_parser.add_argument('--run-id', required=True)
    retain_parser.add_argument('--attempt', required=True)
    retain_parser.add_argument('--destination', required=True)
    args = parser.parse_args()
    {'host-create': host_create, 'host-preflight': host_preflight,
     'arm-watchdog': arm_watchdog, 'start-vm': start_vm,
     'host-readiness': host_readiness, 'request-stop': request_stop,
     'host-stopped': host_stopped, 'host-extract': host_extract,
     'guest-source': guest_source, 'guest-marker': guest_marker,
     'guest-third-boot': guest_third_boot, 'guest-setup': guest_setup,
     'guest-stages': guest_stages, 'kvm-stop': kvm_stop,
     'guest-stage': guest_stage, 'guest-retain': guest_retain}[args.command](args)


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
