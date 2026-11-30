#!/usr/bin/env python3
"""r21 host operator for the reviewed cloud-init marker guest profile.

QA run tooling only; it never changes product source or an AEGIS check. It
runs after s8 `checkout` and before s8 `prep-tmpfs` of the native39 guest:

  phase-a  fresh SSH (host key learned into a run-private known_hosts):
           the committed guest step checks identity and the stock profile,
           then runs the documented pre-reboot commands up to the marker;
  phase-b  a new fresh SSH session (StrictHostKeyChecking=yes) re-checks the
           marker and runs the documented `systemctl reboot`; the operator
           then waits up to 120 s for either a guest-initiated VZ stop or a
           fresh SSH proof of a changed guest boot on the same running disk;
  restart  the reviewed restart: the start-vm gates (no reserve-reviewer_b or
           timing-* lock, >= 47185920 KiB, armed launchd Stop with enough
           deadline left, no stop request or refusal), Lima logs copied to
           custody before Lima rewrites them, a second free-space watcher,
           then a bounded `limactl start --timeout` admitted only as a
           non-zero exit with both essential requirements satisfied, Lima's
           final requirement (`boot scripts must have finished`, written only
           by the cloud-init per-boot boot.sh) pending and status Running. Exit
           0 means cloud-init still runs and is refused;
  attest   fresh SSH with StrictHostKeyChecking=yes against the phase-A host
           key: the boot chain [before, after], the documented post-reboot
           commands, every profile unit and the bound product detector.

Library functions used by the r21 candidates: require_stage_profile() (the
readiness boot must be the attested after-reboot boot) and
hostagent_final_loop() (quiet wait: Lima's final-requirement SSH loop has
ended, read from the hostagent's own running event, never from elapsed time).

Every output is an O_EXCL file in the run root; failed receipts are kept.
A refusal after the VM runs requests the signed Stop and force-stops only the
bound VM.
"""
import argparse
import pwd
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import signal
import stat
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

BINDING_SCHEMA = 'aegis_r21_cloud_init_profile_binding_v1'
RECORD_SCHEMA = 'aegis_r21_cloud_init_profile_record_v1'
GUEST_SCHEMA = 'aegis_r21_cloud_init_marker_guest_v1'
HERE = Path(__file__).resolve().parent
GUEST_STEP = HERE / 'cloud-init-marker-guest-r21.py'
GUEST_STEP_REPO_PATH = 'scripts/qa/auto-native/cloud-init-marker-guest-r21.py'
BOUND_FILES = ('install.sh', 'scripts/lib/aegis_initrd_policy.py',
               'scripts/lib/aegis_auto_foreign_policy.py')
LIMACTL = '/opt/homebrew/bin/limactl'
# Homebrew lima 2.2.0 (Cellar/lima/2.2.0/bin/limactl), the r20 binary.
LIMACTL_SHA256 = 'af1b02dfe112e4aaebe0a97f67219762e71987c2c77b913286ecd01f97d3456b'
DATA = '/System/Volumes/Data'
BOOT_FLOOR = 47185920 * 1024
ALWAYS_FLOOR = 31457280 * 1024
STOP_TRIGGER = 32505856 * 1024
STOP_WAIT_SECONDS = 120
HOST_KEY_ALIAS = 'aegis-r21-native39-guest'
FINAL_REQUIREMENT = 'boot scripts must have finished'
ESSENTIAL_SATISFIED = ('The essential requirement 1 of 2 is satisfied',
                       'The essential requirement 2 of 2 is satisfied')
FINAL_WAITING = 'Waiting for the final requirement 1 of 1: `' + FINAL_REQUIREMENT + '`'
FINAL_SATISFIED = 'The final requirement 1 of 1 is satisfied'
# Lima 2.2.0 hostagent messages (limactl LIMACTL_SHA256). A guest power-off
# or reboot ends VZ first (VZ_STOPPED), then the hostagent reports the driver
# error; a host stop logs HOST_SIGNAL (or closes the context) before VZ stops,
# and a forced stop kills the hostagent without either line.
VZ_STOPPED = '[VZ] - vm state change: stopped'
DRIVER_STOPPED = 'Driver stopped due to error: '
DRIVER_VZ_STATE = 'vz driver state stopped'
HOST_SIGNAL = 'shutting down the host agent'
HOST_CONTEXT = 'Context closed, stopping vm'
STOP_FILES = ('watchdog-stop-request.json', 'watchdog-stop-request.sig',
              'watchdog-stopped.json', 'watchdog-stopped.sig')
GUEST_PATH = 'PATH=/usr/sbin:/usr/bin:/sbin:/bin'
BOOT = ("import hashlib,sys;b=sys.stdin.buffer.read(1<<20);"
        "g={'__name__':'aegis_r21_guest_step','STEP_SHA256':hashlib.sha256(b).hexdigest()};"
        "exec(compile(b,'cloud-init-marker-guest-r21.py','exec'),g);g['main'](sys.argv[1:])")
IPV4 = re.compile(r'(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])')
# An IPv6 literal has '::' or eight groups; clock times (06:21:19) do not.
IPV6 = re.compile(r'(?<![0-9A-Za-z:.])(?=[0-9A-Fa-f:]*::|(?:[0-9A-Fa-f]{1,4}:){7})[0-9A-Fa-f:]{2,39}(?![0-9A-Za-z:])')
NAMES = {'phase-a': 'marker-profile-r21.phase-a', 'phase-b': 'marker-profile-r21.phase-b',
         'reboot': 'marker-profile-r21.reboot', 'restart': 'vm-restart-r21',
         'attest': 'marker-profile-r21.attest'}


class Refused(RuntimeError):
    pass


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def free_bytes():
    info = os.statvfs(DATA)
    return info.f_bavail * info.f_frsize


def write_once(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(path, mode)


def put_json(path, record):
    write_once(path, (json.dumps(record, sort_keys=True, indent=1) + '\n').encode())


def private_file(path, limit=1 << 22):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
         and not info.st_mode & 0o022 and info.st_size <= limit, 'private_regular_file_required:' + path.name)
    return path.read_bytes()


def redact(text):
    """Lima logs carry host addresses; keep their shape, not the address."""
    return IPV6.sub('<ipv6>', IPV4.sub('<ipv4>', text))


# ----------------------------------------------------------------- binding

def load_binding(path):
    path = Path(path)
    raw = private_file(path, 1 << 16)
    binding = json.loads(raw)
    keys = {'schema', 'vm', 'run_root', 'source_sha', 'source_root', 'guest_checkout',
            'custody_dir', 'watcher_script', 'watcher_sha256', 'python', 'image_digest',
            'restart_timeout_seconds', 'min_deadline_after_restart_seconds', 'locks_dir',
            'lima_home'}
    need(type(binding) is dict and set(binding) == keys and binding['schema'] == BINDING_SCHEMA,
         'binding_shape_refused')
    need(re.fullmatch(r'aegis-b02-native39-20261101-r44', binding['vm'])
         and re.fullmatch(r'[0-9a-f]{40}', binding['source_sha'])
         and re.fullmatch(r'sha256:[0-9a-f]{64}', binding['image_digest'])
         and re.fullmatch(r'[0-9a-f]{64}', binding['watcher_sha256'])
         and binding['guest_checkout'] == (QA_GUEST_HOME + '/aegis')
         and type(binding['restart_timeout_seconds']) is int
         and 120 <= binding['restart_timeout_seconds'] <= 600
         and type(binding['min_deadline_after_restart_seconds']) is int
         and binding['min_deadline_after_restart_seconds'] >= 1800, 'binding_values_refused')
    root = Path(binding['run_root'])
    info = root.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
         and stat.S_IMODE(info.st_mode) == 0o700 and path.parent == root,
         'private_bound_run_root_required')
    binding['_sha256'] = sha(raw)
    return binding


def lima_dir(binding):
    return Path(binding['lima_home']) / binding['vm']


def bound_source(binding):
    """The guest step and the three bound files at the exact clean source."""
    repo = Path(binding['source_root'])
    head = subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], timeout=15).decode().strip()
    dirty = subprocess.check_output(['git', '-C', str(repo), 'status', '--porcelain'], timeout=15)
    need(head == binding['source_sha'] and not dirty, 'clean_exact_source_required')
    step = subprocess.check_output(['git', '-C', str(repo), 'show',
                                    head + ':' + GUEST_STEP_REPO_PATH], timeout=15)
    need(step == (repo / GUEST_STEP_REPO_PATH).read_bytes(), 'guest_step_differs_from_commit')
    operator = subprocess.check_output(['git', '-C', str(repo), 'show',
                                        head + ':scripts/qa/auto-native/' + Path(__file__).name], timeout=15)
    need(operator == Path(__file__).read_bytes(), 'operator_differs_from_commit')
    files = {name: sha(subprocess.check_output(['git', '-C', str(repo), 'show', head + ':' + name],
                                               timeout=15)) for name in BOUND_FILES}
    return step, files


# ------------------------------------------------------------------- gates

def lima_row(binding):
    rows = subprocess.run([LIMACTL, 'list', '--json'], capture_output=True, timeout=20,
                          check=True).stdout.splitlines()
    chosen = [json.loads(row) for row in rows if row.startswith(b'{')]
    chosen = [row for row in chosen if row.get('name') == binding['vm']]
    need(len(chosen) == 1 and chosen[0].get('dir') == str(lima_dir(binding)), 'exact_vm_required')
    return chosen[0]


def disk_identity(binding):
    disk = lima_dir(binding) / 'disk'
    info = disk.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'lima_disk_identity_refused')
    return {'disk_dev': info.st_dev, 'disk_ino': info.st_ino, 'disk_size': info.st_size}


def lima_invariants(binding):
    """What must not change across the guest reboot and restart (R6)."""
    directory = lima_dir(binding)
    result = disk_identity(binding)
    for name in ('lima.yaml', 'cloud-config.yaml', 'vz-identifier', 'lima-version'):
        path = directory / name
        need(not path.is_symlink() and path.is_file(), 'lima_file_missing:' + name)
        result[name.replace('.', '_').replace('-', '_') + '_sha256'] = sha(path.read_bytes())
    config = (directory / 'lima.yaml').read_text()
    need(('digest: "' + binding['image_digest'] + '"') in config and 'plain: true' in config,
         'lima_image_or_plain_mode_changed')
    return result


def lima_variable(binding):
    """What Lima rewrites on a start (recorded, never admitted by identity)."""
    directory = lima_dir(binding)
    return {name: sha((directory / name).read_bytes()) if (directory / name).is_file() else None
            for name in ('cidata.iso', 'ssh.config', 'ha.stdout.log', 'ha.stderr.log')}


def locks_clear(binding):
    locks = Path(binding['locks_dir'])
    names = sorted(p.name for p in locks.iterdir()) if locks.is_dir() else []
    blocking = [n for n in names if n == 'reserve-reviewer_b' or n.startswith('timing-')]
    need(not blocking, 'foreign_lock_present:' + ','.join(blocking))


def watchdog_state(binding, budget):
    """R5: the armed launchd Stop exists, is running and has time left."""
    root = Path(binding['run_root'])
    for name in STOP_FILES:
        need(not os.path.lexists(root / name), 'watchdog_stop_already_requested:' + name)
    need(not list(root.glob('*-refusal.json')), 'refusal_receipt_present')
    armed = json.loads(private_file(root / 'watchdog.json'))
    pre = json.loads(private_file(root / 'preflight.json'))
    need(armed.get('schema') == 'aegis_auto_lima_launchd_stop_v1' and armed.get('vm') == binding['vm']
         and pre.get('vm') == binding['vm'] and armed.get('preflight_sha256') == sha(
             private_file(root / 'preflight.json')), 'armed_watchdog_identity_refused')
    deadline = armed.get('deadline_epoch')
    need(isinstance(deadline, int) and deadline - time.time() >= budget, 'watchdog_deadline_too_close')
    printed = subprocess.run(['/bin/launchctl', 'print', 'gui/' + str(os.getuid()) + '/' + armed['label']],
                             capture_output=True, timeout=15, check=False)
    need(printed.returncode == 0 and b'state = running' in printed.stdout
         and str(armed.get('plist_path')).encode() in printed.stdout, 'launchd_stop_not_running')
    return armed


def signed_stop(binding):
    root = Path(binding['run_root'])
    codes = {}
    try:
        codes['signed_request_exit'] = subprocess.run(
            [binding['python'], '-I', str(root / 'watchdog.actor.py'), 'request-stop',
             '--preflight-receipt', str(root / 'preflight.json'),
             '--watchdog-receipt', str(root / 'watchdog.json')],
            capture_output=True, timeout=30, check=False).returncode
    except (OSError, subprocess.TimeoutExpired):
        codes['signed_request_exit'] = 124
    try:
        codes['forced_stop_exit'] = subprocess.run(
            [LIMACTL, 'stop', '--force', '--tty=false', binding['vm']],
            capture_output=True, timeout=120, check=False).returncode
    except (OSError, subprocess.TimeoutExpired):
        codes['forced_stop_exit'] = 124
    until = time.monotonic() + 180
    codes['observed_stopped'] = False
    while time.monotonic() < until:
        try:
            if lima_row(binding).get('status') == 'Stopped':
                codes['observed_stopped'] = True
                break
        except (OSError, ValueError, Refused, subprocess.SubprocessError):
            pass
        time.sleep(2)
    return codes


# ----------------------------------------------------------- guest session

def ssh_argv(binding, known_hosts, first):
    ssh_config = lima_dir(binding) / 'ssh.config'
    need(not ssh_config.is_symlink() and ssh_config.is_file(), 'lima_ssh_config_required')
    return ['/usr/bin/ssh', '-F', str(ssh_config), '-o', 'BatchMode=yes',
            '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'ConnectTimeout=10',
            '-o', 'StrictHostKeyChecking=' + ('accept-new' if first else 'yes'),
            '-o', 'UserKnownHostsFile=' + str(known_hosts), '-o', 'HostKeyAlias=' + HOST_KEY_ALIAS,
            '-o', 'UpdateHostKeys=no', '-o', 'HashKnownHosts=no', 'lima-' + binding['vm']]


def remote_command(phase, args):
    return ' '.join(shlex.quote(part) for part in (
        'sudo', '-n', '/usr/bin/env', '-i', GUEST_PATH, 'LC_ALL=C', '/usr/bin/python3',
        '-I', '-B', '-c', BOOT, phase, json.dumps(args, sort_keys=True, separators=(',', ':'))))


def guest_session(binding, phase, args, step, known_hosts, first, timeout):
    root = Path(binding['run_root'])
    stdout_path = root / (NAMES[phase] + '.stdout')
    stderr_path = root / (NAMES[phase] + '.stderr')
    argv = ssh_argv(binding, known_hosts, first) + [remote_command(phase, args)]
    with open(stdout_path, 'xb') as out, open(stderr_path, 'xb') as err:
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=out, stderr=err,
                                 start_new_session=True)
        try:
            child.communicate(step, timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGTERM)
            child.wait(timeout=15)
    return child.returncode, stdout_path.read_bytes(), stderr_path.read_bytes()


def parse_receipt(stdout, phase, step_sha):
    """The first complete line is the receipt; a truncated one is refused (R8)."""
    lines = stdout.split(b'\n')
    need(len(lines) >= 2 and lines[0], 'guest_receipt_missing_or_truncated')
    receipt = json.loads(lines[0])
    need(type(receipt) is dict and receipt.get('schema') == GUEST_SCHEMA and
         receipt.get('phase') == phase and receipt.get('step_sha256') == step_sha and
         receipt.get('release_acceptance') is False, 'guest_receipt_identity_refused')
    return receipt


def known_host_key(path):
    lines = [line.split() for line in path.read_text().splitlines() if line.strip()]
    need(len(lines) == 1 and lines[0][0] == HOST_KEY_ALIAS and len(lines[0]) == 3,
         'single_learned_host_key_required')
    return lines[0][1] + ' ' + lines[0][2]


def observe_reboot_boot_id(binding, known_hosts, probe):
    """Read only the boot ID over a fresh session pinned to the learned key.

    A transient reboot connection failure is retained, never an admission.
    The later full attestation still proves the exact two-boot chain, marker,
    cloud-init units, source and product detector before any native stage.
    """
    need(re.fullmatch(r'(?:reboot-[0-9]{2}|restart)', probe), 'boot_probe_name_refused')
    argv = ssh_argv(binding, known_hosts, False) + ['cat /proc/sys/kernel/random/boot_id']
    try:
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=15, check=False)
        code, out, err = result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired as error:
        code, out, err = 124, error.stdout or b'', error.stderr or b''
    root = Path(binding['run_root'])
    write_once(root / ('marker-profile-r21.' + probe + '.stdout'), out[:4096])
    write_once(root / ('marker-profile-r21.' + probe + '.stderr'), err[:4096])
    if code == 0 and not err and re.fullmatch(rb'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n', out):
        return out.decode().strip()
    return None


# ------------------------------------------------------------ restart logic

def classify_restart(exit_code, ha_stderr, ha_stdout, status):
    """Admit only Lima's start with the cloud-init boot.sh requirement pending.

    The final requirement compares /run/lima-boot-done with the start's new
    iid; only the cloud-init per-boot boot.sh writes it, so with cloud-init
    disabled it can never be satisfied. Exit 0 or a satisfied final
    requirement means cloud-init still ran and is refused.
    """
    messages = []
    for line in ha_stderr.splitlines():
        try:
            messages.append(str(json.loads(line).get('msg', '')))
        except ValueError:
            continue
    events = []
    for line in ha_stdout.splitlines():
        try:
            events.append(json.loads(line).get('status') or {})
        except ValueError:
            continue
    running = [event for event in events if event.get('running')]
    if exit_code == 0 or FINAL_SATISFIED in messages or any(not e.get('degraded') for e in running):
        return 'refused_boot_scripts_finished_cloud_init_ran'
    if not all(message in messages for message in ESSENTIAL_SATISFIED):
        return 'refused_essential_requirement_unsatisfied'
    if FINAL_WAITING not in messages:
        return 'refused_final_requirement_not_reached'
    if status != 'Running':
        return 'refused_vm_not_running'
    for event in running:
        errors = event.get('errors') or []
        if not errors or not all(FINAL_REQUIREMENT in str(error) for error in errors):
            return 'refused_degraded_for_another_reason'
    return 'admitted_final_requirement_ended' if running else 'admitted_final_requirement_pending'


def stop_came_from_guest(ha_stderr):
    """R5: this start's hostagent log shows a guest-initiated VZ stop only."""
    messages = []
    for line in ha_stderr.splitlines():
        try:
            messages.append(str(json.loads(line).get('msg', '')))
        except (ValueError, AttributeError):
            continue
    if any(HOST_SIGNAL in message for message in messages):
        return False
    stopped = [i for i, message in enumerate(messages) if message == VZ_STOPPED]
    driver = [i for i, message in enumerate(messages) if message.startswith(DRIVER_STOPPED)]
    context = [i for i, message in enumerate(messages) if message == HOST_CONTEXT]
    return bool(stopped and driver and DRIVER_VZ_STATE in messages[driver[0]]
                and stopped[0] < driver[0] and all(i > driver[0] for i in context))


def in_place_hostagent_quiet(ha_stderr, ha_stdout, status, *, reboot_window=None, reboot_windows=None):
    """Only declared proved reboots' fixed SSH proxy refusals may be non-JSON.

    Both raw log prefixes are hashed before and after the authenticated guest
    boot transition. No line outside that interval or other proxy destination
    is admitted, and all original essential/final/status/stop checks remain.
    """
    messages, events = [], []
    raw = ha_stderr.encode()
    if reboot_window is not None and reboot_windows is not None:return False
    windows=([reboot_window]if reboot_window is not None else([]if reboot_windows is None else reboot_windows))
    if type(windows)is not list or len(windows)>2:return False
    spans=[]
    try:
        for window in windows:
            if type(window)is not dict or set(window)!={'prefix_bytes','prefix_sha256','end_bytes','end_sha256'}:return False
            start,end=window['prefix_bytes'],window['end_bytes']
            if(type(start)is not int or type(end)is not int or not 0<=start<=end<=len(raw)or end-start>65536 or
               (start and raw[start-1:start]!=b'\n')or(end and raw[end-1:end]!=b'\n')or
               sha(raw[:start])!=window['prefix_sha256']or sha(raw[:end])!=window['end_sha256']or
               (spans and start<spans[-1][1])):return False
            spans.append((start,end))
    except(TypeError,ValueError,KeyError):return False
    refusals=[0]*len(spans)
    offset = 0
    try:
        for line in ha_stderr.splitlines(keepends=True):
            end = offset + len(line.encode())
            try:
                messages.append(str(json.loads(line).get('msg', '')))
            except (ValueError, AttributeError):
                match = re.fullmatch(
                    r'20[0-9]{2}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} '
                    r'tcpproxy: for incoming conn 127\.0\.0\.1:([0-9]{1,5}), '
                    r'error dialing "192\.168\.5\.15:22": connect tcp '
                    r'192\.168\.5\.15:22: connection was refused\n', line)
                selected=[i for i,span in enumerate(spans)if offset>=span[0]and end<=span[1]]
                if len(selected)!=1 or match is None or not 1<=int(match.group(1))<=65535:return False
                index=selected[0];refusals[index]+=1
                if refusals[index]>16:return False
            offset = end
        for line in ha_stdout.splitlines():
            events.append(json.loads(line).get('status') or {})
    except (ValueError, AttributeError):
        return False
    if (status != 'Running' or not all(x in messages for x in ESSENTIAL_SATISFIED)
            or FINAL_WAITING not in messages or FINAL_SATISFIED not in messages
            or max(i for i,m in enumerate(messages) if m == FINAL_WAITING) >
               max(i for i,m in enumerate(messages) if m == FINAL_SATISFIED)
            or any(HOST_SIGNAL in m or HOST_CONTEXT in m or m == VZ_STOPPED
                   or m.startswith(DRIVER_STOPPED) for m in messages)):
        return False
    return not any(e.get('running') and (e.get('degraded') or e.get('errors')) for e in events)


def hostagent_final_loop(binding_path):
    """Quiet-wait input: has Lima's final-requirement SSH loop ended?"""
    binding = load_binding(binding_path)
    record = json.loads(private_file(Path(binding['run_root']) / (NAMES['restart'] + '.json')))
    need(record.get('status', '').startswith('admitted_'), 'admitted_restart_required')
    directory = lima_dir(binding)
    stderr = (directory / 'ha.stderr.log').read_text()
    stdout = (directory / 'ha.stdout.log').read_text()
    need(sha(stderr.encode()[:record['ha_stderr_prefix_bytes']]) == record['ha_stderr_prefix_sha256'],
         'hostagent_log_not_this_start')
    if record.get('status') == 'admitted_in_place_reboot':
        expected=record['after_boot_id'];windows=None
        if binding['vm']=='aegis-b02-native39-20261030-r37':
            import runpy
            third=runpy.run_path(str(Path(__file__).with_name('run-initrd-normal-boot-r37.py')))['load_completed'](binding,record)
            expected=third['after_boot_id']
            windows=[record['hostagent_reboot_window'],third['hostagent_reboot_window']]
        elif binding['vm']=='aegis-b02-native39-20261030-r38':
            import runpy
            third=runpy.run_path(str(Path(__file__).with_name('run-initrd-normal-boot-r38.py')))['load_completed'](binding,record)
            expected=third['after_boot_id']
            windows=[record['hostagent_reboot_window'],third['hostagent_reboot_window']]
        elif binding['vm']=='aegis-b02-native39-20261030-r39':
            import runpy
            third=runpy.run_path(str(Path(__file__).with_name('run-initrd-normal-boot-r39.py')))['load_completed'](binding,record)
            expected=third['after_boot_id']
            windows=[record['hostagent_reboot_window'],third['hostagent_reboot_window']]
        elif binding['vm']=='aegis-b02-native39-20261030-r40':
            import runpy
            third=runpy.run_path(str(Path(__file__).with_name('run-initrd-normal-boot-r40.py')))['load_completed'](binding,record)
            expected=third['after_boot_id']
            windows=[record['hostagent_reboot_window'],third['hostagent_reboot_window']]
        elif binding['vm']=='aegis-b02-native39-20261030-r41':
            import runpy
            third=runpy.run_path(str(Path(__file__).with_name('run-initrd-normal-boot-r41.py')))['load_completed'](binding,record)
            expected=third['after_boot_id']
            windows=[record['hostagent_reboot_window'],third['hostagent_reboot_window']]
        elif binding['vm']=='aegis-b02-native39-20261030-r42':
            import runpy
            third=runpy.run_path(str(Path(__file__).with_name('run-initrd-normal-boot-r42.py')))['load_completed'](binding,record)
            expected=third['after_boot_id']
            windows=[record['hostagent_reboot_window'],third['hostagent_reboot_window']]
        elif binding['vm']=='aegis-b02-native39-20261031-r43':
            import runpy
            third=runpy.run_path(str(Path(__file__).with_name('run-initrd-normal-boot-r43.py')))['load_completed'](binding,record)
            expected=third['after_boot_id']
            windows=[record['hostagent_reboot_window'],third['hostagent_reboot_window']]
        elif binding['vm']=='aegis-b02-native39-20261101-r44':
            import runpy
            third=runpy.run_path(str(Path(__file__).with_name('run-initrd-normal-boot-r44.py')))['load_completed'](binding,record)
            expected=third['after_boot_id']
            windows=[record['hostagent_reboot_window'],third['hostagent_reboot_window']]
        quiet=(in_place_hostagent_quiet(stderr,stdout,lima_row(binding).get('status'),reboot_windows=windows)
               if windows is not None else in_place_hostagent_quiet(stderr,stdout,lima_row(binding).get('status'),
                   reboot_window=record.get('hostagent_reboot_window')))
        need(quiet,'in_place_hostagent_not_quiet')
        need(lima_invariants(binding)==record['invariants_after_start']and
             require_stage_profile(Path(binding['run_root']))==expected,
             'in_place_attested_boot_or_disk_changed')
        continuing_first_watcher(binding)
        return True
    verdict = classify_restart(1, stderr, stdout, lima_row(binding).get('status'))
    need(verdict.startswith('admitted_'), verdict)
    return verdict == 'admitted_final_requirement_ended'


def derive_watcher(raw, generation):
    """The reviewed watcher with only its output name changed (R4)."""
    text = raw.decode()
    before = "NAME = 'free-space-watcher-r1'\n"
    need(text.count(before) == 1 and generation in (2,), 'reviewed_watcher_shape_required')
    return text.replace(before, "NAME = 'free-space-watcher-r%d'\n" % generation).encode()


def first_watcher_final(binding):
    root = Path(binding['run_root'])
    path = root / 'free-space-watcher-r1.final.json'
    until = time.monotonic() + 90
    while not path.is_file() and time.monotonic() < until:
        time.sleep(2)
    final = json.loads(private_file(path))
    need(final.get('reason') == 'vm_stopped_after_running' and final.get('seen_running') is True
         and final.get('trigger_breached') is False and final.get('hard_floor_breached') is False
         and final.get('stop_action') is None, 'first_watcher_must_end_on_the_guest_reboot')
    return sha(private_file(path))


def mac_process_path(pid):
    """Kernel executable path, including Homebrew's Python framework launcher."""
    import ctypes
    library = ctypes.CDLL('/usr/lib/libproc.dylib', use_errno=True)
    function = library.proc_pidpath
    function.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    function.restype = ctypes.c_int
    buffer = ctypes.create_string_buffer(4096)
    need(function(pid, buffer, len(buffer)) > 0, 'watcher_kernel_executable_unavailable')
    path = buffer.value.decode()
    need(Path(path).is_absolute() and Path(path).is_file(), 'watcher_kernel_executable_refused')
    return path


def continuing_first_watcher(binding):
    """The original independent floor watcher must survive an in-place reboot."""
    root = Path(binding['run_root'])
    need(not os.path.lexists(root / 'free-space-watcher-r1.final.json'),
         'first_watcher_already_ended')
    raw = private_file(root / 'free-space-watcher-r1.start.json')
    start = json.loads(raw)
    pid = start.get('pid')
    need(type(pid) is int and pid > 1 and start.get('vm') == binding['vm'] and
         start.get('script') == binding['watcher_script'] and
         start.get('script_sha256') == binding['watcher_sha256'] and
         sha(private_file(Path(binding['watcher_script']), 1 << 20)) == binding['watcher_sha256'],
         'first_watcher_identity_changed')
    os.kill(pid, 0)
    need(os.getsid(pid) == start.get('sid'), 'first_watcher_session_changed')
    need(sys.platform == 'darwin' and Path(sys.executable).resolve(strict=True) ==
         Path(binding['python']).resolve(strict=True), 'bound_watcher_interpreter_required')
    runtime = mac_process_path(os.getpid())
    need(mac_process_path(pid) == runtime, 'first_watcher_kernel_executable_changed')
    actual = subprocess.check_output(['/bin/ps', '-ww', '-p', str(pid), '-o', 'uid=', '-o', 'command='],
                                     timeout=10).decode().strip().split(None, 1)
    expected = [runtime, '-I', '-B', binding['watcher_script']]
    need(len(actual) == 2 and actual[0] == str(os.getuid()) and shlex.split(actual[1]) == expected
         and mac_process_path(pid) == runtime and os.getsid(pid) == start['sid'],
         'first_watcher_process_changed')
    return sha(raw)


def launch_second_watcher(binding, armed):
    root = Path(binding['run_root'])
    raw = private_file(Path(binding['watcher_script']), 1 << 20)
    need(sha(raw) == binding['watcher_sha256'], 'reviewed_watcher_changed')
    derived = derive_watcher(raw, 2)
    script = root / 'free-space-watcher-r2.py'
    write_once(script, derived)
    with open(root / 'free-space-watcher-r2.launch.stdout', 'xb') as out, \
            open(root / 'free-space-watcher-r2.launch.stderr', 'xb') as err:
        child = subprocess.Popen([binding['python'], '-I', str(script)], stdin=subprocess.DEVNULL,
                                 stdout=out, stderr=err, cwd='/private/tmp',
                                 start_new_session=True, close_fds=True)
    start = root / 'free-space-watcher-r2.start.json'
    until = time.monotonic() + 10
    while not (start.is_file() and start.stat().st_size) and time.monotonic() < until:
        need(child.poll() is None, 'second_watcher_exited_early')
        time.sleep(0.1)
    record = json.loads(private_file(start))
    need(record.get('pid') == child.pid and record.get('script_sha256') == sha(derived)
         and record.get('exit_after_epoch') == armed['deadline_epoch'] + 900
         and child.poll() is None, 'second_watcher_identity_refused')
    os.kill(child.pid, 0)
    return {'pid': child.pid, 'script_sha256': sha(derived), 'start_sha256': sha(private_file(start))}


def copy_lima_logs(binding, label):
    """R6: Lima rewrites these on every start; keep redacted copies first."""
    directory = lima_dir(binding)
    custody = Path(binding['custody_dir']) / label
    custody.mkdir(mode=0o700, parents=False, exist_ok=False)
    copied = {}
    for path in sorted(directory.glob('ha.std*.log')) + sorted(directory.glob('serial*.log')):
        raw = path.read_bytes()
        clean = redact(raw.decode('utf-8', 'replace')).encode()
        write_once(custody / path.name, clean)
        copied[path.name] = {'original_sha256': sha(raw), 'redacted_sha256': sha(clean)}
    return str(custody), copied


# ---------------------------------------------------------------- phases

def record_path(binding, name):
    return Path(binding['run_root']) / (NAMES[name] + '.json')


def load_record(binding, name, status):
    record = json.loads(private_file(record_path(binding, name)))
    need(record.get('schema') == RECORD_SCHEMA and record.get('binding_sha256') == binding['_sha256']
         and record.get('status') in ((status,) if isinstance(status, str) else status),
         name + '_record_required')
    return record


def finish(binding, name, record, ok):
    record.update(schema=RECORD_SCHEMA, step=name, binding_sha256=binding['_sha256'],
                  vm=binding['vm'], source_sha=binding['source_sha'],
                  finished_epoch=int(time.time()), free_bytes=free_bytes(), release_acceptance=False)
    if not ok:
        record['stop'] = signed_stop(binding)
    put_json(record_path(binding, name), record)
    print(json.dumps(record, sort_keys=True))
    if not ok:
        raise SystemExit(1)


def common_running_gates(binding, budget):
    locks_clear(binding)
    need(free_bytes() >= STOP_TRIGGER, 'data_below_31gib')
    armed = watchdog_state(binding, budget)
    need(lima_row(binding).get('status') == 'Running', 'running_vm_required')
    return armed


def run_phase_a(binding):
    step, files = bound_source(binding)
    common_running_gates(binding, 1200)
    known = Path(binding['run_root']) / 'marker-profile-r21.known_hosts'
    need(not os.path.lexists(known), 'unique_known_hosts_required')
    record = {'invariants_before': lima_invariants(binding), 'expected_files': files,
              'guest_step_sha256': sha(step)}
    args = {'checkout': binding['guest_checkout'], 'expected_files': files}
    code, out, _ = guest_session(binding, 'phase-a', args, step, known, True, 1800)
    record['ssh_exit'] = code
    try:
        receipt = parse_receipt(out, 'phase-a', sha(step))
        need(code == 0 and receipt.get('status') == 'marker_created_reboot_pending', 'phase_a_refused')
        learned = known_host_key(known)
        need(learned in receipt['identity']['host_public_keys'].values(), 'learned_host_key_not_the_guest_key')
    except (Refused, ValueError, KeyError, OSError) as error:
        record.update(status='refused', reason=str(error)[:300])
        finish(binding, 'phase-a', record, False)
    record.update(status='marker_created_reboot_pending', receipt_sha256=sha(out.split(b'\n')[0]),
                  before_boot_id=receipt['identity']['boot_id'],
                  machine_id=receipt['identity']['machine_id'],
                  root_filesystem=receipt['identity']['root_filesystem'],
                  host_public_keys=receipt['identity']['host_public_keys'],
                  learned_host_key=learned, marker=receipt['marker'], profile=receipt['profile'],
                  known_hosts_sha256=sha(known.read_bytes()))
    finish(binding, 'phase-a', record, True)


def run_phase_b(binding):
    step, _ = bound_source(binding)
    phase_a = load_record(binding, 'phase-a', 'marker_created_reboot_pending')
    common_running_gates(binding, 1200)
    known = Path(binding['run_root']) / 'marker-profile-r21.known_hosts'
    need(sha(known.read_bytes()) == phase_a['known_hosts_sha256'], 'known_hosts_changed')
    args = {'before_boot_id': phase_a['before_boot_id'], 'marker_ino': phase_a['marker']['ino'],
            'marker_ctime_ns': phase_a['marker']['ctime_ns']}
    hostagent_before_reboot = (lima_dir(binding) / 'ha.stderr.log').read_bytes()
    started = time.time()
    code, out, _ = guest_session(binding, 'phase-b', args, step, known, False, 60)
    record = {'ssh_exit': code, 'reboot_requested_epoch': int(started)}
    try:
        receipt = parse_receipt(out, 'phase-b', sha(step))
        need(receipt.get('status') == 'reboot_requested' and receipt.get('boot_id') == phase_a['before_boot_id'],
             'phase_b_refused')
    except (Refused, ValueError, KeyError) as error:
        record.update(status='refused', reason=str(error)[:300])
        finish(binding, 'reboot', record, False)
    record['receipt_sha256'] = sha(out.split(b'\n')[0])
    until = time.monotonic() + STOP_WAIT_SECONDS
    status = None
    after_boot = None
    probes = 0
    while time.monotonic() < until:
        status = lima_row(binding).get('status')
        if status == 'Stopped':
            break
        if status == 'Running':
            probes += 1
            after_boot = observe_reboot_boot_id(binding, known, 'reboot-%02d' % probes)
            if after_boot is not None and after_boot != phase_a['before_boot_id']:
                break
        time.sleep(2)
    record['observed_status'] = status
    try:
        need(status == 'Stopped' or (status == 'Running' and after_boot is not None and
             after_boot != phase_a['before_boot_id']), 'guest_reboot_not_proved_within_120s')
        for name in STOP_FILES:
            need(not os.path.lexists(Path(binding['run_root']) / name), 'host_stop_was_requested')
        if status == 'Stopped':
            stderr = (lima_dir(binding) / 'ha.stderr.log').read_text()
            need(stop_came_from_guest(stderr), 'stop_not_proved_guest_initiated')
        if status == 'Running':
            hostagent_after_reboot = (lima_dir(binding) / 'ha.stderr.log').read_bytes()
            need(hostagent_after_reboot.startswith(hostagent_before_reboot),
                 'hostagent_log_changed_during_reboot')
            record['hostagent_reboot_window'] = {
                'prefix_bytes': len(hostagent_before_reboot),
                'prefix_sha256': sha(hostagent_before_reboot),
                'end_bytes': len(hostagent_after_reboot),
                'end_sha256': sha(hostagent_after_reboot)}
        record['invariants_after_stop'] = lima_invariants(binding)
        need(record['invariants_after_stop'] == phase_a['invariants_before'], 'lima_identity_changed')
    except (Refused, OSError, ValueError) as error:
        record.update(status='refused', reason=str(error)[:300])
        finish(binding, 'reboot', record, False)
    record['status'] = 'guest_rebooted_vm_stopped' if status == 'Stopped' else 'guest_rebooted_vm_running'
    record['after_boot_id'] = after_boot
    record['boot_id_probes'] = probes
    finish(binding, 'reboot', record, True)


def run_restart(binding):
    phase_a = load_record(binding, 'phase-a', 'marker_created_reboot_pending')
    reboot = load_record(binding, 'reboot', ('guest_rebooted_vm_stopped', 'guest_rebooted_vm_running'))
    record = {}
    try:
        locks_clear(binding)
        need(free_bytes() >= BOOT_FLOOR, 'data_below_47185920_kib_before_boot')
        armed = watchdog_state(binding, binding['restart_timeout_seconds'] + 900 +
                               binding['min_deadline_after_restart_seconds'])
        if reboot['status'] == 'guest_rebooted_vm_running':
            need(lima_row(binding).get('status') == 'Running', 'in_place_vm_not_running')
            need(lima_invariants(binding) == phase_a['invariants_before'], 'lima_identity_changed')
            known = Path(binding['run_root']) / 'marker-profile-r21.known_hosts'
            need(sha(known.read_bytes()) == phase_a['known_hosts_sha256'], 'known_hosts_changed')
            after_boot = observe_reboot_boot_id(binding, known, 'restart')
            need(after_boot is not None and after_boot != phase_a['before_boot_id'] and
                 after_boot == reboot['after_boot_id'], 'in_place_boot_changed')
            record['first_watcher_continues_sha256'] = continuing_first_watcher(binding)
            directory = lima_dir(binding)
            stderr = (directory / 'ha.stderr.log').read_bytes()
            stdout = (directory / 'ha.stdout.log').read_bytes()
            need(in_place_hostagent_quiet(stderr.decode(), stdout.decode(), 'Running',
                 reboot_window=reboot.get('hostagent_reboot_window')),
                 'in_place_hostagent_not_quiet')
            record['hostagent_reboot_window'] = reboot.get('hostagent_reboot_window')
            record.update(status='admitted_in_place_reboot', after_boot_id=after_boot,
                host_start_executed=False, observed_status='Running',
                invariants_after_start=lima_invariants(binding), ha_stderr_prefix_bytes=len(stderr),
                ha_stderr_prefix_sha256=sha(stderr), ha_stdout_sha256=sha(stdout))
            finish(binding, 'restart', record, True)
            return
        need(lima_row(binding).get('status') == 'Stopped', 'stopped_vm_required')
        limactl = Path(LIMACTL).resolve(strict=True)
        need(sha(limactl.read_bytes()) == LIMACTL_SHA256, 'limactl_binary_changed')
        record['invariants_before_start'] = lima_invariants(binding)
        need(record['invariants_before_start'] == phase_a['invariants_before'], 'lima_identity_changed')
        record['variable_before_start'] = lima_variable(binding)
        record['first_watcher_final_sha256'] = first_watcher_final(binding)
        record['logs_custody'], record['logs_before_start'] = copy_lima_logs(binding, 'lima-logs-before-restart')
        record['second_watcher'] = launch_second_watcher(binding, armed)
        need(free_bytes() >= BOOT_FLOOR, 'data_below_47185920_kib_before_boot')
    except (Refused, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        record.update(status='refused_before_start', reason=str(error)[:300])
        record['stop'] = (signed_stop(binding) if reboot['status'] == 'guest_rebooted_vm_running'
                          else {'not_started': True})
        put_json(record_path(binding, 'restart'), dict(record, schema=RECORD_SCHEMA, step='restart',
                 binding_sha256=binding['_sha256'], release_acceptance=False))
        raise SystemExit(1)
    root = Path(binding['run_root'])
    timeout = binding['restart_timeout_seconds']
    record['started_epoch'] = int(time.time())
    reason = None
    with open(root / 'vm-restart-r21.stdout', 'xb') as out, open(root / 'vm-restart-r21.stderr', 'xb') as err:
        child = subprocess.Popen([LIMACTL, 'start', '--tty=false', '--timeout', str(timeout) + 's',
                                  binding['vm']], stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                 start_new_session=True)
        deadline = time.monotonic() + timeout + 60
        while child.poll() is None:
            if free_bytes() < STOP_TRIGGER:
                reason = 'data_below_31gib_during_start'
                break
            if time.monotonic() >= deadline:
                reason = 'outer_start_bound'
                break
            time.sleep(0.5)
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGTERM)
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=15)
    record['limactl_exit'] = child.returncode
    directory = lima_dir(binding)
    stderr = (directory / 'ha.stderr.log').read_bytes()
    stdout = (directory / 'ha.stdout.log').read_bytes()
    status = lima_row(binding).get('status')
    record.update(observed_status=status, ha_stderr_prefix_bytes=len(stderr),
                  ha_stderr_prefix_sha256=sha(stderr), ha_stdout_sha256=sha(stdout))
    verdict = reason or classify_restart(child.returncode, stderr.decode('utf-8', 'replace'),
                                         stdout.decode('utf-8', 'replace'), status)
    record['status'] = verdict
    if verdict.startswith('admitted_'):
        try:
            record['invariants_after_start'] = lima_invariants(binding)
            need(record['invariants_after_start'] == phase_a['invariants_before'], 'lima_identity_changed')
            record['variable_after_start'] = lima_variable(binding)
        except (Refused, OSError, ValueError) as error:
            record.update(status='refused_after_start', reason=str(error)[:300])
    finish(binding, 'restart', record, record['status'].startswith('admitted_'))


def run_attest(binding):
    step, files = bound_source(binding)
    phase_a = load_record(binding, 'phase-a', 'marker_created_reboot_pending')
    restart = json.loads(private_file(record_path(binding, 'restart')))
    need(str(restart.get('status')).startswith('admitted_'), 'admitted_restart_required')
    common_running_gates(binding, 900)
    known = Path(binding['run_root']) / 'marker-profile-r21.known_hosts'
    need(sha(known.read_bytes()) == phase_a['known_hosts_sha256'], 'known_hosts_changed')
    args = {'checkout': binding['guest_checkout'], 'expected_files': files,
            'before_boot_id': phase_a['before_boot_id'], 'marker_ino': phase_a['marker']['ino']}
    code, out, _ = guest_session(binding, 'attest', args, step, known, False, 300)
    record = {'ssh_exit': code}
    try:
        receipt = parse_receipt(out, 'attest', sha(step))
        need(code == 0 and receipt.get('status') == 'attested_disabled_by_marker', 'attestation_refused')
        check_attestation(phase_a, receipt)
        if restart.get('status') == 'admitted_in_place_reboot':
            need(receipt['identity']['boot_id'] == restart['after_boot_id'], 'in_place_attested_boot_changed')
    except (Refused, ValueError, KeyError) as error:
        record.update(status='refused', reason=str(error)[:300])
        finish(binding, 'attest', record, False)
    record.update(status='attested_disabled_by_marker', receipt_sha256=sha(out.split(b'\n')[0]),
                  before_boot_id=phase_a['before_boot_id'], after_boot_id=receipt['identity']['boot_id'],
                  apt_activity=receipt['apt_activity'], dpkg_lock_held=receipt['dpkg_lock_held'],
                  detector=receipt['detector'])
    finish(binding, 'attest', record, True)


def check_attestation(phase_a, receipt):
    """R7: the same guest across exactly one reboot, proved by the receipt."""
    ident = receipt['identity']
    before = phase_a['before_boot_id']
    need(ident['boot_id'] != before and ident['journal_boot_ids'] == [
        before.replace('-', ''), ident['boot_id'].replace('-', '')], 'boot_chain_refused')
    need(ident['machine_id'] == phase_a['machine_id']
         and ident['root_filesystem'] == phase_a['root_filesystem']
         and ident['host_public_keys'] == phase_a['host_public_keys'], 'guest_identity_changed')
    need(receipt['marker']['ino'] == phase_a['marker']['ino'], 'marker_inode_changed')
    need(receipt['verify_cloud_init_boot'] == 'disabled_proved'
         and receipt['detector'].get('class') == 'local_provable', 'product_detector_refused')
    need(receipt['profile'] == phase_a['profile'], 'profile_changed')


def require_stage_profile(root):
    """For the r21 stage wrapper: readiness ran in the attested after-reboot boot."""
    root = Path(root)
    attest = json.loads(private_file(root / (NAMES['attest'] + '.json')))
    ready = json.loads(private_file(root / 'readiness.json'))
    if str(attest.get('vm','')).endswith('-r37'):
        import runpy
        try:
            return runpy.run_path(str(Path(__file__).with_name('initrd-normal-boot-profile-r37.py')))[
                'require_profile'](root,attest,ready)
        except Exception as error:
            raise Refused('third_boot_attestation_unavailable_or_refused') from error
    if str(attest.get('vm','')).endswith('-r38'):
        import runpy
        try:
            return runpy.run_path(str(Path(__file__).with_name('initrd-normal-boot-profile-r38.py')))[
                'require_profile'](root,attest,ready)
        except Exception as error:
            raise Refused('third_boot_attestation_unavailable_or_refused') from error
    if str(attest.get('vm','')).endswith('-r39'):
        import runpy
        try:
            return runpy.run_path(str(Path(__file__).with_name('initrd-normal-boot-profile-r39.py')))[
                'require_profile'](root,attest,ready)
        except Exception as error:
            raise Refused('third_boot_attestation_unavailable_or_refused') from error
    if str(attest.get('vm','')).endswith('-r40'):
        import runpy
        try:
            return runpy.run_path(str(Path(__file__).with_name('initrd-normal-boot-profile-r40.py')))[
                'require_profile'](root,attest,ready)
        except Exception as error:
            raise Refused('third_boot_attestation_unavailable_or_refused') from error
    if str(attest.get('vm','')).endswith('-r41'):
        import runpy
        try:
            return runpy.run_path(str(Path(__file__).with_name('initrd-normal-boot-profile-r41.py')))[
                'require_profile'](root,attest,ready)
        except Exception as error:
            raise Refused('third_boot_attestation_unavailable_or_refused') from error
    if str(attest.get('vm','')).endswith('-r42'):
        import runpy
        try:
            return runpy.run_path(str(Path(__file__).with_name('initrd-normal-boot-profile-r42.py')))[
                'require_profile'](root,attest,ready)
        except Exception as error:
            raise Refused('third_boot_attestation_unavailable_or_refused') from error
    if str(attest.get('vm','')).endswith('-r43'):
        import runpy
        try:
            return runpy.run_path(str(Path(__file__).with_name('initrd-normal-boot-profile-r43.py')))[
                'require_profile'](root,attest,ready)
        except Exception as error:
            raise Refused('third_boot_attestation_unavailable_or_refused') from error
    if str(attest.get('vm',''))=='aegis-b02-native39-20261101-r44':
        import runpy
        try:
            return runpy.run_path(str(Path(__file__).with_name('initrd-normal-boot-profile-r44.py')))[
                'require_profile'](root,attest,ready)
        except Exception as error:
            raise Refused('third_boot_attestation_unavailable_or_refused') from error
    need(attest.get('schema') == RECORD_SCHEMA and attest.get('status') == 'attested_disabled_by_marker'
         and re.fullmatch(r'[0-9a-f-]{36}', str(attest.get('after_boot_id')))
         and ready.get('boot_id') == attest['after_boot_id']
         and attest.get('before_boot_id') != attest['after_boot_id']
         and re.fullmatch(r'aegis-b02-native39-[0-9]{8}-r(?:2[1-9]|3[0-6])', str(attest.get('vm')))
         and ready.get('vm') == attest['vm']
         and re.fullmatch(r'[0-9a-f]{40}', str(attest.get('source_sha')))
         and ready.get('source_sha') == attest['source_sha'],
         'readiness_must_run_in_the_attested_marker_boot')
    return attest['after_boot_id']


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('step', choices=('phase-a', 'phase-b', 'restart', 'attest', 'final-loop'))
    parser.add_argument('--binding', required=True)
    args = parser.parse_args()
    os.umask(0o077)
    binding = load_binding(args.binding)
    if args.step == 'final-loop':
        print(json.dumps({'final_requirement_loop_ended': hostagent_final_loop(args.binding)}))
        return
    {'phase-a': run_phase_a, 'phase-b': run_phase_b, 'restart': run_restart,
     'attest': run_attest}[args.step](binding)


if __name__ == '__main__':
    main()
