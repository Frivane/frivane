#!/usr/bin/env python3
"""Explicit third-boot guest component, after the unchanged marker attestation.

The host must bind these bytes, all FILES and the preceding marker receipt,
keep its detached Stop/floor watcher armed, then acquire the cohort timing
lock after these boot-preparation phases (the host rejects existing locks).
This worker grants no native39, installed AUTO or release acceptance. It is
not yet wired into the independently reviewed native admission recipe.
"""
import hashlib
import pwd
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys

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

SCHEMA = 'aegis_r44_initrd_normal_boot_guest_v1'
FILES = ('install.sh', 'scripts/lib/aegis_initrd_policy.py',
         'scripts/lib/aegis_initrd_classic.py', 'scripts/lib/aegis_auto_foreign_policy.py',
         'scripts/lib/aegis_auto_ufw_pins.json',
         'scripts/qa/auto-native/cloud-init-marker-guest-r21.py')
EXECUTION = Path('/var/lib/aegis-qa-execution')
STEP_SHA256 = globals().get('STEP_SHA256')
UUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z')


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def validate_arguments(args):
    need(type(args) is dict and type(args.get('source_sha')) is str and
         re.fullmatch('[0-9a-f]{40}', args['source_sha']) and
         args.get('checkout') == (QA_GUEST_HOME + '/aegis') and
         type(args.get('files')) is dict and set(args['files']) == set(FILES) and
         all(type(value) is str and re.fullmatch('[0-9a-f]{64}', value)
             for value in args['files'].values()), 'exact_source_binding_required')


def source_stage(args):
    """Copy only a finite verified source roster into private execution storage."""
    validate_arguments(args)
    bodies = {}
    for name in FILES:
        path = Path(args['checkout']) / name
        info = path.lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 2 << 20,
             'bound_source_not_regular:' + name)
        with path.open('rb') as stream:
            raw = stream.read((2 << 20) + 1)
        need(len(raw) == info.st_size and digest(raw) == args['files'][name],
             'bound_source_changed:' + name)
        bodies[name] = raw
    # Parents are fixed, root-owned and never repaired through an alias.
    for parent in reversed((EXECUTION, *EXECUTION.parents)):
        if not parent.exists() and parent == EXECUTION:
            parent.mkdir(mode=0o700)
        info = parent.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and
             not info.st_mode & 0o022, 'untrusted_execution_ancestry')
    root = EXECUTION / ('initrd-source-' + args['source_sha'])
    need(not root.exists() and not root.is_symlink(), 'source_stage_already_exists')
    root.mkdir(mode=0o700)
    for name, raw in bodies.items():
        target = root / name
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o500)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return root


def load_source(args, *, create=False):
    validate_arguments(args)
    root = source_stage(args) if create else EXECUTION / ('initrd-source-' + args['source_sha'])
    for name in FILES:
        path = root / name
        for parent in (path, *path.parents):
            info = parent.lstat()
            need(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022 and
                 (stat.S_ISREG(info.st_mode) if parent == path else stat.S_ISDIR(info.st_mode)),
                 'private_source_metadata_changed')
        need(digest(path.read_bytes()) == args['files'][name], 'private_source_changed:' + name)
    sys.path.insert(0, str(root / 'scripts/lib'))
    import aegis_initrd_policy as policy
    need(Path(policy.__file__).resolve() == root / 'scripts/lib/aegis_initrd_policy.py',
         'policy_import_generation_differs')
    path = root / FILES[-1]
    spec = importlib.util.spec_from_file_location('aegis_bound_marker_guest', path)
    marker = importlib.util.module_from_spec(spec); spec.loader.exec_module(marker)
    return root, policy, marker


def check_boot_chain(before, after):
    need(type(before) is dict and type(after) is dict, 'boot_identity_shape')
    prior = before.get('journal_boot_ids')
    current = after.get('journal_boot_ids')
    need(type(prior) is list and len(prior) == 2 and len(set(prior)) == 2 and
         all(type(value) is str and re.fullmatch('[0-9a-f]{32}', value) for value in prior) and
         type(before.get('boot_id')) is str and UUID.fullmatch(before['boot_id']) and
         type(after.get('boot_id')) is str and UUID.fullmatch(after['boot_id']) and
         before.get('boot_id', '').replace('-', '') == prior[-1] and
         after['boot_id'].replace('-', '') not in prior and
         current == prior + [after['boot_id'].replace('-', '')], 'exact_third_normal_boot_required')
    for field in ('machine_id', 'root_filesystem', 'host_public_keys', 'kernel', 'cloud_init_version'):
        need(field in before and before[field] == after.get(field), 'guest_identity_changed:' + field)


def marker_facts(policy):
    path = Path('/etc/cloud/cloud-init.disabled'); info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and
         info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o644 and info.st_size == 0,
         'marker_identity_changed')
    need(policy.verify_cloud_init_boot({}) == 'disabled_proved', 'disabled_cloud_profile_unproved')
    return dict(device=info.st_dev, inode=info.st_ino, ctime_ns=info.st_ctime_ns)


def build_boot_policy(step, root, backend):
    need(backend in ('classic', 'dracut'), 'unsupported_boot_backend')
    preparation = None
    if backend == 'classic':
        preparation = json.loads(step._execute('explicit_classic_preparation',
            ['bash', str(root / 'install.sh'), 'initrd-policy', 'prepare-classic', '--opt-in'], 90, (0,)))
        need(type(preparation) is dict and preparation.get('phase') in ('prepared', 'not_needed'),
             'classic_preparation_did_not_complete')
    result = json.loads(step._execute('explicit_boot_policy',
        ['bash', str(root / 'install.sh'), 'initrd-policy', 'apply', '--backend', backend, '--opt-in'],
        450, (0,)))
    need(result.get('status') == 'reboot_required', 'apply_did_not_require_reboot')
    return result, preparation


def boot_backend(step):
    """Reviewed backend per host: arm64 classic; amd64 Noble classic, else dracut."""
    machine = os.uname().machine
    need(machine in ('aarch64', 'x86_64'), 'unsupported_boot_backend')
    if machine == 'aarch64':
        return 'classic'
    versions = re.findall(r'(?m)^VERSION_ID="([0-9.]+)"$', step.read('/etc/os-release').decode('ascii'))
    need(len(versions) == 1 and versions[0] in ('24.04', '26.04'), 'unsupported_boot_backend')
    # Ubuntu 24.04 amd64 uses its separately reviewed initramfs-tools profile.
    return 'classic' if versions[0] == '24.04' else 'dracut'


def owner_proof(policy, *, boot=False):
    owner = policy.decode(policy.trusted_read(policy.MANIFEST))
    profile = policy.owner_profile(owner)
    need(owner.get('phase') in ('awaiting_reboot', 'active') and not owner.get('deny_reason') and
         type(owner.get('images')) is dict and 0 < len(owner['images']) <= 4,
         'boot_owner_unproved')
    policy.verify_ownership(owner)
    proofs = {}
    for kernel, expected in owner['images'].items():
        need(type(kernel) is str and policy.KERNEL.fullmatch(kernel), 'owner_kernel_shape')
        proof = policy.verify_profile(kernel, '/boot/initrd.img-' + kernel,
            boot=boot and kernel == os.uname().release, profile=profile)
        need(proof['initrd_sha256'] == expected['sha256'] and proof['build_nonce'] == expected['nonce'],
             'owner_image_changed')
        proofs[kernel] = {key: proof[key] for key in
            ('initrd_sha256', 'build_nonce', 'archive_projection_sha256', 'boot_profile')}
    need(os.uname().release in proofs, 'running_kernel_missing')
    return dict(profile=profile, images=proofs, applied_boot_id=owner['applied_boot_id'])


def main(argv):
    need(len(argv) == 2 and argv[0] in ('prepare', 'reboot', 'attest'), 'phase_arguments_required')
    need(os.geteuid() == 0, 'root_required')
    phase, args = argv[0], json.loads(argv[1])
    record = dict(schema=SCHEMA, phase=phase, step_sha256=STEP_SHA256,
        release_acceptance=False, installed_auto_acceptance=False, native39_acceptance=False)
    step = None
    try:
        root, policy, marker = load_source(args, create=phase == 'prepare')
        step = marker.Step(phase, checkout=str(root))
        current = marker.identity(step)
        record.update(source_sha=args['source_sha'], identity=current, marker=marker_facts(policy))
        if phase == 'prepare':
            before = args['marker_identity']
            need(current == before and len(current['journal_boot_ids']) == 2,
                 'must_prepare_in_attested_marker_boot')
            backend = boot_backend(step)
            result, record['classic_preparation'] = build_boot_policy(step, root, backend)
            record['owner'] = owner_proof(policy)
            need(record['owner']['applied_boot_id'] == current['boot_id'], 'apply_boot_identity_differs')
            record['status'] = 'networkless_initrd_reboot_pending'
        else:
            prepared = args['prepared']
            need(prepared.get('schema') == SCHEMA and prepared.get('phase') == 'prepare' and
                 prepared.get('status') == 'networkless_initrd_reboot_pending' and
                 prepared.get('source_sha') == args['source_sha'] and
                 prepared.get('step_sha256') == STEP_SHA256 and record['marker'] == prepared['marker'],
                 'bound_preparation_receipt_required')
            if phase == 'reboot':
                need(current == prepared['identity'] and owner_proof(policy) == prepared['owner'],
                     'prepared_boot_or_image_changed')
                record.update(status='normal_reboot_requested', final=False)
                print(json.dumps(record), flush=True)
                step.guide(marker.USER_GUIDE_REBOOT[0], timeout=30)
                record['status'] = 'reboot_command_returned'
            else:
                check_boot_chain(prepared['identity'], current)
                record['owner'] = owner_proof(policy, boot=True)
                need(record['owner'] == prepared['owner'], 'boot_image_generation_changed')
                record['status'] = 'networkless_boot_component_verified'
        record['commands'] = step.commands
    except Exception as error:
        record['commands'] = step.commands if step is not None else []
        record.update(status='refused', reason=str(error)[:300], error_class=type(error).__name__)
        print(json.dumps(record), flush=True)
        raise SystemExit(1)
    record['final'] = True
    print(json.dumps(record), flush=True)


if __name__ == '__main__':
    main(sys.argv[1:])
