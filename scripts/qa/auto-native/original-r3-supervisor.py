"""Verification only: owned disposable Linux CI filesystem tests, never install/capture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

MODULES = ('profile_auto', 'profile_auto_transaction', 'profile_auto_transaction_cli',
           'profile_auto_capture', 'profile_auto_render', 'profile_auto_prepare',
           'profile_auto_publication', 'profile_auto_runtime_publication',
           'profile_auto_stage_authority', 'profile_auto_namespace', 'profile_auto_backend',
           'profile_auto_prepare_admission', 'profile_auto_store_context',
           'profile_auto_state_publication', 'profile_auto_state_context',
           'profile_auto_backend_integration_tests')
SOURCES = ['aegis-client/src/' + name + '.rs' for name in MODULES] + [
    'aegis-client/src/main.rs', 'aegis-client/src/profile.rs', 'aegis-client/Cargo.toml',
    'aegis-core/src/config.rs', 'Cargo.toml', 'Cargo.lock',
    'scripts/security/run-installer-auto-native-ci.py',
    'scripts/security/installer-auto-native-selection.json']


def refuse(code):
    raise RuntimeError(code)


def regular(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            refuse('input_admission')
        value = stream.read(limit + 1)
        if len(value) != info.st_size or len(value) > limit:
            refuse('input_generation')
        return value


def digest(value):
    return hashlib.sha256(value).hexdigest()


def save(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


def owned(argv, directory, label, seconds, limit, env):
    out, err = directory / (label + '.stdout'), directory / (label + '.stderr')
    fds = [os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600) for p in (out, err)]
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=fds[0], stderr=fds[1],
                            env=env, start_new_session=True)
    for fd in fds:
        os.close(fd)
    cutoff = time.monotonic() + seconds
    failed = None
    # Observe terminal status WITHOUT reaping. The retained leader PID/SID
    # cannot be reused while group custody/closure is checked.
    while True:
        observed = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if observed is not None:
            break
        if sum(p.stat().st_size for p in (out, err)) > limit:
            failed = 'output_limit'
            break
        if time.monotonic() >= cutoff:
            failed = 'deadline'
            break
        time.sleep(0.01)

    def members():
        found = []
        for entry in Path('/proc').iterdir():
            if not entry.name.isdecimal() or int(entry.name) == proc.pid:
                continue
            try:
                text = (entry / 'stat').read_text()
            except FileNotFoundError:
                continue
            fields = text[text.rindex(')') + 2:].split()
            if len(fields) < 4:
                refuse('owned_process_observation_invalid')
            if int(fields[2]) == proc.pid and int(fields[3]) == proc.pid:
                found.append(int(entry.name))
        return found

    descendants = members()
    if descendants and failed is None:
        failed = 'owned_descendants_unclosed'
    if failed:
        # The direct leader remains unreaped while signalling its owned group.
        os.killpg(proc.pid, signal.SIGKILL)
        cleanup_end = time.monotonic() + 10
        while time.monotonic() < cleanup_end:
            observed = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if observed is not None and not members():
                break
            time.sleep(0.01)
        else:
            refuse('owned_process_unclosed')
    if members():
        refuse('owned_process_unclosed')
    proc.wait(timeout=10)
    if failed:
        refuse(failed)
    if sum(p.stat().st_size for p in (out, err)) > limit:
        refuse('output_limit')
    if proc.returncode != 0:
        refuse('command_failed')
    return out, err


def prerequisites():
    if sys.platform != 'linux' or os.geteuid() != 0:
        refuse('root_linux_required')
    status = Path('/proc/self/status').read_text()
    caps = next((line.split()[1] for line in status.splitlines() if line.startswith('CapEff:')), None)
    if caps is None or not int(caps, 16) & (1 << 12):
        refuse('cap_net_admin_missing')
    if not Path('/run/systemd/system').is_dir() or not Path('/proc/net/if_inet6').exists():
        refuse('systemd_or_ipv6_missing')
    try:
        tun = Path('/dev/net/tun').stat()
    except FileNotFoundError:
        refuse('real_tun_node_missing')
    if not stat.S_ISCHR(tun.st_mode) or (os.major(tun.st_rdev), os.minor(tun.st_rdev)) != (10, 200):
        refuse('real_tun_node_missing')
    required = ('ip', 'iptables', 'ip6tables', 'curl', 'getent', 'python3', 'systemctl', 'systemd-run', 'timeout')
    if any(shutil.which(name) is None for name in required):
        refuse('host_command_missing')
    tmp = Path('/tmp').stat()
    if tmp.st_uid != 0 or not stat.S_ISDIR(tmp.st_mode) or not tmp.st_mode & stat.S_ISVTX:
        refuse('trusted_tmp_ancestor_missing')
    # This preflight reads only host state. Actual frozen Rust component tests
    # exercise ownership, O_TMPFILE/linkat/renameat2/procfs on their real mounts.


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=('preflight', 'build', 'run'))
    parser.add_argument('--directory')
    parser.add_argument('--selection', default='scripts/security/installer-auto-native-selection.json')
    args = parser.parse_args()
    if os.environ.get('AEGIS_AUTO_DISPOSABLE_CI') != 'github-hosted':
        refuse('disposable_ci_boundary_missing')
    if args.mode == 'preflight':
        prerequisites()
        print(json.dumps({'status': 'prerequisites_present', 'native_tests_run': 0}))
        return
    directory = Path(args.directory).absolute()
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        refuse('private_directory_required')
    selection = json.loads(regular(Path(args.selection), 32768))
    tests = selection['tests']
    if selection.get('schema') != 'aegis_installer_auto_native_selection_v1' or selection.get('expected_count') != 37 or len(tests) != 37 or len(set(tests)) != 37:
        refuse('exact_selection_required')
    source = {name: digest(regular(Path(name), 4 * 1024 * 1024)) for name in SOURCES}
    env = {k: os.environ[k] for k in ('PATH', 'HOME', 'CARGO_HOME', 'RUSTUP_HOME') if k in os.environ}
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    if args.mode == 'build':
        if os.geteuid() == 0:
            refuse('build_as_nonroot_required')
        # Exact committed clean checkout, not private proposal artifacts.
        for flags in (['diff', '--quiet'], ['diff', '--cached', '--quiet']):
            owned(['git', *flags], directory, 'clean-' + str(len(flags)), 15, 1024 * 1024, env)
        for index, name in enumerate(SOURCES):
            out, _ = owned(['git', 'show', 'HEAD:' + name], directory, 'source-' + str(index), 15, 8 * 1024 * 1024, env)
            if digest(regular(out, 4 * 1024 * 1024)) != source[name]:
                refuse('committed_source_mismatch')
        out, _ = owned(['git', 'rev-parse', 'HEAD'], directory, 'head', 15, 1024, env)
        head = regular(out, 1024).decode().strip()
        out, _ = owned(['rustc', '-vV'], directory, 'rustc', 15, 32768, env)
        compiler_raw = regular(out, 32768)
        compiler_sha = digest(compiler_raw)
        hosts = [line.split(': ', 1)[1] for line in compiler_raw.decode().splitlines() if line.startswith('host: ')]
        if hosts not in (['x86_64-unknown-linux-gnu'], ['aarch64-unknown-linux-gnu']):
            refuse('native_linux_compiler_required')
        out, _ = owned(['cargo', '-V'], directory, 'cargo-version', 15, 32768, env)
        cargo_identity_sha = digest(regular(out, 32768))
        out, _ = owned(['cargo', 'metadata', '--locked', '--all-features', '--format-version=1', '--filter-platform', hosts[0]], directory, 'cargo-metadata', 300, 32 * 1024 * 1024, env)
        metadata_sha = digest(regular(out, 32 * 1024 * 1024))
        env['CARGO_TARGET_DIR'] = str(directory / 'cargo-target')
        out, _ = owned(['cargo', 'test', '--locked', '-p', 'aegis-client', '--bin', 'aegis-client', '--all-features', '--no-run', '--message-format=json'], directory, 'cargo-build', 1800, 64 * 1024 * 1024, env)
        found = []
        for line in regular(out, 64 * 1024 * 1024).splitlines():
            record = json.loads(line)
            if record.get('reason') == 'compiler-artifact' and record.get('target', {}).get('name') == 'aegis-client' and record.get('target', {}).get('kind') == ['bin'] and record.get('profile', {}).get('test') is True and record.get('executable'):
                found.append(record['executable'])
        if len(found) != 1:
            refuse('exact_compiler_test_artifact_required')
        binary = Path(found[0]).absolute()
        if not binary.is_relative_to(directory / 'cargo-target'):
            refuse('artifact_escaped_build_root')
        binary_sha = digest(regular(binary, 512 * 1024 * 1024))
        for index, flags in enumerate((['diff', '--quiet'], ['diff', '--cached', '--quiet'])):
            owned(['git', *flags], directory, 'post-clean-' + str(index), 15, 1024 * 1024, env)
        if source != {name: digest(regular(Path(name), 4 * 1024 * 1024)) for name in SOURCES}:
            refuse('source_changed_during_build')
        save(directory / 'build-record.json', {'schema': 1, 'head': head, 'source_pins': source, 'selection_sha256': digest(regular(Path(args.selection), 32768)), 'binary': str(binary), 'binary_sha256': binary_sha, 'compiler_identity_sha256': compiler_sha, 'cargo_identity_sha256': cargo_identity_sha, 'cargo_metadata_sha256': metadata_sha, 'native_target': hosts[0], 'cargo_features': 'all-features', 'locked': True})
        print(json.dumps({'status': 'test_artifact_built', 'source_files': len(source), 'head': head}))
        return
    prerequisites()
    record = json.loads(regular(directory / 'build-record.json', 65536))
    if record.get('schema') != 1 or record['source_pins'] != source or record['selection_sha256'] != digest(regular(Path(args.selection), 32768)):
        refuse('build_source_binding_changed')
    binary = Path(record['binary'])
    if not binary.is_absolute() or not binary.is_relative_to(directory / 'cargo-target'):
        refuse('artifact_path_refused')
    data = regular(binary, 512 * 1024 * 1024)
    if digest(data) != record['binary_sha256'] or not data.startswith(b'\x7fELF'):
        refuse('native_artifact_binding_refused')
    root = Path(tempfile.mkdtemp(prefix='aegis-auto-fs-owned-', dir='/tmp'))
    os.chmod(root, 0o700)
    sealed = root / 'actual-client-test'
    fd = os.open(sealed, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    del data
    if digest(regular(sealed, 512 * 1024 * 1024)) != record['binary_sha256']:
        refuse('sealed_artifact_binding_refused')
    env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/nonexistent', 'TMPDIR': str(root), 'PYTHONDONTWRITEBYTECODE': '1'}
    out, _ = owned([str(sealed), '--list', '--format', 'terse'], root, 'test-list', 30, 2 * 1024 * 1024, env)
    listed = [line[:-6] for line in regular(out, 2 * 1024 * 1024).decode().splitlines() if line.endswith(': test')]
    if any(listed.count(name) != 1 for name in tests):
        refuse('exact_native_test_list_mismatch')
    cutoff = time.monotonic() + 700
    passed = 0
    result = {'schema': 1, 'status': 'running', 'head': record['head'], 'binary_sha256': record['binary_sha256'], 'test_count': len(tests), 'passed': 0, 'release_acceptance': False}
    try:
        for index, name in enumerate(tests):
            result['active_test_index'] = index
            result['active_test_name'] = name
            remaining = cutoff - time.monotonic()
            if remaining <= 0:
                refuse('suite_deadline')
            argv = [str(sealed), name, '--exact', '--test-threads=1', '--nocapture']
            if name in selection['include_ignored']:
                argv.append('--include-ignored')
            out, _ = owned(argv, root, 'test-' + str(index), min(60, remaining), 8 * 1024 * 1024, env)
            text = regular(out, 8 * 1024 * 1024).decode(errors='replace')
            if 'test result: ok. 1 passed; 0 failed; 0 ignored;' not in text:
                refuse('exact_native_result_mismatch')
            passed += 1
        result['status'] = 'pass_filesystem_only'
    except Exception:
        result['status'] = 'failed_or_incomplete'
        raise
    finally:
        result['passed'] = passed
        save(root / 'aggregate-receipt.json', result)
        print(json.dumps(result, sort_keys=True))
    # Root-owned stage/logs retained in unique disposable runner filesystem;
    # no broad cleanup, deletion of stages or unrelated runner paths.


if __name__ == '__main__':
    try:
        main()
    except (Exception, KeyboardInterrupt) as error:
        code = str(error) if isinstance(error, RuntimeError) and str(error).replace('_', '').isalnum() and len(str(error)) <= 80 else 'invalid_or_failed'
        print(json.dumps({'status': code, 'release_acceptance': False}), file=sys.stderr)
        raise SystemExit(1)
