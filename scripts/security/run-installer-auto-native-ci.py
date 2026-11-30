"""Verification only: owned disposable Linux CI filesystem tests, never install/capture."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

SELECTION_SHA256 = '90cff3871dcfeff01d9c53888332a87030e39a7d43fc526777eff20333e00058'
COHORT_RECEIPT_SHA256 = '55ae6262e1b472306e243066b3d5c88e42c6da3204f1361e74eed60d90ab2e3b'

MODULES = ('profile_auto', 'profile_auto_transaction', 'profile_auto_transaction_cli',
           'profile_auto_capture', 'profile_auto_render', 'profile_auto_prepare',
           'profile_auto_publication', 'profile_auto_runtime_publication',
           'profile_auto_stage_authority', 'profile_auto_namespace', 'profile_auto_backend',
           'profile_auto_prepare_admission', 'profile_auto_store_context',
           'profile_auto_state_publication', 'profile_auto_state_context',
           'profile_auto_backend_integration_tests')
SOURCES = ['aegis-client/src/' + name + '.rs' for name in MODULES] + [
    'aegis-client/src/main.rs', 'aegis-client/src/profile.rs', 'aegis-client/Cargo.toml',
    'aegis-core/src/config_types.rs', 'aegis-client/src/config.rs', 'Cargo.toml', 'Cargo.lock',
    'scripts/security/run-installer-auto-native-ci.py',
    'scripts/security/installer-auto-native-selection.json']


def refuse(code):
    raise RuntimeError(code)


def regular(path, limit, admission_receipt=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if admission_receipt is not None:
            # Descriptor observed BEFORE the unchanged admission gate; no path
            # or file contents are included in this numeric/class projection.
            save(admission_receipt, {'schema': 1, 'descriptor_fstat_observed': True,
                'is_regular': stat.S_ISREG(info.st_mode), 'size_bytes': info.st_size,
                'link_count': info.st_nlink, 'limit_bytes': limit,
                'regular_gate_would_admit': stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= limit})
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
    """Own leader PID until group closure, including every exception path."""
    out, err = directory / (label + '.stdout'), directory / (label + '.stderr')
    fds = []
    proc = None
    reaped = False
    custody_lost = False
    closed = False
    failure = None
    returncode = None
    interrupted = False
    prior_handlers = {}

    def interrupted_signal(signum, frame):
        nonlocal interrupted
        # Defer interruption into the owned control loop; a second signal
        # cannot escape its finally and abandon an unreaped child.
        interrupted = True

    def observe():
        nonlocal custody_lost
        try:
            result = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except ChildProcessError:
            custody_lost = True
            raise
        if result is not None and result.si_pid != proc.pid:
            custody_lost = True
            refuse('owned_process_identity_changed')
        return result

    def group_identity():
        # Only while direct child remains un-reaped and waitid establishes
        # custody; no signalling a previously reaped/reusable PID or PGID.
        if reaped or custody_lost:
            refuse('owned_process_custody_lost')
        if os.getpgid(proc.pid) != proc.pid or os.getsid(proc.pid) != proc.pid:
            refuse('owned_process_group_identity_changed')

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

    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            prior_handlers[signum] = signal.signal(signum, interrupted_signal)
        for path in (out, err):
            fds.append(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=fds[0], stderr=fds[1],
                                env=env, start_new_session=True)
        # Encompassing finally applies immediately after successful Popen.
        cutoff = time.monotonic() + seconds
        while True:
            if interrupted:
                refuse('owned_interrupted')
            if observe() is not None:
                break
            group_identity()
            if sum(path.stat().st_size for path in (out, err)) > limit:
                refuse('output_limit')
            if time.monotonic() >= cutoff:
                refuse('deadline')
            time.sleep(0.01)
        if sum(path.stat().st_size for path in (out, err)) > limit:
            refuse('output_limit')
        if members():
            refuse('owned_descendants_unclosed')
    except BaseException as error:
        failure = error
    finally:
        for fd in fds:
            try:
                os.close(fd)
            except BaseException:
                if failure is None:
                    failure = RuntimeError('owned_output_close_failed')
        if interrupted and failure is None:
            failure = RuntimeError('owned_interrupted')
        if proc is not None:
            cleanup_end = time.monotonic() + 10
            signalled = False
            while time.monotonic() < cleanup_end and not reaped and not custody_lost:
                try:
                    terminal = observe()
                    group_identity()
                    # Active /proc/output observation faults must not prevent
                    # signalling a still-owned, unreaped group. Establish child
                    # and PGID custody first, then kill BEFORE optional reads.
                    if failure is not None and not signalled:
                        os.killpg(proc.pid, signal.SIGKILL)
                        signalled = True
                    try:
                        descendants = members()
                    except BaseException:
                        if failure is None:
                            failure = RuntimeError('owned_cleanup_observation_failed')
                        if not signalled:
                            os.killpg(proc.pid, signal.SIGKILL)
                            signalled = True
                        terminal = observe()
                        # Group closure remains unproved, therefore cannot
                        # PASS; nevertheless reap the killed owned leader.
                        if terminal is not None:
                            waited, status = os.waitpid(proc.pid, os.WNOHANG)
                            if waited == proc.pid:
                                reaped = True
                                proc.returncode = os.waitstatus_to_exitcode(status)
                                break
                            if waited != 0:
                                custody_lost = True
                                break
                        raise
                    if failure is not None or terminal is None or descendants:
                        if not signalled:
                            # Retained leader proves PID/SID cannot be reused.
                            os.killpg(proc.pid, signal.SIGKILL)
                            signalled = True
                        terminal = observe()
                        descendants = members()
                    if terminal is not None and not descendants:
                        # Reap exactly once AFTER group closure evidence. Never
                        # inspect/signal by this PID once waitpid releases it.
                        waited, status = os.waitpid(proc.pid, os.WNOHANG)
                        if waited == proc.pid:
                            reaped = True
                            returncode = os.waitstatus_to_exitcode(status)
                            proc.returncode = returncode
                            closed = True
                            break
                        if waited != 0:
                            custody_lost = True
                            break
                except ChildProcessError:
                    custody_lost = True
                    break
                except BaseException:
                    # An interrupt or observation fault cannot bypass cleanup
                    # or become PASS. Retry only cleanup under its ORIGINAL
                    # finite deadline; never reset test/custody budgets.
                    if failure is None:
                        failure = RuntimeError('owned_cleanup_observation_failed')
                try:
                    time.sleep(0.01)
                except BaseException:
                    if failure is None:
                        failure = RuntimeError('owned_cleanup_interrupted')
            if not closed:
                failure = RuntimeError('owned_process_unclosed')
        for signum, previous in prior_handlers.items():
            signal.signal(signum, previous)
    if interrupted and failure is None:
        failure = RuntimeError('owned_interrupted')
    if failure is not None:
        raise failure
    if not closed or not reaped or custody_lost or returncode != 0:
        refuse('command_failed_or_unclosed')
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


def parse_compiled_list(raw):
    values = []
    for line in raw.decode('utf-8').splitlines():
        if not line or re.fullmatch(r'[0-9]+ tests?, [0-9]+ benchmarks?', line):
            continue
        if not line.endswith(': test'):
            refuse('native_list_format_refused')
        name = line[:-6]
        if not re.fullmatch(r'[A-Za-z0-9_:]+', name):
            refuse('native_list_name_refused')
        values.append(name)
    if not values or len(set(values)) != len(values):
        refuse('native_list_empty_or_duplicate')
    return values


def admit_compiled_lists(all_raw, ignored_raw, selection):
    listed = parse_compiled_list(all_raw)
    ignored = parse_compiled_list(ignored_raw)
    tests = selection['tests']
    expected_ignored = selection['include_ignored']
    if len(tests) != 39 or len(set(tests)) != 39 or any(listed.count(name) != 1 for name in tests):
        refuse('exact_native_test_list_mismatch')
    if len(set(expected_ignored)) != len(expected_ignored) or not set(expected_ignored).issubset(tests):
        refuse('ignored_selection_shape_refused')
    if set(ignored).intersection(tests) != set(expected_ignored):
        refuse('exact_ignored_selection_mismatch')
    worker = selection['internal_worker']
    parent = selection['bounded_fifo_parent']
    if listed.count(worker) != 1 or ignored.count(worker) != 1 or worker in tests or worker in expected_ignored:
        refuse('internal_fifo_worker_boundary_refused')
    if listed.count(parent) != 1 or parent not in tests or parent in ignored:
        refuse('bounded_fifo_parent_boundary_refused')


def failure_location(directory, index, active_test):
    """Content-free textual panic location; never a diagnosis of its cause."""
    result = {'log_sha256': {}}
    if type(index) is not int or not 0 <= index < 39 or not isinstance(active_test, str):
        return result
    if re.fullmatch(r'[A-Za-z0-9_:]{1,240}', active_test) is None:
        return result
    admitted = {}
    for stream in ('stderr', 'stdout'):
        try:
            raw = regular(directory / ('test-' + str(index) + '.' + stream), 8 * 1024 * 1024)
        except FileNotFoundError:
            continue
        except Exception:
            # A present nonregular/aliased/oversized/changing log cannot be
            # bypassed by taking a more convenient stream instead.
            return result
        admitted[stream] = raw
        result['log_sha256'][stream] = digest(raw)
    pattern = re.compile(rb"^thread '([^'\r\n]{1,240})'(?: \([0-9]{1,20}\))? panicked at ([A-Za-z0-9_./-]{1,300}):([0-9]{1,10}):([0-9]{1,10}):\r?$", re.MULTILINE)
    allowed = {name.encode('ascii') for name in SOURCES if name.endswith('.rs')}
    matches = []
    for stream in ('stderr', 'stdout'):
        # Iterate on admitted bytes without allocating an unbounded line list.
        for match in pattern.finditer(admitted.get(stream, b'')):
            if match[1] != active_test.encode('ascii'):
                continue
            if match[2] not in allowed:
                return result
            line_number, column = int(match[3]), int(match[4])
            if not 1 <= line_number <= 2147483647 or not 1 <= column <= 2147483647:
                return result
            matches.append({'path': match[2].decode('ascii'), 'line': line_number,
                            'column': column, 'log_stream': stream})
            if len(matches) > 1:
                return result
    if len(matches) == 1:
        result['source_location'] = matches[0]
    return result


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
    selection_raw = regular(Path(args.selection), 32768)
    if digest(selection_raw) != SELECTION_SHA256:
        refuse('exact_selection_generation_required')
    selection = json.loads(selection_raw)
    tests = selection['tests']
    if selection.get('schema') != 'aegis_installer_auto_native_selection_v1' or selection.get('expected_count') != 39 or len(tests) != 39 or len(set(tests)) != 39:
        refuse('exact_selection_required')
    if selection['cohort_schema'] != 'aegis_auto_native_r9_source_binding_v1' or selection['cohort_receipt_sha256'] != COHORT_RECEIPT_SHA256:
        refuse('cohort_binding_required')
    expected_cohort = {'aegis-client/src/' + name + '.rs' for name in MODULES} | {
        'aegis-client/src/main.rs', 'aegis-client/src/profile.rs',
        'aegis-client/src/config.rs', 'aegis-client/Cargo.toml', 'Cargo.lock'}
    if set(selection['source_pins']) != expected_cohort:
        refuse('whole_cohort_binding_required')
    source = {name: digest(regular(Path(name), 4 * 1024 * 1024)) for name in SOURCES}
    if any(source[name] != value for name, value in selection['source_pins'].items()):
        refuse('frozen_r9_cohort_source_changed')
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
        env.update(CARGO_PROFILE_TEST_DEBUG='0', CARGO_PROFILE_DEV_DEBUG='0', CARGO_INCREMENTAL='0')
        out, _ = owned(['cargo', 'test', '--locked', '-p', 'aegis-client', '--bin', 'aegis-client', '--all-features', '--target', hosts[0], '--no-run', '--message-format=json'], directory, 'cargo-build', 1800, 64 * 1024 * 1024, env)
        found = []
        artifact_profiles = []
        for line in regular(out, 64 * 1024 * 1024).splitlines():
            record = json.loads(line)
            if record.get('reason') == 'compiler-artifact' and record.get('target', {}).get('name') == 'aegis-client' and record.get('target', {}).get('kind') == ['bin'] and record.get('profile', {}).get('test') is True and record.get('executable'):
                found.append(record['executable'])
                artifact_profiles.append(record['profile'])
        if len(found) != 1:
            refuse('exact_compiler_test_artifact_required')
        artifact_profile = artifact_profiles[0]
        if type(artifact_profile.get('debuginfo')) is not int or artifact_profile['debuginfo'] != 0 or artifact_profile.get('opt_level') != '0':
            refuse('exact_test_profile_debug0_opt0_required')
        binary = Path(found[0]).absolute()
        if not binary.is_relative_to(directory / 'cargo-target'):
            refuse('artifact_escaped_build_root')
        binary_sha = digest(regular(binary, 512 * 1024 * 1024, directory / 'compiled-test-elf-admission.json'))
        for index, flags in enumerate((['diff', '--quiet'], ['diff', '--cached', '--quiet'])):
            owned(['git', *flags], directory, 'post-clean-' + str(index), 15, 1024 * 1024, env)
        if source != {name: digest(regular(Path(name), 4 * 1024 * 1024)) for name in SOURCES}:
            refuse('source_changed_during_build')
        save(directory / 'build-record.json', {'schema': 1, 'head': head, 'source_pins': source, 'selection_sha256': digest(regular(Path(args.selection), 32768)), 'binary': str(binary), 'binary_sha256': binary_sha, 'compiler_identity_sha256': compiler_sha, 'cargo_identity_sha256': cargo_identity_sha, 'cargo_metadata_sha256': metadata_sha, 'native_target': hosts[0], 'explicit_cargo_target': hosts[0], 'cargo_features': 'all-features', 'locked': True, 'compiler_artifact_profile': artifact_profile, 'requested_build_profile': {'test_debug': '0', 'dev_debug': '0', 'incremental': '0'}})
        print(json.dumps({'status': 'test_artifact_built', 'source_files': len(source), 'head': head}))
        return
    prerequisites()
    record = json.loads(regular(directory / 'build-record.json', 65536))
    if record.get('explicit_cargo_target') not in ('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu') or record.get('explicit_cargo_target') != record.get('native_target'):
        refuse('explicit_native_target_binding_required')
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
    env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', 'TMPDIR': str(root), 'PYTHONDONTWRITEBYTECODE': '1'}
    out, _ = owned([str(sealed), '--list', '--format', 'terse'], root, 'test-list', 30, 2 * 1024 * 1024, env)
    all_list_raw = regular(out, 2 * 1024 * 1024)
    ignored_out, _ = owned([str(sealed), '--list', '--ignored', '--format', 'terse'], root, 'ignored-test-list', 30, 2 * 1024 * 1024, env)
    ignored_list_raw = regular(ignored_out, 2 * 1024 * 1024)
    admit_compiled_lists(all_list_raw, ignored_list_raw, selection)
    # Only after both ACTUAL compiled Rust lists and source/selection bindings
    # are admitted can any selected test case be spawned. Internal ignored
    # FIFO worker is never directly invoked by this controller.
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
        diagnostics = failure_location(root, result.get('active_test_index'), result.get('active_test_name'))
        result['failure_log_sha256'] = diagnostics['log_sha256']
        if 'source_location' in diagnostics:
            result['failure_source_location'] = diagnostics['source_location']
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
