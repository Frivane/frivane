"""Prepared Linux verification: actual ELF listings, no selected test execution."""
import argparse
import copy
import types
import json
import os
from pathlib import Path
import stat

RUNNER_SHA256 = 'c9d8ef0ddac04b6491a82a4ff16700ca16bbe4a919c25119e8e2bd43d83aeffa'
SELECTION_SHA256 = '13bf7427aa21de57641a34c9e1cc7fd2b6f35d33949ebb1dbbee383514bd12c2'


def change_line(raw, name, operation):
    expected = (name + ': test').encode('ascii')
    lines = raw.splitlines(keepends=True)
    positions = [i for i, line in enumerate(lines) if line.rstrip(b'\r\n') == expected]
    assert len(positions) == 1
    i = positions[0]
    if operation == 'remove':
        del lines[i]
    elif operation == 'duplicate':
        lines.insert(i, lines[i])
    else:
        raise AssertionError('unknown fixture mutation')
    return b''.join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--runner', required=True)
    parser.add_argument('--selection', required=True)
    parser.add_argument('--build-directory', required=True)
    parser.add_argument('--receipt-directory', required=True)
    args = parser.parse_args()
    if os.name != 'posix' or not Path('/proc/self/stat').is_file() or os.uname().sysname != 'Linux':
        raise RuntimeError('actual_linux_required')
    runner_path = Path(args.runner).absolute()
    # Admit the recipe's exact controller before importing any executable code.
    import hashlib
    fd = os.open(runner_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 262144:
            raise RuntimeError('runner_admission_refused')
        raw = stream.read(262145)
    if len(raw) != info.st_size or hashlib.sha256(raw).hexdigest() != RUNNER_SHA256:
        raise RuntimeError('exact_r9_runner_required')
    runner = types.ModuleType('actual_r9_controller')
    # Execute exactly the already-read, admitted bytes; no import-path reopen.
    exec(compile(raw, '<pinned-actual-r9-controller>', 'exec'), runner.__dict__)
    runner.prerequisites()  # Fail closed: real root/Linux host prerequisites, no skip.
    selection_raw = runner.regular(Path(args.selection), 32768)
    if runner.digest(selection_raw) != SELECTION_SHA256:
        runner.refuse('exact_selection_required')
    selection = json.loads(selection_raw)
    if len(selection['tests']) != 39 or len(selection['include_ignored']) != 4:
        runner.refuse('exact_selection_shape_refused')
    source = {name: runner.digest(runner.regular(Path(name), 4 * 1024 * 1024))
              for name in runner.SOURCES}
    if any(source[name] != expected for name, expected in selection['source_pins'].items()):
        runner.refuse('frozen_r9_cohort_source_changed')
    directory = Path(args.build_directory).absolute()
    directory_info = directory.lstat()
    if not stat.S_ISDIR(directory_info.st_mode) or directory_info.st_mode & 0o077:
        runner.refuse('private_build_directory_required')
    record = json.loads(runner.regular(directory / 'build-record.json', 65536))
    if record.get('schema') != 1 or record['source_pins'] != source or record['selection_sha256'] != SELECTION_SHA256:
        runner.refuse('actual_build_source_binding_required')
    if record.get('explicit_cargo_target') not in ('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu') or record.get('explicit_cargo_target') != record.get('native_target'):
        runner.refuse('explicit_native_target_binding_required')
    binary = Path(record['binary'])
    if not binary.is_absolute() or not binary.is_relative_to(directory / 'cargo-target'):
        runner.refuse('actual_build_artifact_path_refused')
    data = runner.regular(binary, 512 * 1024 * 1024)
    if runner.digest(data) != record['binary_sha256'] or not data.startswith(b'\x7fELF'):
        runner.refuse('actual_compiled_elf_binding_required')
    receipt_directory = Path(args.receipt_directory).absolute()
    if receipt_directory.parent != Path('/tmp'):
        runner.refuse('root_owned_receipt_under_sticky_tmp_required')
    receipt_directory.mkdir(mode=0o700, exist_ok=False)
    sealed = receipt_directory / 'actual-list-only-test-elf'
    sealed_fd = os.open(sealed, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
    with os.fdopen(sealed_fd, 'wb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    del data
    if runner.digest(runner.regular(sealed, 512 * 1024 * 1024)) != record['binary_sha256']:
        runner.refuse('sealed_compiled_elf_binding_required')
    env = {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
           'TMPDIR': str(receipt_directory),
           'PYTHONDONTWRITEBYTECODE': '1'}
    all_out, _ = runner.owned([str(sealed), '--list', '--format', 'terse'],
                             receipt_directory, 'actual-all-list', 30, 2 * 1024 * 1024, env)
    ignored_out, _ = runner.owned([str(sealed), '--list', '--ignored', '--format', 'terse'],
                                 receipt_directory, 'actual-ignored-list', 30, 2 * 1024 * 1024, env)
    all_raw = runner.regular(all_out, 2 * 1024 * 1024)
    ignored_raw = runner.regular(ignored_out, 2 * 1024 * 1024)
    # Untouched actual outputs stay in the owned receipt directory, 0600.
    runner.admit_compiled_lists(all_raw, ignored_raw, selection)
    controls = []

    def refuses(label, all_value, ignored_value, selected, expected):
        try:
            runner.admit_compiled_lists(all_value, ignored_value, selected)
        except RuntimeError as error:
            if str(error) != expected:
                raise AssertionError('unexpected refusal classification') from None
        else:
            raise AssertionError('negative compiled-list control accepted')
        controls.append({'control': label, 'refusal': expected})

    refuses('zero-all', b'0 tests, 0 benchmarks\n', ignored_raw, selection,
            'native_list_empty_or_duplicate')
    refuses('zero-ignored', all_raw, b'0 tests, 0 benchmarks\n', selection,
            'native_list_empty_or_duplicate')
    first = selection['tests'][0]
    refuses('duplicate-selected', change_line(all_raw, first, 'duplicate'), ignored_raw,
            selection, 'native_list_empty_or_duplicate')
    for index, name in enumerate(selection['tests']):
        refuses('missing-selected-' + str(index), change_line(all_raw, name, 'remove'),
                ignored_raw, selection, 'exact_native_test_list_mismatch')
    ignored_first = selection['include_ignored'][0]
    refuses('missing-authorized-ignored', all_raw, change_line(ignored_raw, ignored_first, 'remove'),
            selection, 'exact_ignored_selection_mismatch')
    nonignored = next(name for name in selection['tests'] if name not in selection['include_ignored'])
    refuses('unexpected-selected-ignored', all_raw,
            ignored_raw + (nonignored + ': test\n').encode('ascii'), selection,
            'exact_ignored_selection_mismatch')
    worker = selection['internal_worker']
    refuses('fifo-worker-missing', change_line(all_raw, worker, 'remove'), ignored_raw,
            selection, 'internal_fifo_worker_boundary_refused')
    refuses('fifo-worker-not-ignored', all_raw, change_line(ignored_raw, worker, 'remove'),
            selection, 'internal_fifo_worker_boundary_refused')
    selected_worker = copy.deepcopy(selection)
    selected_worker['tests'][selected_worker['tests'].index(ignored_first)] = worker
    selected_worker['include_ignored'][0] = worker
    refuses('fifo-worker-direct-selection', all_raw, ignored_raw, selected_worker,
            'internal_fifo_worker_boundary_refused')
    selected_parent = copy.deepcopy(selection)
    parent = selection['bounded_fifo_parent']
    selected_parent['include_ignored'].append(parent)
    refuses('fifo-parent-ignored', all_raw, ignored_raw + (parent + ': test\n').encode('ascii'),
            selected_parent, 'bounded_fifo_parent_boundary_refused')
    if source != {name: runner.digest(runner.regular(Path(name), 4 * 1024 * 1024))
                  for name in runner.SOURCES}:
        runner.refuse('source_changed_during_list_controls')
    runner.save(receipt_directory / 'complete.json', {
        'status': 'actual_compiled_lists_and_parser_controls_passed',
        'source_pins': source, 'runner_sha256': RUNNER_SHA256,
        'selection_sha256': SELECTION_SHA256, 'binary_sha256': record['binary_sha256'],
        'build_head': record['head'], 'actual_all_list_sha256': runner.digest(all_raw),
        'actual_ignored_list_sha256': runner.digest(ignored_raw),
        'positive_controls': 1, 'negative_controls': controls,
        'selected_methods_executed': 0, 'native_tests_executed': 0,
        'release_acceptance': False})
    print(json.dumps({'positive_controls': 1, 'negative_controls': len(controls),
                      'selected_methods_executed': 0, 'native_tests_executed': 0,
                      'release_acceptance': False}, sort_keys=True))


if __name__ == '__main__':
    main()
