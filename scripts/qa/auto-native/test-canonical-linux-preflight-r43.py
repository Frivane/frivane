#!/usr/bin/env python3
"""Inert until checkpoint: source-bound pre-Docker refusal controls.

Every operator invocation runs with a process-local Docker Popen interceptor.
The review JSON is TEST-ONLY and never authorizes a real build.
"""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import stat
import subprocess
import sys
import tempfile
import traceback
import types

REPO = Path('/private/tmp/aegis-reviewer_a-guard-20261029')
QA = Path('scripts/qa/auto-native')
OPERATOR = REPO / QA / 'launch-canonical-linux-batch-r43.py'
SELF = REPO / QA / 'test-canonical-linux-preflight-r43.py'
DOCKER = '/opt/homebrew/bin/docker'
ASSETS = (
    'scripts/lib/aegis_auto_boot_transition.py',
    'scripts/lib/aegis_auto_terminal_boot_store.py',
    'scripts/lib/aegis_auto_terminal_register.py',
    'scripts/lib/aegis_auto_terminal_witness.py',
    'packaging/systemd/aegis-auto-terminal-a@.service',
    'packaging/systemd/aegis-auto-terminal-b@.service',
    'packaging/systemd/aegis-auto-terminal-observer.service',
    'packaging/systemd/aegis-auto-terminal-transition.service',
    'packaging/systemd/system-shutdown/aegis-auto-terminal-hook',
)
SOURCE_FILES = (
    'launch-canonical-linux-batch-r43.py',
    'repack-deb-revision-r43.py',
    'metadata-worker-template-r11.py',
    'overlay-template-r11.py',
)
HELPER_SUITES = (
    'test_installer_auto_v2', 'test_installer_auto_v2_boot',
    'test_installer_guardian_loader', 'test_installer_prepare_handoff',
    'test_installer_fresh_prebind_recovery',
    'test_installer_fresh_passive_abort',
    'test_auto_guardian_live_inspection',
    'test_auto_guardian_stop_inverse_fd',
    'test_auto_guardian_launch_identity',
    'test_auto_uninstall_orchestration',
    'test_auto_uninstall_journal',
    'test_auto_passive_package_uninstall', 'test_auto_guard_policy',
    'test_auto_guard_upgrade', 'test_terminal_pre_a_custody',
    'test_split_deb_upgrade_hooks',
    'test_admin_research_helper_inventory',
)
CASES = (
    'optimized_python', 'wrong_commit', 'wrong_attempt',
    'revision_zero', 'revision_too_high',
    'review_sha', 'review_symlink', 'review_world_readable', 'review_schema',
    'review_status', 'review_commit', 'review_tree', 'review_roster',
    'review_count', 'review_producer', 'review_repacker',
    'review_template', 'review_overlay', 'review_platform',
    'review_features', 'review_revision', 'terminal_missing',
    'terminal_wrong_sha', 'package_path', 'package_mode',
    'package_sha', 'duplicate_output', 'baseline_docker_intercept',
)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git(*args, timeout=30):
    row = subprocess.run(['git', *args], cwd=REPO, capture_output=True,
                         timeout=timeout, check=True)
    if row.stderr:
        raise RuntimeError('git_stderr_refused')
    return row.stdout


def write_once(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, mode)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def source_review(commit, revision):
    tree = git('rev-parse', commit + '^{tree}').decode().strip()
    rows = []
    for row in git('ls-tree', '-rlz', commit).split(b'\0'):
        if not row:
            continue
        _, name = row.split(b'\t', 1)
        parts = PurePosixPath(name.decode('utf-8', 'strict')).parts
        if any(p in ('artifacts', 'target') or p.startswith('.scratch-')
               for p in parts):
            continue
        rows.append(row)
    source = {name: sha((REPO / name).read_bytes()) for name in ASSETS}
    destinations = {}
    for name in ASSETS:
        leaf = Path(name).name
        if name.startswith('scripts/lib/'):
            target, mode = 'usr/local/lib/aegis/helpers/lib/' + leaf, 0o500
        elif name.startswith('packaging/systemd/system-shutdown/'):
            target, mode = ('usr/local/lib/aegis/helpers/lib/'
                            'aegis-auto-terminal-hook'), 0o500
        else:
            target, mode = 'etc/systemd/system/' + leaf, 0o644
        destinations[name] = {'path': target, 'sha256': source[name],
                              'mode': mode}
    return {
        'schema': 'aegis_final_linux_source_review_v1',
        'source_commit': commit, 'source_tree_oid': tree,
        'filtered_git_roster_sha256': sha(b'\n'.join(rows) + b'\n'),
        'filtered_member_count': len(rows),
        'package_assets_reviewed': True,
        'migration_source_reviewed': True,
        'rust_source_reviewed': True,
        'producer_sha256': sha((REPO / QA / SOURCE_FILES[0]).read_bytes()),
        'repacker_sha256': sha((REPO / QA / SOURCE_FILES[1]).read_bytes()),
        'metadata_template_sha256': sha((REPO / QA / SOURCE_FILES[2]).read_bytes()),
        'overlay_sha256': sha((REPO / QA / SOURCE_FILES[3]).read_bytes()),
        'review_status': 'source_only_go',
        'terminal_assets_sha256': source,
        'package_root_assets': destinations,
        'platform': 'ubuntu-noble-arm64-glibc2.39',
        'client_features': ['chrome-like-quic', 'chrome-like-tls', 'raw-socket'],
        'debian_revision': revision,
    }


def mutate(case, review, args, case_dir):
    if case == 'wrong_commit':
        args['source_commit'] = '0' * 40
        review['source_commit'] = args['source_commit']
    elif case == 'wrong_attempt':
        args['attempt'] = 'invalid'
    elif case == 'revision_zero':
        args['revision'] = 0
    elif case == 'revision_too_high':
        args['revision'] = 1000000
    elif case == 'review_sha':
        args['review_sha'] = '0' * 64
    elif case == 'review_schema':
        review['schema'] = 'wrong-schema'
    elif case == 'review_status':
        review['review_status'] = 'not-reviewed'
    elif case == 'review_commit':
        review['source_commit'] = '0' * 40
    elif case == 'review_tree':
        review['source_tree_oid'] = '0' * 40
    elif case == 'review_roster':
        review['filtered_git_roster_sha256'] = '0' * 64
    elif case == 'review_count':
        review['filtered_member_count'] += 1
    elif case == 'review_producer':
        review['producer_sha256'] = '0' * 64
    elif case == 'review_repacker':
        review['repacker_sha256'] = '0' * 64
    elif case == 'review_template':
        review['metadata_template_sha256'] = '0' * 64
    elif case == 'review_overlay':
        review['overlay_sha256'] = '0' * 64
    elif case == 'review_platform':
        review['platform'] = 'wrong-platform'
    elif case == 'review_features':
        review['client_features'] = ['raw-socket']
    elif case == 'review_revision':
        review['debian_revision'] += 1
    elif case == 'terminal_missing':
        review['terminal_assets_sha256'].pop(ASSETS[0])
    elif case == 'terminal_wrong_sha':
        review['terminal_assets_sha256'][ASSETS[0]] = '0' * 64
        review['package_root_assets'][ASSETS[0]]['sha256'] = '0' * 64
    elif case == 'package_path':
        review['package_root_assets'][ASSETS[0]]['path'] = 'usr/local/lib/aegis/helpers/lib/foreign.py'
    elif case == 'package_mode':
        review['package_root_assets'][ASSETS[0]]['mode'] = 0o755
    elif case == 'package_sha':
        review['package_root_assets'][ASSETS[0]]['sha256'] = '0' * 64
    elif case == 'duplicate_output':
        tag = args['source_commit'][:8] + '-' + args['attempt']
        (Path('/private/tmp') / ('aegis-linux-delivery-build-' + tag)).mkdir(mode=0o700)
    elif case not in ('optimized_python', 'review_symlink',
                      'review_world_readable',
                      'baseline_docker_intercept'):
        raise RuntimeError('unknown_test_case_' + case)


def source_leaf_controls(case_dir):
    tree = ast.parse(OPERATOR.read_bytes())
    node = next(x for x in tree.body if isinstance(x, ast.FunctionDef)
                and x.name == 'committed_source_leaf')
    code = compile(ast.Module(body=[node], type_ignores=[]),
                   str(OPERATOR), 'exec')
    base = case_dir / 'source-leaf-controls'
    base.mkdir(mode=0o700)
    path = base / 'exact.py'
    write_once(path, b'pass\n', 0o644)
    namespace = {'REPO': base, 'Path': Path, 'stat': stat, 'os': os,
                 'RuntimeError': RuntimeError}
    exec(code, namespace)
    verify = namespace['committed_source_leaf']
    assert verify(path, 'exact.py') == b'pass\n'
    failures = []
    def refusal(label, selected, relative='exact.py', owner_os=os):
        namespace['os'] = owner_os
        try:
            verify(selected, relative)
        except RuntimeError:
            failures.append(label)
        else:
            raise AssertionError('source_leaf_negative_admitted_' + label)
        finally:
            namespace['os'] = os
    os.chmod(path, 0o600)
    refusal('wrong_mode', path)
    os.chmod(path, 0o644)
    link = base / 'link.py'
    link.symlink_to(path)
    refusal('symlink_leaf', link, 'link.py')
    hard = base / 'hard.py'
    os.link(path, hard)
    refusal('nlink_two', path)
    hard.unlink()
    parent_link = case_dir / 'source-leaf-parent-link'
    parent_link.symlink_to(base, target_is_directory=True)
    namespace['REPO'] = parent_link
    refusal('symlink_parent', parent_link / 'exact.py')
    namespace['REPO'] = base
    fake_os = types.SimpleNamespace(getuid=lambda: os.getuid() + 1)
    refusal('wrong_owner', path, owner_os=fake_os)
    return failures


def helper_phase_source_control():
    tree = ast.parse(OPERATOR.read_bytes())
    assignment = next(x for x in ast.walk(tree) if isinstance(x, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == 'script'
                              for t in x.targets))
    value = assignment.value
    while isinstance(value, ast.Call):
        value = value.func.value
    assert isinstance(value, ast.Constant) and isinstance(value.value, str)
    script = value.value
    start = script.index("<<'EXISTING_HELPER_CONTRACTS'\n")
    end = script.index('\nEXISTING_HELPER_CONTRACTS', start)
    assert start < end < script.index('rustc --version')
    assert script.index('COMMITTED_SOURCE\n') < start
    phase = script[start + len("<<'EXISTING_HELPER_CONTRACTS'\n"):end]
    tree = ast.parse(phase)
    names = next(x.value for x in tree.body if isinstance(x, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == 'names'
                         for t in x.targets))
    assert tuple(ast.literal_eval(names)) == HELPER_SUITES
    assert "r['skipped']==0" in phase and "if not complete:raise SystemExit(1)" in phase
    return {'suite_count': len(HELPER_SUITES), 'phase_sha256': sha(phase.encode())}


def child(case_file, marker):
    data = json.loads(case_file.read_bytes())
    real_popen = subprocess.Popen
    def guarded_popen(argv, *a, **kw):
        if isinstance(argv, (list, tuple)) and argv and argv[0] == DOCKER:
            write_once(marker, canonical({'docker_invocation_intercepted': True}))
            raise RuntimeError('docker_intercepted_before_external_action')
        return real_popen(argv, *a, **kw)
    subprocess.Popen = guarded_popen
    sys.argv = [str(OPERATOR), '--source-commit', data['source_commit'],
                '--review-manifest', data['review_path'],
                '--review-manifest-sha256', data['review_sha'],
                '--attempt', data['attempt'],
                '--debian-revision', str(data['revision'])]
    try:
        runpy.run_path(str(OPERATOR), run_name='__main__')
    except BaseException as exc:
        if not isinstance(exc, SystemExit):
            sys.excepthook(type(exc), exc, exc.__traceback__)
        else:
            print('SystemExit:', exc, file=sys.stderr)
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-commit')
    parser.add_argument('--attempt-start', type=int)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--child-case', type=Path)
    parser.add_argument('--docker-marker', type=Path)
    args = parser.parse_args()
    if args.child_case is not None:
        assert args.docker_marker is not None
        return child(args.child_case, args.docker_marker)
    if (sys.flags.optimize or not re.fullmatch('[0-9a-f]{40}', args.source_commit or '')
            or not isinstance(args.attempt_start, int) or
            not 1 <= args.attempt_start <= 999 - len(CASES) or
            args.output is None or not args.output.is_absolute()):
        raise RuntimeError('harness_arguments_refused')
    assert Path(__file__).absolute() == SELF
    assert git('rev-parse', 'HEAD').decode().strip() == args.source_commit
    assert git('status', '--porcelain', '--untracked-files=all') == b''
    for source in (SELF, OPERATOR, *(REPO / QA / item for item in SOURCE_FILES[1:])):
        relative = source.relative_to(REPO).as_posix()
        raw = source.read_bytes()
        assert git('show', args.source_commit + ':' + relative) == raw
    if args.output.exists() or args.output.is_symlink():
        raise RuntimeError('harness_output_exists')
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    leaf_control = source_leaf_controls(args.output)
    helper_phase = helper_phase_source_control()
    baseline = source_review(args.source_commit, 102)
    outcomes = []
    for index, name in enumerate(CASES):
        folder = args.output / ('case-' + str(index).zfill(2) + '-' + name)
        folder.mkdir(mode=0o700)
        params = {'source_commit': args.source_commit,
                  'attempt': 'r' + str(args.attempt_start + index),
                  'revision': 102}
        review = json.loads(json.dumps(baseline))
        mutate(name, review, params, folder)
        raw = canonical(review)
        review_file = folder / 'TEST-ONLY-NOT-BUILD-APPROVAL.json'
        write_once(review_file, raw)
        if name == 'review_symlink':
            alias = folder / 'TEST-ONLY-REVIEW-SYMLINK.json'
            alias.symlink_to(review_file)
            review_path = alias
        else:
            review_path = review_file
        if name == 'review_world_readable':
            os.chmod(review_file, 0o644)
        params.update(review_path=str(review_path),
                      review_sha=sha(raw) if 'review_sha' not in params else params['review_sha'])
        case_file = folder / 'case-args.json'
        write_once(case_file, canonical(params))
        marker = folder / 'docker-intercept.json'
        with (folder / 'stdout.log').open('xb') as stdout, (folder / 'stderr.log').open('xb') as stderr:
            command = [sys.executable]
            if name == 'optimized_python':
                command.append('-O')
            command.extend(['-I', '-B', str(SELF),
                                     '--child-case', str(case_file),
                                     '--docker-marker', str(marker)])
            result = subprocess.run(command,
                                    cwd=REPO, stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr, timeout=240,
                                    check=False)
        hit = marker.exists()
        success = (result.returncode != 0 and hit ==
                   (name == 'baseline_docker_intercept'))
        outcome = {'case': name, 'attempt': params['attempt'],
                   'operator_exit': result.returncode,
                   'docker_intercepted': hit,
                   'pre_docker_refusal': success and not hit,
                   'control_reached_docker_boundary': success and hit,
                   'stdout_sha256': sha((folder / 'stdout.log').read_bytes()),
                   'stderr_sha256': sha((folder / 'stderr.log').read_bytes())}
        write_once(folder / 'result.json', canonical(outcome))
        if name == 'review_symlink':
            review_path.unlink()
        review_file.unlink()
        outcomes.append(outcome)
    report = {'schema': 'aegis_final_linux_predocker_controls_v1',
              'source_commit': args.source_commit,
              'source_leaf_negatives': leaf_control,
              'helper_phase_source_control': helper_phase,
              'cases_expected': len(CASES), 'cases_run': len(outcomes),
              'docker_external_actions': 0,
              'failed_attempt_receipts_retained': True,
              'test_only_review_fixture': True,
              'real_build_approval': False,
              'controls_complete': len(outcomes) == len(CASES) and
                  all(item['pre_docker_refusal'] for item in outcomes[:-1]) and
                  outcomes[-1]['control_reached_docker_boundary'],
              'cases': outcomes}
    write_once(args.output / 'summary.json', canonical(report))
    print(json.dumps({'complete': report['controls_complete'],
                      'summary': str(args.output / 'summary.json')},
                     sort_keys=True))
    return 0 if report['controls_complete'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
