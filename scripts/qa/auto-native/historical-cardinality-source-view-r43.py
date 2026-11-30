#!/usr/bin/env python3
"""Run unchanged cardinality suites in their pinned R42 or R43 source era.

This is a source-only pre-VM control.  It never creates a VM, runs a build, or
uses a network service.  Current R43 checks remain in the caller's source view.
"""
import argparse
import ast
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import time

COMMIT = '92456fae0668174d4cd961ebd9fb590b3d53ea9f'
TREE = 'bb0a4b1260c8eba792d5980da8e6ecc876f7ca8b'
ROSTER_SHA = 'b66109d536391becb68935faf1938064c4b4e587e8213a7d1bebcd37f3083093'
R43_COMMIT = '5073b64a5a2f44e3a10cc6c502e6658a34127ccf'
R43_TREE = 'ad3abe074b822f8b54f6023fb12d084e02a2fb4e'
R43_ROSTER_SHA = '9f69b792eaf32d40cd519474de9ebb835c6a9c2f0d6384889cfab3a0a57ea700'
QA = 'scripts/qa/auto-native/'
BODY_SHA = {
    37: '56d4b6ff85a108027768667f2099f237a4cafa866618c8d248bcb9ed5052cad4',
    38: 'c8308c87cb6b580d18e9ae89e4394b7064bf57896d71e4db973be76ba8e5f25f',
    39: 'd1703386cfa0803542a840966f38ba4726b6963d84b6189f4bf96ffb3ef4cd9e',
    40: '119b04a56a4b43b4a6eb398f5a0b2bdc46a308bd5129fa8df1b75189450d014a',
    41: '25bb56340d65c1b0de344c86d627ed49ce04fefaf2e0a82a3f21730f6c065f7c',
    42: '3ad277301494d533179b68d03fa26af4b087624dcaffbdad60c71c5fb7b01d60',
}
CORE_SHA = {
    'scripts/security/run-installer-auto-native-ci-r10.py': '7acc0f4155a42cd740fb5a591b30a0cfe90edecddadd318cfe896bc0fb6cc842',
    QA + 'renew-pins-r10.py': 'bdef5c802b84b0b0387294b47a9897184d2d5daa39fca93e60e4cd7e965f6564',
    QA + 'validate-cohort-r10.py': 'd55b45d23de8bdcf3718b497a76cb2fe9040a48fb92ff2f2821e572e51ece490',
    QA + 'prevm-kit-gate-r10.py': '018f024a223da556f01bda082caf3060a9c3267e7842692b0b1c1fe69f8f325b',
}
R43_CORE_SHA = {
    'scripts/security/run-installer-auto-native-ci-r10.py': '3b11cb845119250e76b00e3988570d01d23762854fca16a816c2988c570d259c',
    QA + 'renew-pins-r10.py': 'cbbe6d87b2936c6c4b1ba9d9102f4c88eb988eec7677773862853643854d7912',
    QA + 'validate-cohort-r10.py': '67d2df03d1e432d0db6d956f8cfa6417887625e16e12d20c9693934f200b3ce5',
    QA + 'prevm-kit-gate-r10.py': '1122409a8ab3eba9781b424b4d4c0cb2c0e971ee348b3d412fbcac2b843bd08f',
}
SCHEMA = 'aegis_r43_historical_cardinality_source_view_v1'
MAX_TAR = 192 * 1024 * 1024


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def git(repo, *args, timeout=30):
    p = subprocess.run(['git', *args], cwd=repo, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=timeout, check=False)
    need(p.returncode == 0 and not p.stderr, 'historical_git_refused')
    return p.stdout


def exact_roster(repo, commit, tree, roster_sha, count):
    need(git(repo, 'rev-parse', commit + '^{commit}').strip() == commit.encode(), 'historical_commit_changed')
    need(git(repo, 'rev-parse', commit + '^{tree}').strip() == tree.encode(), 'historical_tree_changed')
    rows = []
    for entry in git(repo, 'ls-tree', '-r', '-z', commit).split(b'\0'):
        if not entry:
            continue
        meta, rawname = entry.split(b'\t', 1)
        mode, kind, oid = meta.split()
        name = rawname.decode('utf-8', 'strict')
        parts = PurePosixPath(name).parts
        need(name == str(PurePosixPath(name)) and not name.startswith('/') and
             all(part not in ('', '.', '..') for part in parts), 'historical_git_path')
        if any(part in ('artifacts', 'target') or part.startswith('.scratch-')
               for part in parts):
            continue
        need(mode in (b'100644', b'100755') and kind == b'blob' and
             re.fullmatch(rb'[0-9a-f]{40}', oid), 'historical_nonregular_member')
        rows.append((mode.decode(), kind.decode(), oid.decode(), name))
    need(len(rows) == count and len({row[3] for row in rows}) == len(rows), 'historical_roster_size')
    serialized = ''.join('\t'.join(row) + '\n' for row in rows).encode()
    need(sha(serialized) == roster_sha, 'historical_roster_changed')
    return rows


def private_new(path):
    need(path.is_absolute() and not path.exists() and not path.is_symlink(), 'historical_output_exists')
    parent = path.parent
    st = parent.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and
         st.st_mode & 0o022 == 0 and not parent.is_symlink(), 'historical_parent_untrusted')
    path.mkdir(mode=0o700)


def source_only_suite(raw, era):
    tree = ast.parse(raw, filename='historical_cardinality_suite')
    imports = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.add(node.module)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            need(node.func.attr not in ('system', 'popen', 'Popen', 'run', 'check_call',
                                        'check_output', 'urlopen', 'connect', 'start',
                                        'create_subprocess_exec'), 'historical_suite_side_effect')
    expected = {'ast', 'pathlib', 'runpy', 'unittest'}
    need(imports == expected,
         'historical_suite_imports_changed')


def materialize(repo, source, rows, manifest, commit, tree, roster_sha, core_sha, body_sha):
    names = [row[3] for row in rows]
    archive = subprocess.run(['git', 'archive', '--format=tar', commit, '--', *names],
                             cwd=repo, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, timeout=180, check=False)
    need(archive.returncode == 0 and not archive.stderr and
         len(archive.stdout) <= MAX_TAR, 'historical_archive_refused')
    expected = {row[3]: row for row in rows}
    seen = set()
    allowed_dirs = {str(parent) for name in names for parent in PurePosixPath(name).parents
                    if str(parent) != '.'}
    digest_rows = []
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode='r:') as tar:
        for member in tar:
            name = member.name.rstrip('/')
            need(name == str(PurePosixPath(name)) and not name.startswith('/') and
                 '..' not in PurePosixPath(name).parts, 'historical_tar_path')
            if member.isdir():
                need(name in allowed_dirs, 'historical_extra_dir')
                continue
            need(member.isfile() and name in expected and name not in seen,
                 'historical_tar_member')
            mode, _, oid, _ = expected[name]
            raw = tar.extractfile(member).read()
            need(len(raw) == member.size and len(raw) <= 8 * 1024 * 1024 and
                 hashlib.sha1(f'blob {len(raw)}\0'.encode() + raw).hexdigest() == oid,
                 'historical_blob_changed')
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o755 if mode == '100755' else 0o644)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(target, 0o755 if mode == '100755' else 0o644)
            digest_rows.append({'path': name, 'mode': mode, 'sha256': sha(raw), 'git_blob': oid})
            seen.add(name)
    need(seen == set(expected), 'historical_archive_incomplete')
    digest_rows.sort(key=lambda row: row['path'])
    for name, wanted in core_sha.items():
        need(next(row['sha256'] for row in digest_rows if row['path'] == name) == wanted,
             'historical_core_source_changed')
    for era, wanted in body_sha.items():
        name = QA + f'test-product-cardinality-r{era}.py'
        need(next(row['sha256'] for row in digest_rows if row['path'] == name) == wanted,
             'historical_suite_body_changed')
        source_only_suite((source / name).read_bytes(), era)
    with manifest.open('x', encoding='utf-8') as stream:
        json.dump({'schema': 'aegis_' + ('r43' if 43 in body_sha else 'r42') + '_filtered_source_manifest_v1', 'commit': commit,
                   'tree': tree, 'roster_sha256': roster_sha, 'members': digest_rows}, stream,
                  sort_keys=True, separators=(',', ':'))
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    return sha(archive.stdout), digest_rows


def revalidate_source(source, digest_rows):
    expected = {row['path']: row for row in digest_rows}
    seen = set()
    for path in source.rglob('*'):
        relative = path.relative_to(source).as_posix()
        st = path.lstat()
        need(st.st_uid == os.getuid() and not stat.S_ISLNK(st.st_mode),
             'historical_source_generation_changed')
        if stat.S_ISDIR(st.st_mode):
            need(st.st_mode & 0o022 == 0, 'historical_source_directory_mode')
            continue
        need(relative in expected and relative not in seen and stat.S_ISREG(st.st_mode) and
             st.st_nlink == 1, 'historical_source_member_changed')
        row = expected[relative]
        want_mode = 0o755 if row['mode'] == '100755' else 0o644
        need(stat.S_IMODE(st.st_mode) == want_mode and sha(path.read_bytes()) == row['sha256'],
             'historical_source_bytes_changed')
        seen.add(relative)
    need(seen == set(expected), 'historical_source_roster_changed')


def main():
    need(sys.flags.optimize == 0 and os.geteuid() != 0, 'historical_unoptimized_unprivileged_required')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True, type=Path)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--work', required=True, type=Path)
    parser.add_argument('--head', required=True)
    parser.add_argument('--era', choices=('R42', 'R43'), default='R42')
    args = parser.parse_args()
    need(re.fullmatch(r'[0-9a-f]{40}', args.head) and
         git(args.repo, 'rev-parse', 'HEAD').strip() == args.head.encode() and
         not git(args.repo, 'status', '--porcelain'), 'historical_current_head_not_clean')
    if args.era == 'R42':
        commit, tree, roster_sha, count = COMMIT, TREE, ROSTER_SHA, 2746
        core_sha, body_sha = CORE_SHA, BODY_SHA
    else:
        commit, tree, roster_sha, count = R43_COMMIT, R43_TREE, R43_ROSTER_SHA, 2776
        core_sha, body_sha = R43_CORE_SHA, {43: 'e59764f3face233e7b89c433366a5eb14e597d76bd4d6f8d6a339b62d982fb54'}
    rows = exact_roster(args.repo, commit, tree, roster_sha, count)
    os.umask(0o077)
    private_new(args.out)
    private_new(args.work)
    source = args.work / 'source'
    source.mkdir(mode=0o700)
    archive_sha, digest_rows = materialize(args.repo, source, rows,
                                           args.out / 'source-manifest.json', commit,
                                           tree, roster_sha, core_sha, body_sha)
    results = {}
    for era in body_sha:
        revalidate_source(source, digest_rows)
        name = f'test-product-cardinality-r{era}.py'
        path = source / QA / name
        log = args.out / (name + '.log')
        started = time.monotonic()
        with log.open('xb') as stream:
            proc = subprocess.run(['/usr/bin/nice', '-n', '10', sys.executable, '-I', '-B',
                                   str(path)], cwd=source, stdin=subprocess.DEVNULL,
                                  stdout=stream, stderr=subprocess.STDOUT,
                                  timeout=900, check=False)
        results[name] = {'source_era': args.era + '-frozen', 'source_commit': commit,
                         'source_tree': tree, 'body_sha256': body_sha[era],
                         'returncode': proc.returncode,
                         'elapsed': round(time.monotonic() - started, 1),
                         'log_sha256': sha(log.read_bytes())}
    revalidate_source(source, digest_rows)
    need(set(results) == {f'test-product-cardinality-r{x}.py' for x in body_sha},
         'historical_suite_coverage')
    receipt = {'schema': SCHEMA, 'current_head': args.head, 'source_era': args.era + '-frozen',
               'source_commit': commit, 'source_tree': tree,
               'source_roster_sha256': roster_sha,
               'source_manifest_sha256': sha((args.out / 'source-manifest.json').read_bytes()),
               'filtered_archive_sha256': archive_sha, 'suites': results,
               'current_r43_accepted': False, 'vm_creation_admitted': False,
               'status': 'pass' if all(v['returncode'] == 0 for v in results.values()) else 'refused'}
    with (args.out / 'historical-suites.json').open('x', encoding='utf-8') as stream:
        json.dump(receipt, stream, sort_keys=True, separators=(',', ':'))
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    print(json.dumps({'status': receipt['status'], 'receipt': str(args.out / 'historical-suites.json')},
                     sort_keys=True))
    return 0 if receipt['status'] == 'pass' else 1


if __name__ == '__main__':
    raise SystemExit(main())
