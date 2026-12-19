#!/usr/bin/env python3
"""Byte-stable SBOMs for an RPM, the provision CLI, and the Mac GUI host.

Positive runs use small fixtures. Negative runs substitute a file, replace
Cargo.lock, and add a member the RPM build script does not list.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import artifact_sbom_facts as rpm_facts
import rpm_payload as rpm


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
POSTIN = rpm.POSTIN
CARGO = r"""#!/usr/bin/env python3
import json, pathlib, sys, tomllib, uuid
args = sys.argv[1:]
if args == ['cyclonedx', '--version']:
    print('cargo-cyclonedx-cyclonedx 0.5.9')
    raise SystemExit(0)
if '--override-filename' not in args or '--manifest-path' not in args:
    raise SystemExit(2)
prefix = args[args.index('--override-filename') + 1]
manifest = pathlib.Path(args[args.index('--manifest-path') + 1])
package = tomllib.loads(manifest.read_text())['package']
bom = {
    'bomFormat': 'CycloneDX', 'specVersion': '1.5',
    'serialNumber': 'urn:uuid:' + str(uuid.uuid4()),
    'metadata': {'timestamp': '1999-01-01T00:00:00Z',
                 'component': {'type': 'application', 'name': package['name'],
                               'version': package['version']}},
    'components': [{'type': 'library', 'name': 'serde', 'version': '1.0.0'}],
}
# The real tool writes one file beside every member of the workspace.
for member in pathlib.Path.cwd().rglob('Cargo.toml'):
    (member.parent / (prefix + '.json')).write_text(json.dumps(bom))
(manifest.parent / (prefix + '.json')).write_text(json.dumps(bom))
"""


def fail(message):
    raise SystemExit('FAIL: ' + message)


def check(condition, message):
    if not condition:
        fail(message)


def run(argv, env, cwd):
    return subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True)


def git(root, *args):
    result = run(('git', '-C', str(root), *args), os.environ, root)
    check(result.returncode == 0, 'git ' + ' '.join(args))
    return result.stdout.strip()


def commit(root):
    git(root, 'init', '-q')
    git(root, 'config', 'user.name', 'Aegis fixture')
    git(root, 'config', 'user.email', 'fixture@example.invalid')
    git(root, 'add', '.')
    git(root, '-c', 'user.name=Aegis fixture', '-c', 'user.email=fixture@example.invalid',
        'commit', '-qm', 'fixture')
    return git(root, 'rev-parse', 'HEAD')


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())


def stub_script():
    lines = ['rpmbuild', 'build_package']
    lines.extend(rpm.REMAP_LINES)
    lines.extend('"' + path + '"' for path in sorted(rpm.source_paths()))
    return '\n'.join(lines) + '\n'


PAYLOAD_TSV = (REPO / 'packaging/rpm/client-payload.tsv').read_text()
PAYLOAD = rpm.client_payload(PAYLOAD_TSV)


def package_files(package, arch=None):
    rows = []
    for path in sorted(rpm.expected_files(package, arch, PAYLOAD)):
        if path == 'usr/lib/aegis/' + package + '-migration':
            rows.append((path, elf(), 0o755))
        elif path == 'usr/local/bin/' + package:
            rows.append((path, package.replace('frivane-', 'aegis-').encode(), 0o120777))
        elif path == rpm.ALMA_CARRIER:
            rows.append((path, b'\x7fELF' + b'carrier', 0o755))
        elif path == rpm.ALMA_POLICY:
            rows.append((path, b'(type fixture)\n', 0o644))
        else:
            mode = 0o755 if path.endswith(package) else 0o644
            rows.append((path, b'payload:' + path.encode(), mode))
    return rows


def make_rpm(base, package, arch, **kwargs):
    directories = list(rpm.REQUIRED_DIRS[package]) + ['usr', 'usr/local', 'usr/local/bin']
    raw = rpm.fixture_rpm(package, '0.3.55', '1.el9', arch, package_files(package, arch),
                          directories, scripts=(('pre', rpm.PREIN, 'echo pre\n'), ('post', POSTIN, 'echo fixture\n')),
                          requires=('/usr/bin/python3',), **kwargs)
    name = f'{package}-0.3.55-1.el9.{arch}.rpm'
    path = base / name
    path.write_bytes(raw)
    return path


def python(script, *args):
    return ['python3', '-I', '-B', str(HERE / script), *args]


def binding_of(output):
    return json.loads((output / 'binding.json').read_text())


def assert_pass(result, output):
    check(result.returncode == 0, result.stderr or result.stdout)
    check((output / 'binding.json').is_file(), 'binding missing')


def assert_same(left, right):
    for name in sorted(path.name for path in left.iterdir()):
        check((left / name).read_bytes() == (right / name).read_bytes(), name + ' changed')


def assert_refused(result, text, output):
    check(result.returncode == 2, 'expected refusal, got ' + str(result.returncode)
          + ' for ' + output.name + '\n' + result.stdout + result.stderr)
    check(text in result.stderr, result.stderr)
    check(not output.exists(), 'refusal wrote an output directory')


def test_build_script_and_counts():
    check(len(rpm.source_paths()) == 32, 'source path count')
    check(len(rpm.expected_files('frivane-server')) == 25, 'server payload count')
    check(len(rpm.expected_files('frivane-client')) == 20, 'client payload count')
    check(len(rpm.expected_files('frivane-client', 'x86_64')) == 22, 'x86_64 client payload count')
    check(len(rpm.expected_files('frivane-client', 'aarch64')) == 20, 'aarch64 client payload count')
    rpm.require_build_script((REPO / 'scripts/build-rpm-packages.sh').read_text())
    # Every scriptlet is text of these two files, so the reader must admit all of it.
    check(sum((REPO / name).stat().st_size for name in (
        'scripts/build-rpm-packages.sh', 'packaging/rpm/client-carrier-scriptlet.sh')) < rpm.MAX_SCRIPTLET,
          'scriptlet bound is below the builder text')
    closed = {
        'scripts/build-musl-release.sh': ('alma-carrier', 'aegis_client.cil'),
        'scripts/build-package-root.sh': ('alma-carrier', 'aegis_client.cil'),
        'scripts/verify-ci-public-client-artifacts.py': ('alma-carrier',),
        'tools/measure/src/public_client_delivery.rs': ('alma-carrier',),
        'scripts/security/generate-deb-artifact-sbom.py': ('alma-carrier',),
        'scripts/qa/b11_endurance_accept.py': ('alma-carrier',),
        'packaging/rpm/client-payload.tsv': ('alma-carrier', 'aegis_client.cil'),
        'tools/rpm-policy/src/lab_payload.rs': ('alma-carrier',),
    }
    for relative, names in closed.items():
        text = (REPO / relative).read_text()
        for name in names:
            check(name not in text, relative + ' names ' + name)
    try:
        rpm.decompress(b'\x28\xb5\x2f\xfd' + b'\x00' * 16, 'zstd')
        fail('truncated zstd payload was accepted')
    except rpm.Refusal:
        pass
    try:
        rpm.decompress(b'\xfd7zXZ\x00' + b'\x00' * 16, 'xz')
        fail('truncated xz payload was accepted')
    except rpm.Refusal:
        pass


def scriptlet_rpm(package, arch, body):
    return rpm.fixture_rpm(
        package, '0.3.55', '1.el9', arch, package_files(package, arch),
        list(rpm.REQUIRED_DIRS[package]) + ['usr', 'usr/local', 'usr/local/bin'],
        scripts=(('post', POSTIN, body),), requires=('/usr/bin/python3',))


def scriptlet_size_probes(base, root, head, env):
    """A client scriptlet is longer than any other header string and still bounded."""
    directory = base / 'rpm-long-scriptlet'
    directory.mkdir()
    path = directory / 'frivane-client-0.3.55-1.el9.aarch64.rpm'
    # 8063 bytes: the installed %post of the aarch64 client package that was refused.
    body = 'echo fixture #' + 'x' * (8062 - len('echo fixture #')) + '\n'
    path.write_bytes(scriptlet_rpm('frivane-client', 'aarch64', body))
    output = base / 'rpm-long-scriptlet-out'
    result = run(python('generate-rpm-artifact-sbom.py', '--rpm', str(path), '--source-root', str(root),
                        '--source-commit', head, '--output', str(output)), env, root)
    check(result.returncode == 0, 'long scriptlet refused: ' + result.stderr[-300:])
    digest = rpm.sha256(body.encode())
    check(digest in json.dumps(json.loads(next(output.glob('*.cdx.json')).read_text())), 'long scriptlet hash')
    refuse_rpm(base, root, head, env, 'rpm-huge-scriptlet', 'frivane-client', 'aarch64',
               scriptlet_rpm('frivane-client', 'aarch64', 'x' * (rpm.MAX_SCRIPTLET + 1)),
               'RPM string is missing or too long')
    files = package_files('frivane-client', 'aarch64')
    refuse_rpm(base, root, head, env, 'rpm-long-name', 'frivane-client', 'aarch64',
               rpm_bytes('frivane-client', 'aarch64', files + [('usr/' + 'n' * 4097, b'x', 0o644)]),
               'RPM string is missing or too long')


def rpm_bytes(package, arch, files):
    return rpm.fixture_rpm(
        package, '0.3.55', '1.el9', arch, files,
        list(rpm.REQUIRED_DIRS[package]) + ['usr', 'usr/local', 'usr/local/bin'],
        scripts=(('post', POSTIN, 'echo fixture\n'),), requires=('/usr/bin/python3',))


def refuse_rpm(base, root, head, env, name, package, arch, raw, text):
    directory = base / name
    directory.mkdir()
    path = directory / f'{package}-0.3.55-1.el9.{arch}.rpm'
    path.write_bytes(raw)
    assert_refused(run(python('generate-rpm-artifact-sbom.py', '--rpm', str(path),
                              '--source-root', str(root), '--source-commit', head,
                              '--output', str(base / (name + '-out'))), env, root),
                   text, base / (name + '-out'))


def alma_client_probes(base, root, head, env):
    """Extra, renamed, missing, and foreign-ELF members of the x86_64 client."""
    x64 = package_files('frivane-client', 'x86_64')
    refuse_rpm(base, root, head, env, 'rpm-foreign-arch', 'frivane-client', 'aarch64',
               rpm_bytes('frivane-client', 'aarch64', x64), 'extra file in RPM')
    renamed = [('usr/lib/aegis/alma-carrier-renamed' if path == rpm.ALMA_CARRIER else path, data, mode)
               for path, data, mode in x64]
    refuse_rpm(base, root, head, env, 'rpm-renamed', 'frivane-client', 'x86_64',
               rpm_bytes('frivane-client', 'x86_64', renamed), 'extra file in RPM')
    refuse_rpm(base, root, head, env, 'rpm-missing', 'frivane-client', 'x86_64',
               rpm_bytes('frivane-client', 'x86_64', package_files('frivane-client')),
               'RPM is missing a required file')
    foreign = [(path, b'\x7fELF' + data, mode) if path == rpm.ALMA_POLICY else (path, data, mode)
               for path, data, mode in x64]
    refuse_rpm(base, root, head, env, 'rpm-foreign-elf', 'frivane-client', 'x86_64',
               rpm_bytes('frivane-client', 'x86_64', foreign), 'foreign ELF: ' + rpm.ALMA_POLICY)
    readme = [(path, b'\x7fELF' + data, mode) if path.endswith('README.client.Debian')
              else (path, data, mode) for path, data, mode in x64]
    refuse_rpm(base, root, head, env, 'rpm-readme-elf', 'frivane-client', 'x86_64',
               rpm_bytes('frivane-client', 'x86_64', readme), 'foreign ELF:')


def other_arch_packages(base, root, head, env, server):
    server_out = base / 'rpm-server'
    server_run = run(python('generate-rpm-artifact-sbom.py', '--rpm', str(server),
                            '--source-root', str(root), '--source-commit', head,
                            '--output', str(server_out)), env, root)
    assert_pass(server_run, server_out)
    check((server_out / 'frivane-server.aarch64.spdx.json').is_file(), 'server SPDX')
    server_doc = json.loads((server_out / 'frivane-server.aarch64.cdx.json').read_text())
    check(not any(item['name'] == 'aegis:alma98-path'
                  for item in server_doc['metadata']['component']['properties']),
          'server alma path')
    other = make_rpm(base, 'frivane-client', 'aarch64')
    other_out = base / 'rpm-aarch64'
    other_run = run(python('generate-rpm-artifact-sbom.py', '--rpm', str(other),
                           '--source-root', str(root), '--source-commit', head,
                           '--output', str(other_out)), env, root)
    assert_pass(other_run, other_out)
    other_doc = json.loads((other_out / 'frivane-client.aarch64.cdx.json').read_text())
    check(not any(item['name'] == 'aegis:alma98-path'
                  for item in other_doc['metadata']['component']['properties']),
          'aarch64 client alma path')


def real_rpm_shape_probes(base, root, head, env):
    """What rpmbuild writes: padding, directories without a digest, the client payload rows."""
    files = package_files('frivane-client', 'x86_64')
    raw = rpm_bytes('frivane-client', 'x86_64', files)
    index, size = struct.unpack_from('>II', raw, 96 + 8)
    end = 96 + 16 + index * 16 + size
    check(end % 8 and raw[end:end + (-end % 8)] == b'\x00' * (-end % 8), 'fixture signature is unpadded')
    parsed = rpm.parse_rpm(raw)
    check(len(parsed['files']) == len(files) and 'var/log/aegis-client' in parsed['directories'], 'parsed set')
    dirty = raw[:end] + b'\x01' + raw[end + 1:]
    refuse_rpm(base, root, head, env, 'rpm-padding', 'frivane-client', 'x86_64', dirty,
               'RPM signature padding refused')
    unpadded = raw[:end] + raw[end + (-end % 8):]
    refuse_rpm(base, root, head, env, 'rpm-unpadded', 'frivane-client', 'x86_64', unpadded, 'RPM')
    absent = [row for row in files if row[0] != PAYLOAD[0]]
    refuse_rpm(base, root, head, env, 'rpm-no-payload-row', 'frivane-client', 'x86_64',
               rpm_bytes('frivane-client', 'x86_64', absent), 'RPM is missing a required file: ' + PAYLOAD[0])
    members = [('usr/lib/.build-id/ab/cd', 0o120777, b'../../../../usr/local/bin/aegis-client')]
    try:
        rpm.read_cpio(rpm.cpio_bytes(members))
        raise SystemExit('symlink member accepted')
    except rpm.Refusal as error:
        check('not a regular file or directory' in str(error), str(error))
    for text in ('', 'rootfs\tusr/a\n', 'other\tusr/a\tusr/a\n', 'rootfs\tusr/a\tusr/../a\n',
                 'rootfs\tusr/a\tusr/a\nrootfs\tusr/a\tusr/a\n'):
        try:
            rpm.client_payload(text)
            raise SystemExit('bad client payload accepted')
        except rpm.Refusal:
            pass


def hidden_source_probes(base, root, head, env):
    """A changed input the index hides from git status still refuses."""
    extra = package_files('frivane-client', 'x86_64') + [('usr/local/bin/extra', b'extra', 0o644)]
    raw = rpm_bytes('frivane-client', 'x86_64', extra)
    for number, (relative, added) in enumerate((
            ('packaging/rpm/client-payload.tsv', 'rootfs\tusr/local/bin/extra\tusr/local/bin/extra\n'),
            ('scripts/build-rpm-packages.sh', '# changed\n'))):
        for flag in ('skip-worktree', 'assume-unchanged'):
            path = root / relative
            before = path.read_bytes()
            git(root, 'update-index', '--' + flag, relative)
            path.write_bytes(before + added.encode())
            check(git(root, 'status', '--porcelain', '--untracked-files=all') == '', 'change is visible')
            refuse_rpm(base, root, head, env, f'rpm-hidden-{number}-{flag}', 'frivane-client', 'x86_64', raw,
                       'source checkout hides a file from git status: ' + relative)
            path.write_bytes(before)
            git(root, 'update-index', '--no-' + flag, relative)
            path.write_bytes(before + added.encode())
            try:
                rpm_facts.committed(root, head, relative, 1 << 20)
                raise SystemExit('changed input accepted')
            except rpm.Refusal as error:
                check(relative + ' differs from commit' in str(error), str(error))
            path.write_bytes(before)


def test_rpm(base):
    root = base / 'rpm-src'
    write(root / 'Cargo.lock', b'version = 4\n')
    write(root / 'scripts/build-rpm-packages.sh', stub_script())
    write(root / 'packaging/rpm/client-payload.tsv', PAYLOAD_TSV)
    write(root / 'THIRD-PARTY-NOTICES', b'other-scope\n')
    bare = commit(root)
    env = os.environ.copy()
    client = make_rpm(base, 'frivane-client', 'x86_64')
    assert_refused(run(python('generate-rpm-artifact-sbom.py', '--rpm', str(client),
                              '--source-root', str(root), '--source-commit', bare,
                              '--output', str(base / 'rpm-scope')), env, root),
                   'linux-x64-alma98 notice scope missing', base / 'rpm-scope')
    write(root / 'THIRD-PARTY-NOTICES', b'linux-x64-alma98\n')
    git(root, 'add', 'THIRD-PARTY-NOTICES')
    git(root, '-c', 'user.name=Aegis fixture', '-c', 'user.email=fixture@example.invalid',
        'commit', '-qm', 'notices')
    head = git(root, 'rev-parse', 'HEAD')
    server = make_rpm(base, 'frivane-server', 'aarch64')
    one, two = base / 'rpm-one', base / 'rpm-two'
    first = run(python('generate-rpm-artifact-sbom.py', '--rpm', str(client),
                       '--source-root', str(root), '--source-commit', head, '--output', str(one)),
                env, root)
    second = run(python('generate-rpm-artifact-sbom.py', '--rpm', str(client),
                        '--source-root', str(root), '--source-commit', head, '--output', str(two)),
                 env, root)
    assert_pass(first, one)
    assert_pass(second, two)
    assert_same(one, two)
    document = json.loads((one / 'frivane-client.x86_64.cdx.json').read_text())
    bound = binding_of(one)
    digest = hashlib.sha256(client.read_bytes()).hexdigest()
    check(bound['artifact']['sha256'] == digest, 'RPM binding hash')
    check(bound['source_commit'] == head, 'RPM binding commit')
    check(bound['cargo_lock'] == [{'path': 'Cargo.lock',
                                   'sha256': hashlib.sha256(b'version = 4\n').hexdigest()}],
          'RPM binding lock')
    properties = document['metadata']['component']['properties']
    check({'name': 'aegis:rpm-require', 'value': '/usr/bin/python3'} in properties, 'require')
    for label in ('prein', 'postin'):
        check(any(item['name'] == 'aegis:rpm-script-sha256:' + label for item in properties), label + ' hash')
    check({'name': 'aegis:notice-scope', 'value': 'linux-x64-alma98'} in properties, 'alma scope')
    for path in rpm.ALMA_PATHS:
        check({'name': 'aegis:alma98-path', 'value': path} in properties, path)
    other_arch_packages(base, root, head, env, server)
    alma_client_probes(base, root, head, env)
    scriptlet_size_probes(base, root, head, env)
    real_rpm_shape_probes(base, root, head, env)
    hidden_source_probes(base, root, head, env)
    extra = make_rpm(base, 'frivane-client', 'x86_64')
    # Rebuild with one unexpected member by extending the fixture inputs.
    files = package_files('frivane-client', 'x86_64') + [('usr/local/bin/extra', b'extra', 0o644)]
    extra.write_bytes(rpm.fixture_rpm(
        'frivane-client', '0.3.55', '1.el9', 'x86_64', files,
        list(rpm.REQUIRED_DIRS['frivane-client']), scripts=(('post', POSTIN, 'echo fixture\n'),)))
    assert_refused(run(python('generate-rpm-artifact-sbom.py', '--rpm', str(extra),
                              '--source-root', str(root), '--source-commit', head,
                              '--output', str(base / 'rpm-extra')), env, root),
                   'extra file in RPM', base / 'rpm-extra')
    swapped = make_rpm(base, 'frivane-client', 'x86_64', bad_digest=True)
    assert_refused(run(python('generate-rpm-artifact-sbom.py', '--rpm', str(swapped),
                              '--source-root', str(root), '--source-commit', head,
                              '--output', str(base / 'rpm-swap')), env, root),
                   'payload byte does not match RPM digest', base / 'rpm-swap')
    write(root / 'Cargo.lock', b'version = 4\nforeign\n')
    assert_refused(run(python('generate-rpm-artifact-sbom.py', '--rpm', str(client),
                              '--source-root', str(root), '--source-commit', head,
                              '--output', str(base / 'rpm-lock')), env, root),
                   'Cargo.lock differs from commit', base / 'rpm-lock')


def cargo_env(base):
    env = os.environ.copy()
    env['PATH'] = str(base / 'bin') + os.pathsep + env['PATH']
    return env


def test_desktop_rpm(base):
    root = base / 'desktop-src'
    write(root / 'Cargo.lock', b'version = 4\n')
    write(root / 'scripts/build-rpm-packages.sh', stub_script())
    write(root / 'packaging/rpm/client-payload.tsv', PAYLOAD_TSV)
    assets = {
        'usr/share/applications/dev.aegis.desktop.desktop':
            'aegis-desktop/packaging/dev.aegis.desktop.desktop',
        'usr/share/polkit-1/actions/dev.aegis.desktop.policy':
            'aegis-desktop/packaging/dev.aegis.desktop.policy',
        'usr/share/icons/hicolor/scalable/apps/dev.aegis.desktop.svg':
            'aegis-desktop/packaging/dev.aegis.desktop.svg',
    }
    assets.update(('usr/share/doc/aegis-desktop/' + name, name)
                  for name in ('LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE', 'THIRD-PARTY-NOTICES'))
    recipe = 'aegis-desktop/packaging/aegis-desktop.spec.in'
    for relative in (recipe, *assets.values()):
        write(root / relative, (REPO / relative).read_bytes())
    files = [(path, (root / relative).read_bytes(), 0o644)
             for path, relative in assets.items()]
    files += [(path, elf(), 0o755) for path in
              ('usr/bin/aegis-desktop', 'usr/libexec/aegis-desktop-helper')]
    files += [('usr/bin/frivane-desktop', b'aegis-desktop', 0o120777)]
    files += [('usr/share/aegis-desktop/packages/frivane-client-0.3.55-16411.el9.ARCH.rpm',
               b'published-client', 0o644)]
    files += [('usr/lib/.build-id/ab/' + 'cd' * 19,
               b'../../../../usr/bin/aegis-desktop', 0o120777)]
    files += [('usr/share/aegis-desktop/release.tar.gz', b'published-bundle', 0o644)]
    head = commit(root)
    env = os.environ.copy()
    for arch in ('x86_64', 'aarch64'):
        package = base / ('frivane-desktop-0.3.55-16411.el9.' + arch + '.rpm')

        def invoke(label, members=files, scripts=()):
            package.write_bytes(rpm.fixture_rpm(
                'frivane-desktop', '0.3.55', '16411.el9', arch,
                [(path.replace('ARCH', arch), data, mode) for path, data, mode in members],
                ['usr/share/doc/aegis-desktop', 'usr/share/aegis-desktop',
                 'usr/share/aegis-desktop/packages', 'usr/lib/.build-id',
                 'usr/lib/.build-id/ab'], scripts=scripts))
            out = base / ('desktop-' + arch + '-' + label)
            result = run(python('generate-rpm-artifact-sbom.py', '--rpm', str(package),
                                '--source-root', str(root), '--source-commit', head,
                                '--output', str(out)), env, root)
            return result, out

        first, one = invoke('one')
        assert_pass(first, one)
        second, two = invoke('two')
        assert_pass(second, two)
        assert_same(one, two)
        check(binding_of(one)['artifact']['sha256'] == hashlib.sha256(package.read_bytes()).hexdigest(),
              'Desktop RPM binding hash')
        for label, members, reason in (
                ('extra', files + [('usr/bin/extra', b'extra', 0o644)], 'extra file'),
                ('missing', files[:-1], 'missing a required file'),
                ('foreign', files[:-1] + [(files[-1][0], elf(), 0o644)], 'foreign ELF'),
                ('asset', [(path, b'changed' if path in assets else data, mode)
                           for path, data, mode in files], 'differs from committed source'),
                ('mode', [(path, data, 0o644 if path == 'usr/bin/aegis-desktop' else mode)
                          for path, data, mode in files], 'executable mode'),
                ('alias', [(path, b'wrong' if path == 'usr/bin/frivane-desktop' else data, mode)
                           for path, data, mode in files], 'alias refused'),
                ('link', [(path, b'../../../../etc/passwd' if path.startswith('usr/lib/.build-id/') else data, mode)
                          for path, data, mode in files], 'build-id link')):
            result, out = invoke(label, members)
            assert_refused(result, reason, out)
        result, out = invoke('scriptlet', scripts=(('post', POSTIN, 'echo unexpected\n'),))
        assert_refused(result, 'scriptlets', out)


def elf():
    return b'\x7fELF' + bytes([2, 1, 1]) + b'\x00' * 9 + b'\x03\x00' + b'\x00' * 32


def macho():
    import struct
    return struct.pack('<IIIIIIII', 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)


def test_binary(base, script, binary_name, body, target, locks, manifest_rel, package, version):
    root = base / binary_name
    write(root / 'Cargo.lock', b'version = 4\n')
    write(root / manifest_rel, f'[package]\nname = "{package}"\nversion = "{version}"\n')
    for relative in locks:
        if relative != 'Cargo.lock':
            write(root / relative, b'version = 4\nne\n')
    write(root / 'other-member/Cargo.toml', '[package]\nname = "other-member"\nversion = "0.1.0"\n')
    head = commit(root)
    binary = base / binary_name
    # The file name is the generator's required basename, outside the git tree.
    path = base / (binary_name + '-bin') / binary_name
    write(path, body)
    env = cargo_env(base)
    one, two = base / (binary_name + '-one'), base / (binary_name + '-two')
    common = ['--binary', str(path), '--target', target, '--source-root', str(root),
              '--source-commit', head]
    first = run(python(script, *common, '--output', str(one)), env, root)
    second = run(python(script, *common, '--output', str(two)), env, root)
    assert_pass(first, one)
    assert_pass(second, two)
    assert_same(one, two)
    bound = binding_of(one)
    check(bound['artifact']['sha256'] == hashlib.sha256(body).hexdigest(), 'binary hash')
    check(bound['source_commit'] == head, 'binary commit')
    check({row['path'] for row in bound['cargo_lock']} == set(locks), 'binary locks')
    changed = base / (binary_name + '-bin2') / binary_name
    write(changed, body + b'\x01')
    third = run(python(script, '--binary', str(changed), '--target', target,
                       '--source-root', str(root), '--source-commit', head,
                       '--output', str(base / (binary_name + '-three'))), env, root)
    assert_pass(third, base / (binary_name + '-three'))
    check(binding_of(one)['artifact']['sha256'] != binding_of(
        base / (binary_name + '-three'))['artifact']['sha256'], 'substituted file kept its hash')
    check((one / (binary_name + '.cdx.json')).read_bytes() !=
          (base / (binary_name + '-three') / (binary_name + '.cdx.json')).read_bytes(),
          'substituted file kept its SBOM')
    link = base / (binary_name + '-link') / binary_name
    link.parent.mkdir()
    link.symlink_to(path)
    assert_refused(run(python(script, '--binary', str(link), '--target', target,
                              '--source-root', str(root), '--source-commit', head,
                              '--output', str(base / (binary_name + '-symlink'))), env, root),
                   'symlink', base / (binary_name + '-symlink'))
    write(root / locks[0], (root / locks[0]).read_bytes() + b'foreign\n')
    assert_refused(run(python(script, *common, '--output', str(base / (binary_name + '-lock'))),
                       env, root), 'Cargo.lock differs from commit',
                   base / (binary_name + '-lock'))


def test_wrong_bytes(base):
    root = base / 'wrong'
    write(root / 'Cargo.lock', b'version = 4\n')
    write(root / 'aegis-provision/Cargo.toml', '[package]\nname = "aegis-provision"\nversion = "0.3.55"\n')
    write(root / 'tools/macos/aegis-network-extension/Cargo.toml',
          '[package]\nname = "aegis-network-extension"\nversion = "0.1.0"\n')
    write(root / 'tools/macos/aegis-network-extension/Cargo.lock', b'version = 4\nne\n')
    head = commit(root)
    env = cargo_env(base)
    text = base / 'wrong-bin' / 'aegis-provision'
    write(text, b'not-an-executable')
    assert_refused(run(python('generate-provision-cli-sbom.py', '--binary', str(text),
                              '--target', 'x86_64-unknown-linux-gnu', '--source-root', str(root),
                              '--source-commit', head, '--output', str(base / 'wrong-provision')),
                       env, root), 'not an accepted executable', base / 'wrong-provision')
    host = base / 'wrong-bin' / 'aegis-ne-host'
    write(host, elf())
    assert_refused(run(python('generate-macos-gui-host-sbom.py', '--binary', str(host),
                              '--target', 'aarch64-apple-darwin', '--source-root', str(root),
                              '--source-commit', head, '--output', str(base / 'wrong-host')),
                       env, root), 'not an accepted executable', base / 'wrong-host')


def main():
    test_build_script_and_counts()
    with tempfile.TemporaryDirectory(prefix='aegis-gap-sbom-') as temporary:
        base = Path(temporary)
        bindir = base / 'bin'
        bindir.mkdir()
        cargo = bindir / 'cargo'
        cargo.write_text(CARGO)
        cargo.chmod(0o755)
        test_rpm(base)
        test_desktop_rpm(base)
        test_binary(base, 'generate-provision-cli-sbom.py', 'aegis-provision', elf(),
                    'x86_64-unknown-linux-gnu', ('Cargo.lock',),
                    'aegis-provision/Cargo.toml', 'aegis-provision', '0.3.55')
        test_binary(base, 'generate-macos-gui-host-sbom.py', 'aegis-ne-host', macho(),
                    'aarch64-apple-darwin',
                    ('Cargo.lock', 'tools/macos/aegis-network-extension/Cargo.lock'),
                    'tools/macos/aegis-network-extension/Cargo.toml',
                    'aegis-network-extension', '0.1.0')
        test_wrong_bytes(base)
    print('PASS: RPM, provision CLI and Mac GUI host SBOMs match across runs and refuse '
          'a substituted file, a foreign lock, and an extra RPM member')


if __name__ == '__main__':
    main()
