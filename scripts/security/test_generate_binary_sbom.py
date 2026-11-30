#!/usr/bin/env python3
"""The shipped-binary SBOM is byte-stable and refuses a dirty source."""

from pathlib import Path
import hashlib
import json
import os
import subprocess
import tempfile

SCRIPT = Path(__file__).with_name('generate-binary-sbom.py')


def run(*argv, cwd, env):
    return subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True)


def cargo_text() -> str:
    return r"""#!/usr/bin/env python3
import json, pathlib, sys, tomllib, uuid
a = sys.argv[1:]
if a == ['cyclonedx', '--version']:
    print('cargo-cyclonedx-cyclonedx 0.5.9')
    raise SystemExit(0)
if '--override-filename' not in a or '--manifest-path' not in a:
    raise SystemExit(2)
prefix = a[a.index('--override-filename') + 1]
manifest = pathlib.Path(a[a.index('--manifest-path') + 1])
data = tomllib.loads(manifest.read_text())
members = data.get('workspace', {}).get('members') or ['.']
root = manifest.parent
for member in members:
    path = root / member
    package = tomllib.loads((path / 'Cargo.toml').read_text())['package']
    bom = {
        'bomFormat': 'CycloneDX', 'specVersion': '1.5',
        'serialNumber': 'urn:uuid:' + str(uuid.uuid4()),
        'metadata': {'timestamp': '1999-01-01T00:00:00Z',
                     'component': {'type': 'application', 'name': package['name'],
                                   'version': package['version']}},
        'components': [{'type': 'library', 'name': 'serde', 'version': '1.0.0'}],
    }
    (path / (prefix + '.json')).write_text(json.dumps(bom))
"""


def fixture(base: Path) -> Path:
    root = base / 'repo'
    (root / 'aegis-client').mkdir(parents=True)
    (root / 'aegis-server').mkdir()
    ne = root / 'tools/macos/aegis-network-extension'
    ne.mkdir(parents=True)
    policy = root / 'tools/rpm-policy'
    policy.mkdir()
    (root / 'Cargo.toml').write_text(
        '[workspace]\nmembers = ["aegis-client", "aegis-server", "tools/rpm-policy"]\n')
    (root / 'Cargo.lock').write_text('version = 4\n')
    (root / 'aegis-client/Cargo.toml').write_text('[package]\nname = "aegis-client"\nversion = "0.3.50"\n')
    (root / 'aegis-server/Cargo.toml').write_text('[package]\nname = "aegis-server"\nversion = "0.3.50"\n')
    (policy / 'Cargo.toml').write_text('[package]\nname = "aegis-rpm-policy"\nversion = "0.1.0"\n')
    (ne / 'Cargo.toml').write_text(
        '[package]\nname = "aegis-network-extension"\nversion = "0.1.0"\n'
        '[workspace]\n[features]\napple = []\n')
    (ne / 'Cargo.lock').write_text('version = 4\n')
    (root / 'THIRD-PARTY-NOTICES').write_text('other-scope\n')
    bin_dir = base / 'bin'
    bin_dir.mkdir()
    cargo = bin_dir / 'cargo'
    cargo.write_text(cargo_text())
    cargo.chmod(0o755)
    run('git', 'init', '-q', cwd=root, env=os.environ)
    run('git', 'add', '.', cwd=root, env=os.environ)
    run('git', '-c', 'user.name=Aegis test', '-c', 'user.email=test@example.invalid',
        'commit', '-qm', 'fixture', cwd=root, env=os.environ)
    return root


def binaries(base: Path, client: bytes, carrier: bytes = b'\x7fELF' + b'carrier',
             policy: bytes = b'(type fixture)\n') -> list[str]:
    paths = []
    named = (('client', client), ('server', b'server-bytes'), ('ne', b'ne-library'),
             ('alma-carrier', carrier), ('aegis_client.cil', policy))
    for name, body in named:
        path = base / name
        path.write_bytes(body)
        paths.append(str(path))
    return paths


def invoke(root: Path, base: Path, output: Path, target: str, argv: list[str]):
    env = dict(os.environ)
    env['PATH'] = str(base / 'bin') + os.pathsep + env['PATH']
    env['AEGIS_SBOM_SOURCE_ROOT'] = str(root)
    return run('python3', '-I', '-B', str(SCRIPT), str(output), target, *argv,
               cwd=root, env=env)


def generate(root: Path, base: Path, output: Path, client: bytes):
    return invoke(root, base, output, 'x86_64-unknown-linux-gnu', binaries(base, client))


def assert_refused(result, text, output: Path):
    assert result.returncode == 2, (result.returncode, result.stdout, result.stderr)
    assert text in result.stderr, result.stderr
    assert not output.exists(), output


with tempfile.TemporaryDirectory(prefix='aegis-binary-sbom-') as temporary:
    base = Path(temporary)
    root = fixture(base)
    present = binaries(base, b'client-one')
    assert_refused(invoke(root, base, base / 'no-scope', 'x86_64-unknown-linux-gnu', present),
                   'linux-x64-alma98 notice scope missing', base / 'no-scope')
    (root / 'THIRD-PARTY-NOTICES').write_text('linux-x64-alma98\n')
    added = run('git', 'add', 'THIRD-PARTY-NOTICES', cwd=root, env=os.environ)
    assert added.returncode == 0, added.stderr
    committed = run('git', '-c', 'user.name=Aegis test', '-c', 'user.email=test@example.invalid',
                    'commit', '-qm', 'scope', cwd=root, env=os.environ)
    assert committed.returncode == 0, committed.stderr
    assert_refused(invoke(root, base, base / 'missing-args', 'x86_64-unknown-linux-gnu', present[:3]),
                   'aegis_client.cil', base / 'missing-args')
    renamed = binaries(base, b'client-one')
    renamed_carrier = base / 'alma-carrier-renamed'
    renamed_carrier.write_bytes(b'\x7fELF' + b'carrier')
    renamed[3] = str(renamed_carrier)
    assert_refused(invoke(root, base, base / 'renamed', 'x86_64-unknown-linux-gnu', renamed),
                   'renamed alma path', base / 'renamed')
    absent = binaries(base, b'client-one')
    absent[3] = str(base / 'missing' / 'alma-carrier')
    assert_refused(invoke(root, base, base / 'missing-file', 'x86_64-unknown-linux-gnu', absent),
                   'missing alma path', base / 'missing-file')
    assert_refused(invoke(root, base, base / 'text-carrier', 'x86_64-unknown-linux-gnu',
                          binaries(base, b'client-one', carrier=b'not-elf')),
                   'alma-carrier is not an ELF', base / 'text-carrier')
    assert_refused(invoke(root, base, base / 'elf-policy', 'x86_64-unknown-linux-gnu',
                          binaries(base, b'client-one', policy=b'\x7fELFpolicy')),
                   'foreign ELF', base / 'elf-policy')
    assert_refused(invoke(root, base, base / 'foreign-target', 'aarch64-unknown-linux-gnu', present),
                   'only for x86_64 AlmaLinux 9.8', base / 'foreign-target')
    other = invoke(root, base, base / 'arm', 'aarch64-unknown-linux-gnu', present[:3])
    assert other.returncode == 0, (other.stdout, other.stderr)
    assert not (base / 'arm' / 'aegis-rpm-policy.cdx.json').exists()
    arm_receipt = json.loads((base / 'arm' / 'receipt.json').read_text())
    assert 'alma98_x64' not in arm_receipt
    first = generate(root, base, base / 'one', b'client-one')
    assert first.returncode == 0, (first.stdout, first.stderr)
    second = generate(root, base, base / 'two', b'client-one')
    assert second.returncode == 0, (second.stdout, second.stderr)
    bodies = {
        'aegis-client': b'client-one', 'aegis-server': b'server-bytes',
        'aegis-network-extension': b'ne-library', 'aegis-rpm-policy': b'\x7fELF' + b'carrier',
    }
    for name, body in bodies.items():
        left = (base / 'one' / (name + '.cdx.json')).read_bytes()
        right = (base / 'two' / (name + '.cdx.json')).read_bytes()
        assert left == right, name + ' changed between identical runs'
        bom = json.loads(left)
        component = bom['metadata']['component']
        digest = hashlib.sha256(body).hexdigest()
        assert {'alg': 'SHA-256', 'content': digest} in component['hashes']
        assert {'name': 'aegis:binary-sha256', 'value': digest} in component['properties']
        assert bom['serialNumber'].startswith('urn:uuid:')
    receipt = json.loads((base / 'one' / 'receipt.json').read_text())
    assert receipt['features']['aegis-rpm-policy'] == 'none'
    assert receipt['alma98_x64']['notice_scope'] == 'linux-x64-alma98'
    paths = receipt['alma98_x64']['paths']
    assert paths['usr/lib/aegis/alma-carrier'] == hashlib.sha256(b'\x7fELF' + b'carrier').hexdigest()
    assert paths['usr/lib/aegis/aegis_client.cil'] == hashlib.sha256(b'(type fixture)\n').hexdigest()
    changed = generate(root, base, base / 'three', b'client-two')
    assert changed.returncode == 0, (changed.stdout, changed.stderr)
    assert (base / 'one/aegis-client.cdx.json').read_bytes() != (base / 'three/aegis-client.cdx.json').read_bytes()
    assert (base / 'one/aegis-server.cdx.json').read_bytes() == (base / 'three/aegis-server.cdx.json').read_bytes()
    link = base / 'linked'
    link.symlink_to(base / 'client')
    env = dict(os.environ)
    env['PATH'] = str(base / 'bin') + os.pathsep + env['PATH']
    env['AEGIS_SBOM_SOURCE_ROOT'] = str(root)
    linked = run('python3', '-I', '-B', str(SCRIPT), str(base / 'linked-out'),
                 'x86_64-unknown-linux-gnu', str(link), str(base / 'server'), str(base / 'ne'),
                 str(base / 'alma-carrier'), str(base / 'aegis_client.cil'),
                 cwd=root, env=env)
    assert linked.returncode != 0
    assert 'symlink' in linked.stderr
    with (root / 'Cargo.toml').open('a') as handle:
        handle.write('# uncommitted\n')
    dirty = generate(root, base, base / 'dirty', b'client-one')
    assert dirty.returncode != 0
    assert 'source input differs from HEAD' in dirty.stderr
    assert not (base / 'dirty/receipt.json').exists()

print('PASS: shipped-binary SBOM bytes follow the binary hash and refuse a dirty manifest')
