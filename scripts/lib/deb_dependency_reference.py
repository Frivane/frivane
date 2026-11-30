"""Build-only Debian runtime reference: real dpkg metadata, never a version map."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import subprocess
import sys

from . import linux_elf_imports as elf

SCHEMA = 'aegis_deb_dependency_reference_v1'
TRIPLETS = {'amd64': 'x86_64-linux-gnu', 'arm64': 'aarch64-linux-gnu',
            'armhf': 'arm-linux-gnueabihf'}
PACKAGES = ('libc6', 'libgcc-s1')
SAFE_NAME = re.compile(r'[A-Za-z0-9_+.-]+')


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('duplicate dependency reference JSON key')
        obj[key] = value
    return obj


def symbols_sonames(data):
    # Installed binary symbols files, not source templates with architecture
    # patterns. Keep their bytes intact for dpkg's authoritative symbol floors.
    names = set()
    for line in data.decode('utf-8').splitlines():
        if not line or line[0].isspace() or line[0] in '#*|':
            continue
        name = line.split()[0]
        if not SAFE_NAME.fullmatch(name) or name in names:
            raise ValueError('invalid or duplicate symbols SONAME')
        names.add(name)
    if not names:
        raise ValueError('reference has no symbols SONAMEs')
    return names


def inspect_elf(data, arch):
    if (len(data) < 52 or data[:4] != b'\x7fELF' or
            data[4:7] != bytes([1 if arch == 'armhf' else 2, 1, 1]) or
            int.from_bytes(data[18:20], 'little') != elf.MACHINES[arch]):
        raise ValueError('wrong-architecture dependency reference/payload ELF')
    info = elf.inspect(data)
    # A payload's RPATH is searched ahead of system directories inside a build
    # tree. Refuse it rather than let an RPM or bundled alias shadow the reference.
    image = elf._Elf(data)
    _, sections = elf._sections(image)
    for section in sections:
        if section['type'] == elf.SHT_DYNAMIC:
            raw = image.blob(section['offset'], section['size'])
            fmt = '<qQ' if image.is64 else '<iI'
            if len(raw) % struct.calcsize(fmt):
                raise ValueError('malformed dependency reference/payload dynamic table')
            for tag, _ in struct.iter_unpack(fmt, raw):
                if tag == 0:
                    break
                if tag in (15, 29):
                    raise ValueError('RPATH/RUNPATH is not allowed with dependency reference')
    return info


def inventory(root):
    result = set()
    for current, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            path = Path(current) / name
            mode = path.lstat().st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise ValueError('dependency reference contains a symlink or special file')
            if stat.S_ISREG(mode):
                result.add(path.relative_to(root).as_posix())
    return result


def load(root, arch):
    """Validate exact inventory, digests, target architecture and metadata coverage."""
    if root.is_symlink() or not root.is_dir():
        raise ValueError('dependency reference must be a regular directory')
    root = root.resolve(strict=True)
    actual = inventory(root)
    doc = json.loads((root / 'manifest.json').read_text(), object_pairs_hook=unique_object)
    if (set(doc) != {'schema', 'arch', 'packages'} or doc['schema'] != SCHEMA or
            doc['arch'] != arch or set(doc['packages']) != set(PACKAGES)):
        raise ValueError('dependency reference schema, architecture or provider set mismatch')
    expected = {'manifest.json'}
    providers, libraries = [], {}
    for pkg in PACKAGES:
        record = doc['packages'][pkg]
        if (set(record) != {'version', 'files'} or not isinstance(record['version'], str) or
                not re.fullmatch(r'[0-9][A-Za-z0-9.+:~\-]*', record['version']) or
                not isinstance(record['files'], dict)):
            raise ValueError('invalid dependency reference provider record')
        prefix = 'providers/' + pkg + '/'
        for name, digest in record['files'].items():
            path = PurePosixPath(name)
            if (path.is_absolute() or '..' in path.parts or str(path) != name or
                    not name.startswith(prefix) or name in expected or
                    not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest)):
                raise ValueError('invalid dependency reference inventory path/digest')
            expected.add(name)
            if name not in actual or hashlib.sha256((root / name).read_bytes()).hexdigest() != digest:
                raise ValueError('dependency reference file missing or digest mismatch')
        provider = root / 'providers' / pkg
        metadata = {prefix + 'DEBIAN/' + kind for kind in ('symbols', 'shlibs')}
        if not metadata <= record['files'].keys():
            raise ValueError('dependency reference requires symbols and shlibs metadata')
        names = symbols_sonames((provider / 'DEBIAN/symbols').read_bytes())
        libdir = 'lib/' + TRIPLETS[arch] + '/'
        wanted = metadata | {prefix + libdir + name for name in names}
        if set(record['files']) != wanted:
            raise ValueError('dependency reference libraries do not match symbols inventory')
        for name in names:
            if name in libraries:
                raise ValueError('duplicate dependency reference library provider')
            path = provider / libdir / name
            libraries[name] = inspect_elf(path.read_bytes(), arch)
        providers.append(provider)
    if actual != expected:
        raise ValueError('untracked dependency reference files')
    for info in libraries.values():
        check_needed(info, libraries)
    return providers, libraries


def check_needed(info, libraries):
    needed = set(info['needed']) | {name for name, _ in info['verneed']}
    if not needed <= libraries.keys():
        raise ValueError('ELF imports not covered by dependency reference: ' +
                         ', '.join(sorted(needed - libraries.keys())))


def backend_options(root, arch, files, work):
    providers, libraries = load(root, arch)
    needed = set()
    for path in files:
        if path.name in libraries:
            raise ValueError('payload library would shadow dependency reference')
        info = inspect_elf(path.read_bytes(), arch)
        check_needed(info, libraries)
        needed.update(info['needed'])
    # An empty private dpkg database stops installed host package metadata from
    # substituting for these provider build trees. No changes to the host DB.
    database = work / 'dpkg-empty'
    database.mkdir()
    (database / 'status').write_bytes(b'')
    (database / 'info').mkdir()
    doc = json.loads((root / 'manifest.json').read_text())
    digest = hashlib.sha256((root / 'manifest.json').read_bytes()).hexdigest()
    print('DEB dependency reference: arch=' + arch + ' manifest_sha256=' + digest + ' ' +
          ' '.join(pkg + '=' + doc['packages'][pkg]['version'] for pkg in PACKAGES), file=sys.stderr)
    # -S changes roots, not the directory list. Native AlmaLinux does not
    # search /lib/<Debian triplet> by default. Supply that LOGICAL directory:
    # Dpkg::Shlibs prefixes it with each -S root before trying the host root.
    # An absolute snapshot directory would instead be prefixed twice under -S.
    libdir = 'lib/' + TRIPLETS[arch] + '/'
    paths, symbols = {}, {}
    for provider in providers:
        for name in symbols_sonames((provider / 'DEBIAN/symbols').read_bytes()):
            paths[name] = str(provider / libdir / name)
            symbols[name] = str(provider / 'DEBIAN/symbols')
    options = ['--admindir=' + str(database), '-v', '-l/' + libdir.rstrip('/')]
    options += ['-S' + str(p) for p in providers]
    return options, {'libraries': paths, 'symbols': symbols, 'needed': needed}


def query(*args):
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(('DPKG_', 'DEB_'))}
    env['LC_ALL'] = 'C'
    return subprocess.check_output(['dpkg-query', *args], text=True,
                                   env=env, timeout=60)


def create(root, arch):
    """Snapshot installed target packages on a Debian-compatible trusted host.

    No apt/download/compiler/ELF execution. Caller must supply a fresh output;
    manifest is written last and incomplete output is not a usable reference.
    """
    root.mkdir(parents=True, exist_ok=False)
    packages = {}
    for pkg in PACKAGES:
        identity = pkg + ':' + arch
        status, found_arch, version = query('-W', '-f=${Status}\t${Architecture}\t${Version}\n', identity).strip().split('\t')
        if status != 'install ok installed' or found_arch != arch:
            raise ValueError('reference producer needs installed target-architecture ' + pkg)
        metadata = {kind: query('--control-show', identity, kind).encode()
                    for kind in ('symbols', 'shlibs')}
        paths = [Path(name) for name in query('-L', identity).splitlines()
                 if name.startswith('/')]
        contents = {'DEBIAN/' + kind: data for kind, data in metadata.items()}
        for name in symbols_sonames(metadata['symbols']):
            candidates = [p for p in paths if p.name == name and p.is_file()]
            if not candidates:
                raise ValueError('installed provider lacks symbols library: ' + name)
            copies = {p.read_bytes() for p in candidates}
            if len(copies) != 1:
                raise ValueError('ambiguous installed library aliases: ' + name)
            data = copies.pop()
            inspect_elf(data, arch)
            contents['lib/' + TRIPLETS[arch] + '/' + name] = data
        files = {}
        for relative, data in contents.items():
            name = 'providers/' + pkg + '/' + relative
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            files[name] = hashlib.sha256(data).hexdigest()
        packages[pkg] = {'version': version, 'files': files}
    (root / 'manifest.json').write_text(json.dumps({
        'schema': SCHEMA, 'arch': arch, 'packages': packages}, indent=2, sort_keys=True) + '\n')
    load(root, arch)
