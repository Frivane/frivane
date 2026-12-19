#!/usr/bin/env python3
"""Read one binary RPM and refuse a payload that is not the build-script set.

The reader understands the RPM lead, the signature and main headers, and a
cpio newc payload (gzip, xz, zstd, or uncompressed). It does not run scripts.
Paths are the copy list of scripts/build-rpm-packages.sh after that script's
license remap, and for the client the rows of packaging/rpm/client-payload.tsv.
usr/lib/aegis/alma-carrier and usr/lib/aegis/aegis_client.cil
are required only on the x86_64 aegis-client package. An extra regular file,
a foreign ELF, or an extra directory refuses.
Desktop parsing is opt-in; its separate inventory admits only build-id links
to the two Desktop executables, without following a filesystem link.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import lzma
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from artifact_sbom_facts import Refusal, require, sha256


MAGIC_LEAD = b'\xed\xab\xee\xdb'
MAGIC_HEADER = b'\x8e\xad\xe8\x01\x00\x00\x00\x00'
MAX_RPM = 512 << 20
MAX_MEMBER = 64 << 20
MAX_FILES = 256
MAX_STRING = 4096
MAX_SCRIPTLET = 1 << 16
SHA256_ALGO = 8
STRING = 6
STRING_ARRAY = 8
INT16 = 3
INT32 = 4
NAME, VERSION, RELEASE, LICENSE = 1000, 1001, 1002, 1014
ARCH, PAYLOAD_FORMAT, PAYLOAD_COMPRESSOR = 1022, 1124, 1125
PREIN, POSTIN, PREUN, POSTUN = 1023, 1024, 1025, 1026
FILESIZES, FILEMODES, FILEDIGESTS = 1028, 1030, 1035
FILELINKTOS, FILEUSERNAME, FILEGROUPNAME = 1036, 1039, 1040
REQUIRENAME, DIRINDEXES, BASENAMES, DIRNAMES = 1049, 1116, 1117, 1118
FILEDIGESTALGO = 5011
PROJECT_LICENSES = (
    'usr/share/doc/aegis/LICENSE-MIT', 'usr/share/doc/aegis/LICENSE-APACHE',
    'usr/share/doc/aegis/NOTICE', 'usr/share/doc/aegis/THIRD-PARTY-NOTICES')
THIRD_PARTY = (
    'usr/share/doc/aegis/third-party/h2/LICENSE',
    'usr/share/doc/aegis/third-party/tungstenite/LICENSE-MIT',
    'usr/share/doc/aegis/third-party/tungstenite/LICENSE-APACHE',
    'usr/share/doc/aegis/third-party/quinn-proto/LICENSE-MIT',
    'usr/share/doc/aegis/third-party/quinn-proto/LICENSE-APACHE',
    'usr/share/doc/aegis/third-party/tomli/LICENSE',
    'usr/share/doc/aegis/third-party/tomli/tomli-2.3.1.cdx.json')
SHARED = PROJECT_LICENSES + THIRD_PARTY
SERVER_FILES = (
    'usr/local/bin/aegis-server', 'usr/lib/systemd/system/aegis-server.service',
    'usr/lib/systemd/system-preset/90-aegis-server.preset',
    'usr/lib/sysusers.d/aegis-server.conf', 'usr/lib/tmpfiles.d/aegis-server.conf',
    'etc/default/aegis-server', 'usr/share/aegis/examples/aegis-server.toml.example',
    'usr/share/aegis/scripts/generate-relay-materials.sh',
    'usr/share/aegis/scripts/render-client-bundle.sh',
    'usr/share/aegis/scripts/package-client-bundle.sh',
    'usr/share/doc/aegis/README.server.Debian', 'usr/share/doc/aegis/README.md') + SHARED
CLIENT_FILES = (
    'usr/local/bin/aegis-client', 'usr/lib/systemd/system/aegis-client.service',
    'usr/lib/systemd/system-preset/90-aegis-client.preset',
    'usr/lib/tmpfiles.d/aegis-client.conf', 'etc/default/aegis-client',
    'usr/share/doc/aegis/README.client.Debian',
    'usr/share/aegis/examples/config.example.toml') + SHARED
# AlmaLinux 9.8 x86_64 client only. The build script quotes both paths; other
# client architectures and the server package refuse them as extra files.
ALMA_ARCH = 'x86_64'
ALMA_CARRIER = 'usr/lib/aegis/alma-carrier'
ALMA_POLICY = 'usr/lib/aegis/aegis_client.cil'
ALMA_PATHS = (ALMA_CARRIER, ALMA_POLICY)
ELF_MAGIC = b'\x7fELF'
ROLE_ELF = {
    'frivane-server': 'usr/local/bin/aegis-server',
    'frivane-client': 'usr/local/bin/aegis-client',
}
REQUIRED_DIRS = {
    'frivane-server': ('etc/aegis', 'etc/aegis/server', 'var/lib/aegis-server'),
    'frivane-client': ('etc/aegis', 'etc/aegis/client', 'var/lib/aegis-client',
                     'var/log/aegis-client')}
AUTO_DIRS = (
    'usr/share/doc/{package}', 'usr/share/doc/{package}/third-party',
    'usr/share/doc/{package}/third-party/h2',
    'usr/share/doc/{package}/third-party/tungstenite',
    'usr/share/doc/{package}/third-party/quinn-proto',
    'usr/share/doc/{package}/third-party/tomli',
    'usr/share/doc/aegis', 'usr/share/aegis', 'usr/share/aegis/scripts',
    'usr/share/aegis/examples')
REMAP_LINES = (
    'usr/share/doc/aegis/LICENSE-MIT|usr/share/doc/aegis/LICENSE-APACHE|'
    'usr/share/doc/aegis/NOTICE|usr/share/doc/aegis/THIRD-PARTY-NOTICES)',
    'copy_rootfs_file "$1" "${stage_root}" "usr/share/doc/${package_name}/${1##*/}"',
    'usr/share/doc/aegis/third-party/h2/LICENSE|'
    'usr/share/doc/aegis/third-party/tungstenite/LICENSE-MIT|'
    'usr/share/doc/aegis/third-party/tungstenite/LICENSE-APACHE|'
    'usr/share/doc/aegis/third-party/quinn-proto/LICENSE-MIT|'
    'usr/share/doc/aegis/third-party/quinn-proto/LICENSE-APACHE|'
    'usr/share/doc/aegis/third-party/tomli/LICENSE|'
    'usr/share/doc/aegis/third-party/tomli/tomli-2.3.1.cdx.json)',
    'copy_rootfs_file "$1" "${stage_root}" '
    '"usr/share/doc/${package_name}/${1#usr/share/doc/aegis/}"',
    '%dir /etc/aegis/server', '%dir /var/lib/aegis-server',
    '%dir /etc/aegis/client', '%dir /var/lib/aegis-client', '%dir /var/log/aegis-client')


def source_paths():
    return set(SERVER_FILES + CLIENT_FILES + ALMA_PATHS)


def payload_path(package, source):
    package = package.replace("frivane-", "aegis-")
    if source in PROJECT_LICENSES:
        return 'usr/share/doc/' + package + '/' + source.rsplit('/', 1)[-1]
    prefix = 'usr/share/doc/aegis/'
    if source in THIRD_PARTY:
        return 'usr/share/doc/' + package + '/' + source[len(prefix):]
    return source


def client_payload(text):
    """Destinations of packaging/rpm/client-payload.tsv, the rows stage-client adds."""
    found = []
    for line in text.splitlines():
        if line.startswith('#'):
            continue
        row = line.split('\t')
        require(len(row) == 3 and row[0] in ('rootfs', 'repo') and
                re.fullmatch(r'(?:usr|etc)/[A-Za-z0-9._@/-]+', row[2]) and _norm(row[2]) == row[2],
                'client payload row refused')
        found.append(row[2])
    require(found and len(set(found)) == len(found), 'client payload list is empty or repeated')
    return tuple(found)


def expected_files(package, arch=None, payload=()):
    sources = SERVER_FILES if package == 'frivane-server' else CLIENT_FILES
    require(package in REQUIRED_DIRS, 'RPM package is not aegis-server or aegis-client')
    files = {payload_path(package, source) for source in sources}
    files.add('usr/local/bin/' + package)
    files.add('usr/lib/aegis/' + package + '-migration')
    if package == 'frivane-client':
        files.update(payload)
    if package == 'frivane-client' and arch == ALMA_ARCH:
        files.update(ALMA_PATHS)
    return files


def allowed_directories(package, files):
    allowed = {row.format(package=package.replace("frivane-", "aegis-")) for row in AUTO_DIRS}
    allowed.update(REQUIRED_DIRS[package])
    for path in list(files) + list(REQUIRED_DIRS[package]):
        parent = path
        while '/' in parent:
            parent = parent.rsplit('/', 1)[0]
            allowed.add(parent)
    return allowed


def require_build_script(text):
    found = set(re.findall(r'"((?:usr|etc)/[^"$]+)"', text))
    require(found == source_paths(), 'RPM build script file list drifted')
    for line in REMAP_LINES:
        require(line in text, 'RPM build script remap drifted')


def _align(store, alignment):
    pad = (alignment - (len(store) % alignment)) % alignment
    store.extend(b'\x00' * pad)


def header_bytes(entries, pad=True):
    """entries are (tag, type, raw, count) in store order."""
    store, index = bytearray(), []
    aligns = {INT16: 2, INT32: 4}
    for tag, kind, raw, count in entries:
        _align(store, aligns.get(kind, 1))
        index.append((tag, kind, len(store), count))
        store.extend(raw)
    if pad:
        store.extend(b'\x00' * (-len(store) % 8))
    out = bytearray(MAGIC_HEADER)
    out.extend(struct.pack('>II', len(index), len(store)))
    for tag, kind, offset, count in index:
        out.extend(struct.pack('>IIII', tag, kind, offset, count))
    out.extend(store)
    return bytes(out)


def _read_header(data, offset):
    require(data[offset:offset + 8] == MAGIC_HEADER, 'RPM header magic mismatch')
    count, size = struct.unpack_from('>II', data, offset + 8)
    require(0 < count <= 512 and 0 < size <= 2 << 20, 'RPM header size refused')
    index_at = offset + 16
    end = index_at + count * 16 + size
    require(end <= len(data), 'RPM header truncated')
    store = data[index_at + count * 16:end]
    entries = {}
    for number in range(count):
        tag, kind, at, items = struct.unpack_from('>IIII', data, index_at + number * 16)
        require(tag not in entries, 'duplicate RPM header tag')
        entries[tag] = (kind, at, items)
    return entries, store, end


def _blob(store, offset, size):
    require(0 <= offset and offset + size <= len(store), 'RPM header value is out of range')
    return store[offset:offset + size]


def _string(store, offset, limit=MAX_STRING):
    end = store.find(b'\x00', offset)
    require(end != -1 and end - offset <= limit, 'RPM string is missing or too long')
    return store[offset:end].decode('utf-8')


def _strings(store, offset, count):
    require(0 < count <= MAX_FILES, 'RPM string array size refused')
    rows = []
    for _ in range(count):
        rows.append(_string(store, offset))
        offset = store.find(b'\x00', offset) + 1
    return rows


def _ints(store, offset, count, size):
    raw = _blob(store, offset, count * size)
    code = {2: 'H', 4: 'I'}[size]
    return list(struct.unpack('>' + code * count, raw))


def _one_string(entries, store, tag):
    kind, offset, count = entries[tag]
    require(kind == STRING and count == 1, 'RPM string tag has an unexpected type')
    return _string(store, offset)


def _optional_string(entries, store, tag):
    if tag not in entries:
        return None
    return _one_string(entries, store, tag)


def header_files(entries, store):
    require(all(tag in entries for tag in
                (BASENAMES, DIRNAMES, DIRINDEXES, FILESIZES, FILEMODES, FILEDIGESTS,
                 FILEUSERNAME, FILEGROUPNAME, FILEDIGESTALGO)),
            'RPM file inventory is incomplete')
    names = _strings(store, entries[BASENAMES][1], entries[BASENAMES][2])
    directories = _strings(store, entries[DIRNAMES][1], entries[DIRNAMES][2])
    indexes = _ints(store, entries[DIRINDEXES][1], entries[DIRINDEXES][2], 4)
    sizes = _ints(store, entries[FILESIZES][1], entries[FILESIZES][2], 4)
    modes = _ints(store, entries[FILEMODES][1], entries[FILEMODES][2], 2)
    digests = _strings(store, entries[FILEDIGESTS][1], entries[FILEDIGESTS][2])
    users = _strings(store, entries[FILEUSERNAME][1], entries[FILEUSERNAME][2])
    groups = _strings(store, entries[FILEGROUPNAME][1], entries[FILEGROUPNAME][2])
    links = (_strings(store, entries[FILELINKTOS][1], entries[FILELINKTOS][2])
             if FILELINKTOS in entries else [''] * len(names))
    count = len(names)
    require(len({count, len(indexes), len(sizes), len(modes), len(digests), len(users),
                 len(groups), len(links)}) == 1, 'RPM file columns disagree')
    algo = _ints(store, entries[FILEDIGESTALGO][1], 1, 4)
    require(algo == [SHA256_ALGO], 'RPM file digests are not SHA-256')
    rows = []
    for name, index, size, mode, digest, user, group, link in zip(
            names, indexes, sizes, modes, digests, users, groups, links):
        require(0 <= index < len(directories), 'RPM directory index is out of range')
        require(user == 'root' and group == 'root', 'RPM member is not owned by root')
        directory = directories[index]
        require(directory.startswith('/') and directory.endswith('/') and '..' not in directory,
                'RPM directory name is unsafe')
        require('/' not in name and name not in ('.', '..'), 'RPM basename is unsafe')
        full = directory + name if name else directory[:-1]
        rows.append({'path': _norm(full), 'size': size, 'mode': mode,
                     'digest': digest.lower(), 'link': link})
    return rows


def _norm(path):
    if path.startswith('./'):
        path = path[2:]
    path = path.lstrip('/')
    parts = path.split('/')
    require(path and '..' not in parts and '.' not in parts and '' not in parts,
            'RPM path is unsafe: ' + path[:80])
    return path


def _script_hashes(entries, store):
    found = {}
    for tag, label in ((PREIN, 'prein'), (POSTIN, 'postin'), (PREUN, 'preun'), (POSTUN, 'postun')):
        if tag not in entries:
            continue
        kind, offset, count = entries[tag]
        require(kind == STRING and count == 1, 'RPM scriptlet is not a string')
        text = _string(store, offset, MAX_SCRIPTLET).encode()
        found[label] = sha256(text)
    return found


def decompress(raw, compressor):
    if compressor in (None, '', 'none'):
        require(raw.startswith(b'070701'), 'uncompressed RPM payload is not cpio')
        return raw
    if compressor == 'gzip':
        require(raw.startswith(b'\x1f\x8b'), 'gzip RPM payload magic mismatch')
        source = io.BytesIO(raw)
        with gzip.GzipFile(fileobj=source) as handle:
            data = handle.read(MAX_RPM + 1)
        require(len(data) <= MAX_RPM and set(source.read()) <= {0}, 'gzip RPM payload refused')
        return data
    if compressor == 'xz':
        require(raw.startswith(b'\xfd7zXZ\x00'), 'xz RPM payload magic mismatch')
        try:
            data = lzma.decompress(raw)
        except lzma.LZMAError as error:
            raise Refusal('xz RPM payload refused') from error
        require(len(data) <= MAX_RPM, 'xz RPM payload refused')
        return data
    if compressor == 'zstd':
        require(raw.startswith(b'\x28\xb5\x2f\xfd'), 'zstd RPM payload magic mismatch')
        tool = shutil.which('zstd')
        require(tool is not None, 'zstd RPM payload needs the zstd program')
        result = subprocess.run([tool, '-dc'], input=raw, capture_output=True, timeout=60)
        require(result.returncode == 0 and len(result.stdout) <= MAX_RPM, 'zstd RPM payload refused')
        return result.stdout
    raise Refusal('RPM payload compressor is not gzip, xz, zstd, or none')


def read_cpio(data, *, allow_symlinks=False):
    members, position, seen_trailer = {}, 0, False
    while position + 110 <= len(data):
        header = data[position:position + 110]
        require(header[:6] == b'070701', 'RPM payload is not cpio newc')
        fields = [int(header[index:index + 8], 16) for index in range(6, 110, 8)]
        filesize, namesize = fields[6], fields[11]
        require(0 < namesize <= 1024 and filesize <= MAX_MEMBER, 'cpio member size refused')
        name_at = position + 110
        require(name_at + namesize <= len(data), 'cpio name truncated')
        name = data[name_at:name_at + namesize - 1]
        require(data[name_at + namesize - 1:name_at + namesize] == b'\x00', 'cpio name is not terminated')
        data_at = name_at + namesize + (-(110 + namesize) % 4)
        require(data_at + filesize <= len(data), 'cpio member truncated')
        blob = data[data_at:data_at + filesize]
        position = data_at + filesize + (-filesize % 4)
        if name == b'TRAILER!!!':
            seen_trailer = True
            break
        text = name.decode('utf-8')
        path = _norm(text)
        require(path not in members, 'duplicate RPM payload member: ' + path)
        mode = fields[1]
        kind = ('dir' if stat_dir(mode) else 'file' if stat_file(mode) else
                'link' if allow_symlinks and stat_type(mode) == 0o120000 else '')
        require(kind, 'RPM payload member is not a regular file or directory')
        require(not stat_file(mode) or fields[4] == 1, 'RPM hard link refused')
        members[path] = {'kind': kind, 'mode': mode & 0xffff, 'data': blob}
        require(len(members) <= MAX_FILES, 'RPM payload has too many members')
    require(seen_trailer, 'cpio trailer missing')
    require(set(data[position:]) <= {0}, 'bytes follow the cpio trailer')
    return members


def stat_dir(mode):
    return stat_type(mode) == 0o040000


def stat_file(mode):
    return stat_type(mode) == 0o100000


def stat_type(mode):
    return mode & 0o170000


def parse_rpm(raw, *, allow_desktop=False):
    require(len(raw) <= MAX_RPM and raw[:4] == MAGIC_LEAD, 'not a binary RPM')
    require(len(raw) >= 96 and raw[6:8] == b'\x00\x00', 'source RPM refused')
    _signature, _store, offset = _read_header(raw, 96)
    # The signature header is padded to the next eight bytes; the main header is not.
    padded = offset + (-offset % 8)
    require(raw[offset:padded] == b'\x00' * (padded - offset), 'RPM signature padding refused')
    entries, store, offset = _read_header(raw, padded)
    name = _one_string(entries, store, NAME)
    version = _one_string(entries, store, VERSION)
    release = _one_string(entries, store, RELEASE)
    arch = _one_string(entries, store, ARCH)
    require(re.fullmatch(r'frivane-(?:server|client)', name) or
            (allow_desktop and name == 'frivane-desktop'), 'RPM name is not a split package')
    require(re.fullmatch(r'[0-9][0-9A-Za-z.+:~-]{0,80}', version), 'RPM version refused')
    require(re.fullmatch(r'1[0-9A-Za-z._]*', release), 'RPM release is not release 1')
    require(re.fullmatch(r'[a-z0-9_]+', arch), 'RPM architecture refused')
    payload_format = _optional_string(entries, store, PAYLOAD_FORMAT) or 'cpio'
    compressor = _optional_string(entries, store, PAYLOAD_COMPRESSOR) or 'none'
    require(payload_format == 'cpio', 'RPM payload is not cpio')
    listed = header_files(entries, store)
    members = read_cpio(decompress(raw[offset:], compressor),
                        allow_symlinks=True)
    by_path = {}
    for row in listed:
        require(row['path'] not in by_path, 'duplicate RPM header path')
        by_path[row['path']] = row
    require(set(by_path) == set(members), 'RPM header and payload paths differ')
    files = []
    for path, row in sorted(by_path.items()):
        member = members[path]
        require(member['mode'] == (row['mode'] & 0xffff), 'RPM mode does not match the payload')
        if member['kind'] == 'dir':
            # rpmbuild records the build host's directory size and no digest.
            require(not member['data'] and row['digest'] == '', 'RPM directory has a body or a digest')
            continue
        if member['kind'] == 'link':
            target = member['data'].decode('utf-8')
            if name != 'frivane-desktop':
                require(path == 'usr/local/bin/' + name and target == name.replace('frivane-', 'aegis-'),
                        'unexpected RPM alias')
            require(row['size'] == len(member['data']) and row['link'] == target and
                    not row['digest'], 'RPM symlink header differs from the payload')
            files.append({'path': path, 'sha256': sha256(member['data']),
                          'size': len(member['data']), 'mode': member['mode'],
                          'elf': False, 'link_target': target})
            continue
        require(not row['link'], 'regular RPM member has a link target')
        require(row['size'] == len(member['data']), 'RPM size does not match the payload')
        digest = sha256(member['data'])
        require(row['digest'] == digest, 'payload byte does not match RPM digest: ' + path)
        files.append({'path': path, 'sha256': digest, 'size': len(member['data']),
                      'mode': member['mode'],
                      'elf': member['data'].startswith(ELF_MAGIC)})
    return {'name': name, 'version': version, 'release': release, 'arch': arch,
            'license': _optional_string(entries, store, LICENSE) or '',
            'requires': _requires(entries, store), 'scripts': _script_hashes(entries, store),
            'files': files, 'directories': sorted(path for path, item in members.items()
                                                  if item['kind'] == 'dir')}


def _requires(entries, store):
    if REQUIRENAME not in entries:
        return []
    kind, offset, count = entries[REQUIRENAME]
    require(kind == STRING_ARRAY, 'RPM requires are not strings')
    return _strings(store, offset, count)


def _mode(row):
    return row['mode'] & 0o777


def check_alma_bytes(package, arch, rows):
    """Refuse a foreign ELF and require the named AlmaLinux 9.8 x86_64 pair."""
    migration = 'usr/lib/aegis/' + package + '-migration'
    require(rows[migration]['elf'] and _mode(rows[migration]) == 0o755, 'invalid migration helper')
    allowed = {ROLE_ELF[package], migration}
    if package == 'frivane-client' and arch == ALMA_ARCH:
        carrier, policy = rows[ALMA_CARRIER], rows[ALMA_POLICY]
        require(carrier['elf'] and carrier['size'] > 0 and _mode(carrier) == 0o755,
                'alma-carrier is not the x86_64 AlmaLinux 9.8 ELF')
        require(not policy['elf'], 'foreign ELF: ' + ALMA_POLICY)
        require(policy['size'] > 0 and _mode(policy) == 0o644,
                'aegis_client.cil is not the packaged policy')
        allowed.add(ALMA_CARRIER)
    foreign = sorted(path for path, row in rows.items() if row['elf'] and path not in allowed)
    require(not foreign, 'foreign ELF: ' + ', '.join(foreign))


def check_inventory(parsed, payload=()):
    rows = {row['path']: row for row in parsed['files']}
    expected = expected_files(parsed['name'], parsed['arch'], payload)
    extra = sorted(set(rows) - expected)
    missing = sorted(expected - set(rows))
    require(not extra, 'extra file in RPM: ' + ', '.join(extra))
    require(not missing, 'RPM is missing a required file: ' + ', '.join(missing))
    allowed = allowed_directories(parsed['name'], expected)
    unexpected = sorted(set(parsed['directories']) - allowed)
    require(not unexpected, 'extra directory in RPM: ' + ', '.join(unexpected))
    absent = sorted(set(REQUIRED_DIRS[parsed['name']]) - set(parsed['directories']))
    require(not absent, 'RPM is missing a required directory: ' + ', '.join(absent))
    alias = rows['usr/local/bin/' + parsed['name']]
    require(alias.get('link_target') == parsed['name'].replace('frivane-', 'aegis-'), 'RPM alias missing')
    check_alma_bytes(parsed['name'], parsed['arch'], rows)


def lead(name):
    encoded = name.encode('ascii')[:66].ljust(66, b'\x00')
    return MAGIC_LEAD + bytes([3, 0]) + struct.pack('>HH', 0, 1) + encoded + struct.pack('>HH', 1, 5) + b'\x00' * 16


def cpio_bytes(members):
    """members are (path, mode, data) with path relative. Test and fixture helper."""
    blob, inode = bytearray(), 1
    rows = list(members) + [('TRAILER!!!', 0, b'')]
    for path, mode, data in rows:
        name = (b'TRAILER!!!' if path == 'TRAILER!!!' else b'./' + path.encode()) + b'\x00'
        fields = [inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0]
        header = b'070701' + b''.join(f'{value:08X}'.encode() for value in fields)
        blob.extend(header)
        blob.extend(name)
        blob.extend(b'\x00' * (-(110 + len(name)) % 4))
        blob.extend(data)
        blob.extend(b'\x00' * (-len(data) % 4))
        inode += 1
    return bytes(blob)


def fixture_rpm(package, version, release, arch, files, directories, *, scripts=None,
                requires=(), bad_digest=False):
    """Build a small binary RPM whose header digests match the cpio payload."""
    members = []
    for path, data, mode in files:
        members.append((path, 0o100000 | mode, data))
    for path in directories:
        members.append((path, 0o040755, b''))
    payload = gzip.compress(cpio_bytes(members), mtime=0)
    dirnames, dirindex, basenames, indexes = [], {}, [], []
    sizes, modes, digests, users, groups, links = [], [], [], [], [], []
    for path, mode, data in members:
        directory, base = ('/' + path).rsplit('/', 1)
        directory += '/'
        if directory not in dirindex:
            dirindex[directory] = len(dirnames)
            dirnames.append(directory)
        basenames.append(base)
        indexes.append(dirindex[directory])
        # As rpmbuild writes it: a directory has the host's size and no digest.
        sizes.append(4096 if stat_dir(mode) else len(data))
        modes.append(mode)
        digests.append(hashlib.sha256(data).hexdigest() if stat_file(mode) else '')
        users.append('root')
        groups.append('root')
        links.append(data.decode('utf-8') if stat_type(mode) == 0o120000 else '')
    if bad_digest:
        digests[0] = ('0' if digests[0][:1] != '0' else '1') * 64
    def array(rows):
        return b''.join(row.encode() + b'\x00' for row in rows)
    entries = [
        (NAME, STRING, package.encode() + b'\x00', 1),
        (VERSION, STRING, version.encode() + b'\x00', 1),
        (RELEASE, STRING, release.encode() + b'\x00', 1),
        (ARCH, STRING, arch.encode() + b'\x00', 1),
        (LICENSE, STRING, b'MIT OR Apache-2.0\x00', 1),
        (PAYLOAD_FORMAT, STRING, b'cpio\x00', 1),
        (PAYLOAD_COMPRESSOR, STRING, b'gzip\x00', 1),
        (FILEDIGESTALGO, INT32, struct.pack('>I', SHA256_ALGO), 1),
        (BASENAMES, STRING_ARRAY, array(basenames), len(basenames)),
        (DIRNAMES, STRING_ARRAY, array(dirnames), len(dirnames)),
        (DIRINDEXES, INT32, b''.join(struct.pack('>I', index) for index in indexes), len(indexes)),
        (FILESIZES, INT32, b''.join(struct.pack('>I', size) for size in sizes), len(sizes)),
        (FILEMODES, INT16, b''.join(struct.pack('>H', mode) for mode in modes), len(modes)),
        (FILEDIGESTS, STRING_ARRAY, array(digests), len(digests)),
        (FILELINKTOS, STRING_ARRAY, array(links), len(links)),
        (FILEUSERNAME, STRING_ARRAY, array(users), len(users)),
        (FILEGROUPNAME, STRING_ARRAY, array(groups), len(groups))]
    if requires:
        entries.append((REQUIRENAME, STRING_ARRAY, array(requires), len(requires)))
    for label, tag, text in scripts or ():
        entries.append((tag, STRING, text.encode() + b'\x00', 1))
    # rpmbuild does not pad the store; it pads the signature header to eight bytes.
    signature = header_bytes([(1000, INT32, struct.pack('>I', len(payload)), 1)], pad=False)
    signature += b'\x00' * (-len(signature) % 8)
    return lead(package) + signature + header_bytes(entries) + payload
