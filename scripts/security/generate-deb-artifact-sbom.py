#!/usr/bin/env python3
"""Artifact-bound CycloneDX 1.5 and SPDX 2.3 SBOMs for exact AEGIS DEB files.

One command per release candidate, run on Linux with the offline Cargo
registry of the build host:

  python3 -I -B scripts/security/generate-deb-artifact-sbom.py \\
      --deb dist/frivane-client_<v>_amd64.deb --deb dist/frivane-server_<v>_amd64.deb \\
      --source-root /abs/exact-source --source-commit <40 hex> \\
      --source-tree <40 hex tree of that commit> --output /abs/new-dir

Chain, all recorded in `binding.json` with argv/rc/timeouts:
  1. source: a Git checkout must be clean at the commit; a `git archive`
     export must hash to the commit's tree object (no .git needed);
  2. DEB: SHA-256 before/after, control fields, control and payload tar
     rosters read in memory (nothing is extracted or executed, no
     maintainer script runs), dpkg md5sums cross-check, unsafe members refuse;
  3. ELF: a static parser reads machine, PT_INTERP, DT_NEEDED and build-id
     and finds the build stamps build.rs embeds (source commit, target,
     features, Cargo.lock SHA-256) and the rustc commit of panic paths;
  4. graph: the Package field selects the ELF payloads that must be present
     (regular file, ELF magic; any other ELF refuses); each maps to its
     packaging profile from scripts/build-package-root.sh (refused if that
     script drifts); `cargo tree --locked --offline` runs twice per graph and
     both passes must agree: `-e normal,no-proc-macro` names the runtime
     crates, `-e normal,build` the inventory and its edges; Cargo.lock gives
     each crate's source and SHA-256;
  5. notices: the payload THIRD-PARTY-NOTICES must equal the source file,
     name both current lock digests and list every third-party crate of the
     binary graph in that binary's scope;
  6. SBOMs: one CycloneDX and one SPDX document per DEB with the DEB as root,
     its files, the crates and the unresolved system requirements. Both are
     rendered twice from the collected facts and must be byte-identical.

Exit 0: every binding check passed. Exit 3: outputs written, a binding check
failed (see binding.json "checks"). Exit 2: refused before writing SBOMs.
Limits stay explicit in the documents: static native objects (AWS-LC, ring
assembly) are not enumerated from a link map, Debian system packages are
named by Depends/DT_NEEDED only, and stamps prove consistency with the source,
not a reproducible build.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import time
import tomllib
import uuid

SCRIPT = Path(__file__).resolve()
SCHEMA = 'aegis-deb-artifact-sbom-v1'
REGISTRY = 'registry+https://github.com/rust-lang/crates.io-index'
CLIENT_FEATURES = 'raw-socket,chrome-like-tls,chrome-like-quic'
ARCHES = {'amd64': ('x86_64-unknown-linux-gnu', 62), 'arm64': ('aarch64-unknown-linux-gnu', 183)}
# Payload binary -> how scripts/build-package-root.sh builds it. The lines in
# `build_lines` must appear verbatim in that script or the run refuses.
PROFILES = {
    'usr/bin/aegis-desktop': {
        'package': 'aegis-desktop', 'no_default_features': False, 'features': '',
        'stamp_features': 'none', 'scope': 'desktop',
        'build_lines': ('AEGIS_BUILD_FEATURES="none" release_remapped cargo build --locked --release '
                        '-p aegis-desktop --bins --target "${TARGET_TRIPLE}"',)},
    'usr/libexec/aegis-desktop-helper': {
        'package': 'aegis-desktop', 'no_default_features': False, 'features': '',
        'stamp_features': 'none', 'scope': 'desktop',
        'build_lines': ('AEGIS_BUILD_FEATURES="none" release_remapped cargo build --locked --release '
                        '-p aegis-desktop --bins --target "${TARGET_TRIPLE}"',)},
    'usr/local/bin/aegis-client': {
        'package': 'aegis-client', 'no_default_features': False, 'features': CLIENT_FEATURES,
        'stamp_features': CLIENT_FEATURES, 'scope': 'client',
        'build_lines': ('AEGIS_BUILD_FEATURES="raw-socket,chrome-like-tls,chrome-like-quic${SFU_CLIENT_SUFFIX}" \\',
                        '  release_remapped cargo build --locked --release -p aegis-client --features '
                        'raw-socket,chrome-like-tls,chrome-like-quic \\')},
    'usr/local/bin/aegis-server': {
        'package': 'aegis-server', 'no_default_features': True, 'features': '',
        'stamp_features': 'none', 'scope': 'server',
        'build_lines': ('AEGIS_BUILD_FEATURES="${SFU_SERVER_FEATURES}" release_remapped cargo build --locked '
                        '--release -p aegis-server --bin aegis-server \\', '  --no-default-features '
                        '"${SFU_CARGO_ARGS[@]}" --message-format=json-render-diagnostics > "${SERVER_BUILD_MESSAGES}"')},
    'usr/local/bin/aegis-debian13': {
        'package': 'aegis-boot-policy', 'no_default_features': False, 'features': '',
        'stamp_features': 'none', 'scope': 'debian13',
        'build_lines': ('AEGIS_BUILD_FEATURES="none" release_remapped cargo build --locked --release '
                        '-p aegis-boot-policy --bin aegis-debian13 --target "${TARGET_TRIPLE}"',)},
}
# Debian/Ubuntu packages that ship these sonames; anything else is unmapped.
SONAME_PACKAGES = {
    'libc.so.6': 'libc6', 'libm.so.6': 'libc6', 'libpthread.so.0': 'libc6', 'libdl.so.2': 'libc6',
    'librt.so.1': 'libc6', 'ld-linux-x86-64.so.2': 'libc6', 'ld-linux-aarch64.so.1': 'libc6',
    'libgcc_s.so.1': 'libgcc-s1',
}
# Each supported Debian package and the ELF payloads it must carry. A missing,
# non-regular or non-ELF required path, any other ELF or an unknown package
# refuses before the rest of the payload is inventoried.
PACKAGES = {
    'frivane-desktop': ('usr/bin/aegis-desktop', 'usr/libexec/aegis-desktop-helper'),
    'frivane-client': ('usr/local/bin/aegis-client', 'usr/local/bin/aegis-debian13'),
    'frivane-server': ('usr/local/bin/aegis-server',),
    'frivane': ('usr/local/bin/aegis-client', 'usr/local/bin/aegis-debian13',
              'usr/local/bin/aegis-server'),
}
ELF_MAGIC = b'\x7fELF'
# Runtime crates: the normal graph without crossing a proc-macro edge (proc
# macros and their host-only subtrees never link into the payload). The
# inventory and its dependency edges come from the normal and build graph.
RUNTIME_EDGES = 'normal,no-proc-macro'
INVENTORY_EDGES = 'normal,build'
MAX_DEB = 512 << 20
MAX_MEMBER = 256 << 20
LIMITATIONS = (
    'The desktop administrative release.tar.gz is inventoried by its archive bytes; '
    'its embedded release artifacts require their separate release inventories and SBOMs.',
    'Static native objects linked into the binaries (AWS-LC C/assembly, ring assembly, any '
    'cc-built code) are represented by their Rust crates only; no link map or archive member '
    'list was read.',
    'Debian system requirements are named from control Depends and ELF DT_NEEDED only; their '
    'distribution, version, files and licenses are not resolved.',
    'Build-time crates (build scripts, proc macros and their dependencies) are listed and '
    'marked cargo:graph=build-only; they are not linked into the payload.',
    'Embedded build stamps and identical notices show the payload is consistent with the '
    'source commit; they do not prove a reproducible build.',
    'The commit-to-tree relation of a git-archive export is the operator-supplied '
    '--source-tree; the export itself is verified against that tree object.',
    'No official CycloneDX or SPDX schema validator ran here; internal reference checks did.',
)


class Refusal(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Refusal(reason)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class Commands:
    def __init__(self, root, out):
        self.root, self.out, self.rows = root, out, []

    def run(self, argv, timeout, *, text=True, cwd=None, keep=None):
        started = time.monotonic()
        try:
            done = subprocess.run(argv, cwd=cwd or self.root, stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=timeout, text=text,
                                  env={**os.environ, 'CARGO_NET_OFFLINE': 'true', 'LC_ALL': 'C'})
            rc, stdout, stderr = done.returncode, done.stdout, done.stderr
        except subprocess.TimeoutExpired:
            rc, stdout, stderr = 124, b'' if not text else '', 'timeout'
        raw = stdout.encode() if text else stdout
        row = {'argv': [str(item) for item in argv], 'rc': rc, 'timeout': timeout,
               'seconds': round(time.monotonic() - started, 3), 'stdout_sha256': sha256(raw),
               'stdout_bytes': len(raw), 'stderr': (stderr if isinstance(stderr, str)
                                                    else stderr.decode(errors='replace'))[-4000:]}
        if keep:
            with open(self.out / 'logs' / keep, 'xb') as handle:
                handle.write(raw)
            row['kept'] = f'logs/{keep}'
        self.rows.append(row)
        require(rc == 0, f'command failed rc={rc}: {" ".join(row["argv"][:6])}')
        return stdout


def git_tree_hash(root):
    """Git tree object id of an exported directory (blobs, modes, symlinks)."""
    def walk(path):
        entries = []
        with os.scandir(path) as listing:
            for entry in listing:
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    entries.append((entry.name + '/', b'40000', entry.name, walk(entry.path)))
                elif stat.S_ISLNK(info.st_mode):
                    data = os.fsencode(os.readlink(entry.path))
                    blob = hashlib.sha1(b'blob %d\0' % len(data) + data).digest()
                    entries.append((entry.name, b'120000', entry.name, blob))
                elif stat.S_ISREG(info.st_mode):
                    with open(entry.path, 'rb') as handle:
                        data = handle.read()
                    blob = hashlib.sha1(b'blob %d\0' % len(data) + data).digest()
                    mode = b'100755' if info.st_mode & stat.S_IXUSR else b'100644'
                    entries.append((entry.name, mode, entry.name, blob))
                else:
                    raise Refusal(f'unsupported file type in source export: {entry.path}')
        body = b''.join(mode + b' ' + os.fsencode(name) + b'\0' + digest
                        for _, mode, name, digest in sorted(entries, key=lambda row: os.fsencode(row[0])))
        return hashlib.sha1(b'tree %d\0' % len(body) + body).digest()
    return walk(root).hex()


def bind_source(args, commands):
    root = args.source_root
    require(re.fullmatch(r'[0-9a-f]{40}', args.source_commit) and
            re.fullmatch(r'[0-9a-f]{40}', args.source_tree), 'commit and tree must be 40 hex')
    if (root / '.git').exists():
        head = commands.run(['git', '-C', root, 'rev-parse', 'HEAD', 'HEAD^{tree}'], 60).split()
        require(head == [args.source_commit, args.source_tree], 'checkout is not the stated commit/tree')
        # assume-unchanged (a lower-case tag) and skip-worktree (S) hide a changed file.
        hidden = [line for line in commands.run(['git', '-C', root, 'ls-files', '-v'], 120).splitlines()
                  if line[:2] != 'H ']
        require(not hidden, f'source checkout hides a file from git status: {hidden[:1]}')
        dirty = commands.run(['git', '-C', root, 'status', '--porcelain', '--untracked-files=all'], 120)
        require(not dirty.strip(), 'source checkout is not clean')
        mode = 'git-checkout'
    else:
        require(git_tree_hash(root) == args.source_tree,
                'source export does not hash to the stated git tree (extra, missing or changed file)')
        mode = 'git-archive-export-tree-hash'
    locks = {name: sha256((root / name).read_bytes())
             for name in ('Cargo.lock', 'tools/macos/aegis-network-extension/Cargo.lock')}
    script = (root / 'scripts/build-package-root.sh').read_text()
    for path, profile in PROFILES.items():
        for line in profile['build_lines']:
            require(line in script.splitlines(), f'packaging profile drifted for {path}: {line!r}')
    return {'commit': args.source_commit, 'tree': args.source_tree, 'verification': mode,
            'locks': locks, 'build_package_root_sha256': sha256(script.encode())}


def control_fields(text):
    fields, key = {}, None
    for line in text.splitlines():
        if line[:1] in (' ', '\t') and key:
            fields[key] += '\n' + line.strip()
        elif ':' in line:
            key, value = line.split(':', 1); key = key.strip(); fields[key] = value.strip()
    return fields


def read_tar(raw, label):
    """Members of an in-memory tar; refuse anything a package must not carry."""
    members = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:*') as archive:
        for member in archive:
            name = member.name[2:] if member.name.startswith('./') else member.name
            name = name.rstrip('/')
            parts = name.split('/') if name not in ('', '.') else []
            require(not member.name.startswith('/') and '..' not in parts,
                    f'{label}: unsafe path {member.name!r}')
            require(name not in members, f'{label}: duplicate member {name!r}')
            row = {'mode': oct(member.mode & 0o7777), 'uid': member.uid, 'gid': member.gid,
                   'mtime': member.mtime}
            if member.isdir():
                row['type'] = 'dir'
            elif member.isreg():
                require(member.size <= MAX_MEMBER, f'{label}: oversized member {name}')
                data = archive.extractfile(member).read()
                row.update(type='file', size=len(data), sha256=sha256(data),
                           sha1=hashlib.sha1(data).hexdigest(), md5=hashlib.md5(data).hexdigest(),
                           data=data)
            elif member.issym():
                row.update(type='symlink', target=member.linkname)
            elif member.islnk():
                row.update(type='hardlink', target=member.linkname)
            else:
                raise Refusal(f'{label}: device, fifo or unknown member {name!r}')
            members[name] = row
    return members


def parse_elf(data):
    require(data[:4] == b'\x7fELF', 'not ELF')
    require(data[4] == 2 and data[5] == 1, 'only little-endian ELF64 is supported')
    (e_type, machine, _, _, phoff, shoff, _, _, phentsize, phnum, _, _, _) = \
        struct.unpack_from('<HHIQQQIHHHHHH', data, 16)
    require(phentsize == 56 and phoff + phnum * 56 <= len(data), 'bad program headers')
    segments = [struct.unpack_from('<IIQQQQQQ', data, phoff + index * 56) for index in range(phnum)]
    facts = {'machine': machine, 'type': e_type, 'interpreter': None, 'needed': [], 'soname': None,
             'runpath': [], 'build_id': None}

    def file_offset(vaddr):
        for kind, _, offset, address, _, filesz, _, _ in segments:
            if kind == 1 and address <= vaddr < address + filesz:
                return offset + vaddr - address
        raise Refusal('dynamic string table outside PT_LOAD')

    def cstring(offset):
        end = data.index(b'\0', offset)
        return data[offset:end].decode('utf-8', 'replace')

    dynamic = []
    for kind, _, offset, _, _, filesz, _, _ in segments:
        require(offset + filesz <= len(data), 'segment outside file')
        if kind == 3:
            facts['interpreter'] = data[offset:offset + filesz].rstrip(b'\0').decode()
        elif kind == 2:
            for position in range(offset, offset + filesz, 16):
                tag, value = struct.unpack_from('<qQ', data, position)
                if tag == 0:
                    break
                dynamic.append((tag, value))
        elif kind == 4:
            position = offset
            while position + 12 <= offset + filesz:
                namesz, descsz, note = struct.unpack_from('<III', data, position)
                name_end = position + 12 + ((namesz + 3) & ~3)
                if note == 3 and data[position + 12:position + 12 + namesz] == b'GNU\0':
                    facts['build_id'] = data[name_end:name_end + descsz].hex()
                position = name_end + ((descsz + 3) & ~3)
    strtab = [value for tag, value in dynamic if tag == 5]
    if strtab:
        base = file_offset(strtab[0])
        for tag, value in dynamic:
            if tag == 1:
                facts['needed'].append(cstring(base + value))
            elif tag == 14:
                facts['soname'] = cstring(base + value)
            elif tag in (15, 29):
                facts['runpath'].append(cstring(base + value))
    facts['rustc_commits'] = sorted({match.decode() for match in
                                     re.findall(rb'/rustc/([0-9a-f]{40})/', data)})
    return facts


TREE_LINE = re.compile(r'^(\d+)(\S+) v(\S+)((?: \([^()]*\))*)$')


def crate_graph(commands, root, profile, target, edges, keep):
    argv = ['cargo', 'tree', '--locked', '--offline', '-p', profile['package'], '--target', target,
            '-e', edges, '--prefix', 'depth', '--format', '{p}']
    if profile['no_default_features']:
        argv.append('--no-default-features')
    if profile['features']:
        argv += ['--features', profile['features']]
    output = commands.run(argv, 180, keep=keep)
    nodes, edge_set, stack = {}, set(), []
    for line in output.splitlines():
        match = TREE_LINE.match(line)
        require(match, f'unparsed cargo tree line: {line!r}')
        depth, name, version, notes = int(match.group(1)), match.group(2), match.group(3), match.group(4)
        flags = re.findall(r'\(([^()]*)\)', notes)
        path = next((flag for flag in flags if flag.startswith('/')), None)
        unknown = [flag for flag in flags if flag not in ('*', 'proc-macro') and flag != path]
        require(not unknown, f'unexpected cargo tree source note: {unknown}')
        key = (name, version, path)
        require(not ('proc-macro' in flags and 'no-proc-macro' in edges.split(',')),
                f'proc-macro crate in a graph that excludes proc macros: {line!r}')
        nodes.setdefault(key, {'proc_macro': 'proc-macro' in flags})
        del stack[depth:]
        require(len(stack) == depth, f'cargo tree depth jumped at {line!r}')
        if stack:
            edge_set.add((stack[-1], key))
        stack.append(key)
    require(stack or nodes, 'empty cargo tree')
    return nodes, edge_set


def lock_index(root):
    index = {}
    for lock in ('Cargo.lock',):
        for package in tomllib.loads((root / lock).read_text())['package']:
            key = (package['name'], package['version'])
            require(key not in index, f'ambiguous lock identity {key}')
            index[key] = package
    return index


def metadata_index(commands, root, target, keep):
    data = json.loads(commands.run(['cargo', 'metadata', '--locked', '--offline', '--format-version',
                                    '1', '--filter-platform', target, '--all-features'], 180,
                                   keep=keep))
    return {(item['name'], item['version']): item for item in data['packages']}


def normalize_license(expression):
    """Cargo's deprecated `A/B` means `A OR B`; anything else is kept as written."""
    if expression and '/' in expression and not re.search(r'[\s()]', expression):
        parts = expression.split('/')
        if all(re.fullmatch(r'[A-Za-z0-9.+-]+', part) for part in parts):
            return ' OR '.join(parts)
    return expression


def notice_rows(text):
    rows = {}
    lines = text.split('\n')
    start = lines.index('name | version | source | SPDX license expression | scopes | upstream license files')
    for line in lines[start + 1:]:
        if not line:
            break
        cells = line.split(' | ')
        rows[(cells[0], cells[1], cells[2])] = set(cells[4].split(','))
    return rows, lines[1:3]


def collect(args, commands, source, round_):
    root = args.source_root
    rustc = commands.run(['rustc', '-vV'], 60)
    tools = {'python': sys.version.split()[0], 'script_sha256': sha256(SCRIPT.read_bytes()),
             'cargo': commands.run(['cargo', '--version'], 60).strip(),
             'rustc': rustc.splitlines()[0],
             'rustc_commit': next((line.split(': ', 1)[1] for line in rustc.splitlines()
                                   if line.startswith('commit-hash: ')), None),
             'dpkg_deb': commands.run(['dpkg-deb', '--version'], 60).splitlines()[0]}
    for tool in ('cargo', 'rustc', 'dpkg-deb'):
        located = shutil.which(tool)
        tools[f'{tool}_path'] = located
        tools[f'{tool}_sha256'] = sha256(Path(located).read_bytes()) if located else None
    locks = lock_index(root)
    source_notice = (root / 'THIRD-PARTY-NOTICES').read_bytes()
    notices, notice_header = notice_rows(source_notice.decode())
    debs, checks = [], []
    for number, deb_path in enumerate(args.deb):
        info = os.lstat(deb_path)
        require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_DEB, f'{deb_path}: not a regular DEB')
        raw = deb_path.read_bytes()
        before = sha256(raw)
        fields = control_fields(commands.run(['dpkg-deb', '-f', deb_path], 60))
        roster = commands.run(['dpkg-deb', '-c', deb_path], 60,
                              keep=f'round{round_}-deb{number}-roster.txt')
        control = read_tar(commands.run(['dpkg-deb', '--ctrl-tarfile', deb_path], 120, text=False),
                           'control')
        payload = read_tar(commands.run(['dpkg-deb', '--fsys-tarfile', deb_path], 300, text=False),
                           'payload')
        after = sha256(deb_path.read_bytes())
        require(before == after, f'{deb_path}: changed while reading')
        arch = fields.get('Architecture')
        require(arch in ARCHES, f'{deb_path}: unsupported architecture {arch}')
        target, machine = ARCHES[arch]
        md5sums = {}
        if 'md5sums' in control:
            for line in control['md5sums']['data'].decode().splitlines():
                digest, path = line.split(None, 1)
                md5sums[path.strip()] = digest
        md5_ok = all(payload.get(path, {}).get('md5') == digest for path, digest in md5sums.items())
        md5_complete = {path for path, row in payload.items() if row['type'] == 'file'} == set(md5sums)
        checks.append({'deb': deb_path.name, 'check': 'dpkg md5sums match payload bytes',
                       'pass': bool(md5sums) and md5_ok and md5_complete})
        package_name = fields.get('Package')
        require(package_name in PACKAGES,
                f'{deb_path.name}: unsupported package role {package_name!r}')
        required = PACKAGES[package_name]
        for path in required:
            row = payload.get(path)
            require(row is not None, f'{deb_path.name}: required payload {path} is missing')
            require(row['type'] == 'file',
                    f'{deb_path.name}: required payload {path} is a {row["type"]}, not a regular file')
            require(row['data'][:4] == ELF_MAGIC, f'{deb_path.name}: required payload {path} is not ELF')
        elves = sorted(path for path, row in payload.items()
                       if row['type'] == 'file' and row['data'][:4] == ELF_MAGIC)
        require(elves == sorted(required),
                f'{deb_path.name}: ELF payload {elves} differs from the {package_name} set {sorted(required)}')
        binaries = []
        for path in required:
            row = payload[path]
            profile = PROFILES[path]
            elf = parse_elf(row['data'])
            data = row['data']
            # The profiles describe the default build; the opt-in SFU media build
            # (scripts/lib/release-sfu.sh) has another crate graph and is refused here.
            require((CLIENT_FEATURES + ',sfu-media-vp8').encode() not in data,
                    f'{path}: built with the opt-in SFU media feature; its SBOM profile is not described here')
            stamps = {'source_commit': args.source_commit.encode() in data,
                      'target': target.encode() in data,
                      'features': profile['stamp_features'].encode() in data,
                      'cargo_lock_sha256': source['locks']['Cargo.lock'].encode() in data}
            passes = []
            for edges in (RUNTIME_EDGES, INVENTORY_EDGES):
                runs = [crate_graph(commands, root, profile, target, edges,
                                    f'round{round_}-deb{number}-{profile["package"]}-'
                                    f'{Path(path).name}-{edges.replace(",", "+")}-pass{attempt}.txt')
                        for attempt in (1, 2)]
                require(runs[0] == runs[1], f'{path}: cargo tree passes disagree for -e {edges}')
                passes.append(runs[0])
            (runtime_nodes, _), (nodes, graph_edges) = passes
            require(set(runtime_nodes) <= set(nodes),
                    f'{path}: runtime crates missing from the normal/build inventory')
            binaries.append({'path': path, 'profile': {key: value for key, value in profile.items()
                                                       if key != 'build_lines'},
                             'elf': elf, 'stamps': stamps, 'nodes': nodes, 'edges': graph_edges,
                             'runtime': set(runtime_nodes)})
            checks.append({'deb': deb_path.name, 'check': f'{path} ELF machine matches {arch}',
                           'pass': elf['machine'] == machine})
            checks.append({'deb': deb_path.name, 'check': f'{path} embeds source commit, target, '
                           'features and Cargo.lock SHA-256', 'pass': all(stamps.values()),
                           'detail': stamps})
            checks.append({'deb': deb_path.name, 'check': f'{path} panic paths name the toolchain rustc',
                           'pass': elf['rustc_commits'] == [tools['rustc_commit']],
                           'detail': elf['rustc_commits']})
            third = sorted(key for key in nodes if key[2] is None or '/third_party/' in key[2])
            scope = f'linux-{"x64" if arch == "amd64" else "arm64"}-{profile["scope"]}'
            missing = []
            for name, version, local in third:
                origin = REGISTRY if local is None else 'third_party/' + local.split('/third_party/', 1)[1]
                scopes = notices.get((name, version, origin))
                if scopes is None or scope not in scopes:
                    missing.append(f'{name} {version}')
            checks.append({'deb': deb_path.name, 'check': f'{path} third-party crates listed in '
                           f'THIRD-PARTY-NOTICES scope {scope}', 'pass': not missing,
                           'detail': missing[:50]})
        notice_paths = sorted(path for path, row in payload.items()
                              if row['type'] == 'file' and path.endswith('/THIRD-PARTY-NOTICES'))
        for path in notice_paths:
            text = payload[path]['data'].decode(errors='replace').split('\n')
            checks.append({'deb': deb_path.name, 'check': f'{path} equals source THIRD-PARTY-NOTICES',
                           'pass': payload[path]['data'] == source_notice})
            wanted = [f'Cargo.lock SHA-256: {source["locks"]["Cargo.lock"]}',
                      'macOS extension Cargo.lock SHA-256: '
                      f'{source["locks"]["tools/macos/aegis-network-extension/Cargo.lock"]}']
            checks.append({'deb': deb_path.name, 'check': f'{path} header names both source lock digests',
                           'pass': text[1:3] == wanted, 'detail': text[1:3]})
        checks.append({'deb': deb_path.name, 'check': 'payload carries THIRD-PARTY-NOTICES',
                       'pass': bool(notice_paths)})
        require(len(binaries) == len(required) and binaries,
                f'{deb_path.name}: no required binary was inventoried')
        depends = [item.strip() for item in fields.get('Depends', '').split(',') if item.strip()]
        declared = {re.split(r'[\s(:]', item, 1)[0] for item in depends}
        needed = sorted({soname for binary in binaries for soname in binary['elf']['needed']})
        undeclared = sorted(soname for soname in needed
                            if SONAME_PACKAGES.get(soname) not in declared)
        checks.append({'deb': deb_path.name, 'check': 'every DT_NEEDED library is declared through '
                       'Depends (Debian/Ubuntu soname-to-package convention)', 'pass': not undeclared,
                       'detail': {'undeclared': {soname: SONAME_PACKAGES.get(soname, 'unmapped')
                                                 for soname in undeclared},
                                  'dt_needed': needed, 'depends': depends}})
        debs.append({'file': deb_path.name, 'path': str(deb_path), 'sha256': before, 'size': len(raw),
                     'sha1': hashlib.sha1(raw).hexdigest(), 'control': fields, 'target': target,
                     'control_members': control, 'payload': payload, 'binaries': binaries,
                     'depends': depends, 'roster_sha256': sha256(roster.encode())})
    metadata = {target: metadata_index(commands, root, target, f'round{round_}-metadata-{target}.json')
                for target in sorted({deb['target'] for deb in debs})}
    return {'tools': tools, 'debs': debs, 'checks': checks, 'locks': locks, 'metadata': metadata,
            'notice_header': notice_header}


def crate_ref(key):
    name, version, path = key
    return f'crate:{name}@{version}' + ('' if path is None else '+path')


def crate_component(key, facts, binaries, root):
    name, version, path = key
    lock = facts['locks'].get((name, version), {})
    meta = facts['metadata_any'].get((name, version), {})
    expression = meta.get('license') or (f'file:{meta["license_file"]}' if meta.get('license_file') else None)
    # Runtime only through a real runtime path; a proc macro never is.
    runtime = any(key in binary['runtime'] and
                  not binary.get('nodes', {}).get(key, {}).get('proc_macro')
                  for binary in binaries)
    properties = [{'name': 'cargo:graph', 'value': 'runtime' if runtime else 'build-only'}]
    if expression:
        properties.append({'name': 'cargo:license', 'value': expression})
    component = {'type': 'library', 'bom-ref': crate_ref(key), 'name': name, 'version': version}
    if path is None:
        require(lock.get('source') == REGISTRY and lock.get('checksum'),
                f'{name} {version}: graph crate is not a checksummed crates.io package')
        component['purl'] = f'pkg:cargo/{name}@{version}'
        component['hashes'] = [{'alg': 'SHA-256', 'content': lock['checksum']}]
        properties.append({'name': 'cargo:source', 'value': REGISTRY})
    elif '/third_party/' in path:
        relative = 'third_party/' + path.split('/third_party/', 1)[1]
        upstream = json.loads((root / relative / 'UPSTREAM.json').read_text())
        component['purl'] = f'pkg:cargo/{name}@{version}'
        component['pedigree'] = {'ancestors': [{'type': 'library', 'name': name, 'version': version,
                                                'purl': f'pkg:cargo/{name}@{version}',
                                                'hashes': [{'alg': 'SHA-256',
                                                            'content': upstream['archive_sha256']}]}],
                                 'notes': f'AEGIS path fork {relative}; patches in its UPSTREAM.json'}
        properties.append({'name': 'cargo:source', 'value': relative})
    else:
        properties.append({'name': 'cargo:source', 'value': 'first-party path '
                           + path.split(str(root) + '/', 1)[-1]})
    normalized = normalize_license(meta.get('license'))
    if normalized:
        component['licenses'] = [{'expression': normalized}]
    if meta.get('repository'):
        component['externalReferences'] = [{'type': 'vcs', 'url': meta['repository']}]
    component['properties'] = properties
    return component


def render_cyclonedx(deb, facts, source, serial, timestamp, root):
    root_ref = f'deb:{deb["file"]}'
    fields = deb['control']
    components, dependencies = [], []
    files = []
    for path, row in sorted(deb['payload'].items()):
        if row['type'] != 'file':
            continue
        component = {'type': 'file', 'bom-ref': f'file:/{path}', 'name': f'/{path}',
                     'hashes': [{'alg': 'SHA-256', 'content': row['sha256']}],
                     'properties': [{'name': 'deb:mode', 'value': row['mode']}]}
        files.append(component['bom-ref'])
        components.append(component)
    for path, row in sorted(deb['payload'].items()):
        if row['type'] in ('symlink', 'hardlink'):
            components.append({'type': 'file', 'bom-ref': f'file:/{path}', 'name': f'/{path}',
                               'properties': [{'name': f'deb:{row["type"]}', 'value': row['target']}]})
            files.append(f'file:/{path}')
    crates = {}
    for binary in deb['binaries']:
        for key in binary['nodes']:
            crates[key] = None
    for key in sorted(crates, key=lambda item: (item[0], item[1], item[2] or '')):
        components.append(crate_component(key, facts, deb['binaries'], root))
    system = sorted({f'deb-depends:{item}' for item in deb['depends']} |
                    {f'soname:{name}' for binary in deb['binaries'] for name in binary['elf']['needed']})
    for ref in system:
        kind, name = ref.split(':', 1)
        components.append({'type': 'library' if kind == 'soname' else 'application', 'bom-ref': ref,
                           'name': name, 'properties': [{'name': 'aegis:resolution',
                                                         'value': 'system requirement, not resolved'}]})
    dependencies.append({'ref': root_ref, 'dependsOn': sorted(files + [f'deb-depends:{item}'
                                                                       for item in deb['depends']])})
    edges = {}
    for binary in deb['binaries']:
        roots = [key for key in binary['nodes'] if key[0] == binary['profile']['package']]
        require(len(roots) == 1, 'binary root crate is not unique')
        dependencies.append({'ref': f'file:/{binary["path"]}',
                             'dependsOn': sorted([crate_ref(roots[0])] +
                                                 [f'soname:{name}' for name in binary['elf']['needed']])})
        for parent, child in binary['edges']:
            edges.setdefault(crate_ref(parent), set()).add(crate_ref(child))
    for key in sorted(crates, key=lambda item: (item[0], item[1], item[2] or '')):
        dependencies.append({'ref': crate_ref(key), 'dependsOn': sorted(edges.get(crate_ref(key), ()))})
    properties = [{'name': 'aegis:source-commit', 'value': source['commit']},
                  {'name': 'aegis:source-tree', 'value': source['tree']},
                  {'name': 'aegis:source-verification', 'value': source['verification']},
                  {'name': 'aegis:target', 'value': deb['target']}]
    properties += [{'name': f'aegis:lock-sha256:{name}', 'value': value}
                   for name, value in sorted(source['locks'].items())]
    properties += [{'name': 'aegis:limitation', 'value': text} for text in LIMITATIONS]
    document = {
        'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'serialNumber': f'urn:uuid:{serial}',
        'version': 1,
        'metadata': {
            'timestamp': timestamp,
            'tools': {'components': [
                {'type': 'application', 'name': 'generate-deb-artifact-sbom.py',
                 'hashes': [{'alg': 'SHA-256', 'content': facts['tools']['script_sha256']}]},
                {'type': 'application', 'name': 'cargo', 'version': facts['tools']['cargo']},
                {'type': 'application', 'name': 'rustc', 'version': facts['tools']['rustc']},
                {'type': 'application', 'name': 'dpkg-deb', 'version': facts['tools']['dpkg_deb']}]},
            'component': {'type': 'application', 'bom-ref': root_ref, 'name': fields.get('Package'),
                          'version': fields.get('Version'),
                          'purl': f'pkg:deb/aegis/{fields.get("Package")}@{fields.get("Version")}'
                                  f'?arch={fields.get("Architecture")}',
                          'hashes': [{'alg': 'SHA-256', 'content': deb['sha256']}],
                          'properties': [{'name': f'deb:control:{key}', 'value': value}
                                         for key, value in sorted(fields.items())]},
            'properties': properties},
        'components': components,
        'dependencies': dependencies,
        'compositions': [{'aggregate': 'incomplete', 'assemblies': [root_ref]}],
    }
    refs = [item['bom-ref'] for item in components] + [root_ref]
    require(len(refs) == len(set(refs)), 'duplicate CycloneDX bom-ref')
    known = set(refs)
    for row in dependencies:
        require(row['ref'] in known and all(item in known for item in row['dependsOn']),
                'dangling CycloneDX dependency reference')
    return document


def spdx_id(text):
    return 'SPDXRef-' + re.sub(r'[^A-Za-z0-9.-]', '-', text)[:80] + '-' + sha256(text.encode())[:8]


def render_spdx(deb, facts, source, serial, timestamp, root):
    fields = deb['control']
    deb_id = spdx_id('DEB-' + deb['file'])
    packages = [{'SPDXID': deb_id, 'name': fields.get('Package'), 'versionInfo': fields.get('Version'),
                 'packageFileName': deb['file'], 'downloadLocation': 'NOASSERTION', 'filesAnalyzed': False,
                 'checksums': [{'algorithm': 'SHA256', 'checksumValue': deb['sha256']},
                               {'algorithm': 'SHA1', 'checksumValue': deb['sha1']}],
                 'licenseConcluded': 'NOASSERTION', 'licenseDeclared': 'NOASSERTION',
                 'copyrightText': 'NOASSERTION', 'primaryPackagePurpose': 'INSTALL',
                 'comment': f'Source commit {source["commit"]} tree {source["tree"]} '
                            f'({source["verification"]}). Limits: ' + ' '.join(LIMITATIONS)}]
    files, relationships = [], [{'spdxElementId': 'SPDXRef-DOCUMENT', 'relationshipType': 'DESCRIBES',
                                 'relatedSpdxElement': deb_id}]
    for path, row in sorted(deb['payload'].items()):
        if row['type'] != 'file':
            continue
        file_id = spdx_id('File-' + path)
        files.append({'SPDXID': file_id, 'fileName': f'./{path}',
                      'checksums': [{'algorithm': 'SHA256', 'checksumValue': row['sha256']},
                                    {'algorithm': 'SHA1', 'checksumValue': row['sha1']}],
                      'licenseConcluded': 'NOASSERTION', 'copyrightText': 'NOASSERTION'})
        relationships.append({'spdxElementId': deb_id, 'relationshipType': 'CONTAINS',
                              'relatedSpdxElement': file_id})
    crates = sorted({key for binary in deb['binaries'] for key in binary['nodes']},
                    key=lambda item: (item[0], item[1], item[2] or ''))
    for key in crates:
        component = crate_component(key, facts, deb['binaries'], root)
        expression = (component.get('licenses') or [{}])[0].get('expression')
        valid = bool(expression) and re.fullmatch(r'[A-Za-z0-9.+\- ()]+', expression) and not \
            re.search(r'(^|\s)(file:)', expression)
        package = {'SPDXID': spdx_id(crate_ref(key)), 'name': key[0], 'versionInfo': key[1],
                   'downloadLocation': (f'https://crates.io/api/v1/crates/{key[0]}/{key[1]}/download'
                                        if key[2] is None else 'NOASSERTION'),
                   'filesAnalyzed': False, 'licenseConcluded': 'NOASSERTION',
                   'licenseDeclared': expression if valid else 'NOASSERTION',
                   'copyrightText': 'NOASSERTION',
                   'comment': '; '.join(f'{item["name"]}={item["value"]}'
                                        for item in component['properties'])}
        if component.get('hashes'):
            package['checksums'] = [{'algorithm': 'SHA256', 'checksumValue': component['hashes'][0]['content']}]
        if component.get('purl'):
            package['externalRefs'] = [{'referenceCategory': 'PACKAGE-MANAGER', 'referenceType': 'purl',
                                        'referenceLocator': component['purl']}]
        packages.append(package)
    for item in deb['depends']:
        packages.append({'SPDXID': spdx_id('Depends-' + item), 'name': item, 'downloadLocation': 'NOASSERTION',
                         'filesAnalyzed': False, 'licenseConcluded': 'NOASSERTION',
                         'licenseDeclared': 'NOASSERTION', 'copyrightText': 'NOASSERTION',
                         'comment': 'Debian Depends entry; system package not resolved'})
        relationships.append({'spdxElementId': deb_id, 'relationshipType': 'DEPENDS_ON',
                              'relatedSpdxElement': spdx_id('Depends-' + item)})
    for binary in deb['binaries']:
        roots = [key for key in binary['nodes'] if key[0] == binary['profile']['package']]
        relationships.append({'spdxElementId': spdx_id('File-' + binary['path']),
                              'relationshipType': 'GENERATED_FROM',
                              'relatedSpdxElement': spdx_id(crate_ref(roots[0]))})
        for parent, child in sorted(binary['edges'], key=lambda edge: (crate_ref(edge[0]), crate_ref(edge[1]))):
            relationships.append({'spdxElementId': spdx_id(crate_ref(parent)),
                                  'relationshipType': 'DEPENDS_ON',
                                  'relatedSpdxElement': spdx_id(crate_ref(child))})
    unique = []
    for row in relationships:
        if row not in unique:
            unique.append(row)
    document = {'spdxVersion': 'SPDX-2.3', 'dataLicense': 'CC0-1.0', 'SPDXID': 'SPDXRef-DOCUMENT',
                'name': f'{deb["file"]} artifact SBOM',
                'documentNamespace': f'https://aegis.invalid/spdx/{deb["sha256"]}/{serial}',
                'creationInfo': {'created': timestamp,
                                 'creators': ['Tool: generate-deb-artifact-sbom.py-'
                                              + facts['tools']['script_sha256'][:16]]},
                'documentDescribes': [deb_id], 'packages': packages, 'files': files,
                'relationships': unique}
    ids = [item['SPDXID'] for item in packages + files] + ['SPDXRef-DOCUMENT']
    require(len(ids) == len(set(ids)), 'duplicate SPDXID')
    known = set(ids)
    require(all(row['spdxElementId'] in known and row['relatedSpdxElement'] in known
                for row in unique), 'dangling SPDX relationship')
    return document


def render_all(facts, source, root):
    outputs = {}
    for deb in facts['debs']:
        seed = json.dumps([deb['sha256'], source, facts['tools']['script_sha256']], sort_keys=True)
        serial = str(uuid.uuid5(uuid.NAMESPACE_URL, 'aegis-deb-sbom:' + sha256(seed.encode())))
        epoch = max(row['mtime'] for row in deb['payload'].values())
        timestamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(epoch))
        stem = deb['file'][:-4] if deb['file'].endswith('.deb') else deb['file']
        for suffix, render in (('.cdx.json', render_cyclonedx), ('.spdx.json', render_spdx)):
            document = render(deb, facts, source, serial, timestamp, root)
            outputs[stem + suffix] = (json.dumps(document, indent=2, sort_keys=True) + '\n').encode()
    return outputs


def public_facts(facts, source):
    debs = []
    for deb in facts['debs']:
        payload = {path: {key: value for key, value in row.items() if key not in ('data', 'md5')}
                   for path, row in deb['payload'].items()}
        control = {path: {key: value for key, value in row.items() if key != 'data'}
                   for path, row in deb['control_members'].items()}
        binaries = [{'path': binary['path'], 'profile': binary['profile'], 'elf': binary['elf'],
                     'stamps': binary['stamps'], 'crates': len(binary['nodes']),
                     'runtime_crates': len(binary['runtime']), 'edges': len(binary['edges'])}
                    for binary in deb['binaries']]
        debs.append({'file': deb['file'], 'path': deb['path'], 'sha256': deb['sha256'],
                     'size': deb['size'], 'control': deb['control'], 'target': deb['target'],
                     'roster_sha256': deb['roster_sha256'], 'control_members': control,
                     'payload': payload, 'binaries': binaries})
    return {'schema': SCHEMA, 'source': source, 'tools': facts['tools'], 'debs': debs,
            'checks': facts['checks'], 'limitations': list(LIMITATIONS)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--deb', type=Path, action='append', required=True)
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--source-tree', required=True)
    parser.add_argument('--output', type=Path, required=True, help='new directory')
    args = parser.parse_args(argv)
    os.umask(0o077)
    args.source_root = args.source_root.resolve()
    args.deb = [path.resolve() for path in args.deb]
    require(len({path.name for path in args.deb}) == len(args.deb), 'duplicate DEB file name')
    out = args.output
    if out.exists() or out.is_symlink():
        print(f'REFUSED: output exists: {out}', file=sys.stderr)
        return 2
    out.mkdir(mode=0o700)
    (out / 'logs').mkdir()
    commands = Commands(args.source_root, out)
    status, reason = 2, None
    try:
        source = bind_source(args, commands)
        first = collect(args, commands, source, 1)
        second = collect(args, commands, source, 2)
        strip = lambda facts: json.dumps(public_facts(facts, source), sort_keys=True, default=sorted)
        require(strip(first) == strip(second), 'two collection passes disagree')
        merged = {}
        for index in first['metadata'].values():
            merged.update(index)
        first['metadata_any'] = merged
        second['metadata_any'] = merged
        outputs = render_all(first, source, args.source_root)
        require(outputs == render_all(second, source, args.source_root),
                'two renderings are not byte-identical')
        after = {name: sha256((args.source_root / name).read_bytes()) for name in source['locks']}
        require(after == source['locks'], 'a lock file changed during the run')
        for name, data in outputs.items():
            with open(out / name, 'xb') as handle:
                handle.write(data)
        facts = public_facts(first, source)
        facts['commands'] = commands.rows
        facts['outputs'] = {name: sha256(data) for name, data in sorted(outputs.items())}
        with open(out / 'binding.json', 'x') as handle:
            json.dump(facts, handle, indent=2, sort_keys=True, default=sorted); handle.write('\n')
        failed = [row for row in first['checks'] if not row['pass']]
        status = 3 if failed else 0
        for row in first['checks']:
            print(('PASS ' if row['pass'] else 'FAIL ') + f'{row["deb"]}: {row["check"]}')
    except (Refusal, OSError, ValueError, KeyError, json.JSONDecodeError, tarfile.TarError) as error:
        reason = f'{type(error).__name__}: {error}'
        with open(out / 'refusal.json', 'x') as handle:
            json.dump({'schema': SCHEMA, 'refusal': reason, 'commands': commands.rows}, handle,
                      indent=2, sort_keys=True); handle.write('\n')
        print(f'REFUSED: {reason}', file=sys.stderr)
    sums = []
    for path in sorted(out.rglob('*')):
        if path.is_file() and path.name != 'SHA256SUMS':
            sums.append(f'{sha256(path.read_bytes())}  {path.relative_to(out)}')
    with open(out / 'SHA256SUMS', 'x') as handle:
        handle.write('\n'.join(sums) + '\n')
    return status


if __name__ == '__main__':
    sys.exit(main())
