#!/usr/bin/env python3
"""Sealed build: compile on one Mac, pack and sign on another.

`seal` runs at the end of `build-sign-notarize.sh --stages build --seal-output`.
It copies the binaries and both server ELFs into one directory and writes
build-seal.json with the commit, the build inputs and every SHA-256.
`check` and `open` run on the Mac that holds the package key. They accept the
directory only when the seal file has the approved SHA-256, names exactly this
commit and these build scripts, and every file is the sealed bytes; nothing
missing, nothing extra. `open` copies the verified bytes into the run, so the
later steps never read the transferred directory again. `copied` repeats the
check on that copy. `bundle` requires the unsigned app to hold exactly the
sealed Mach-O files and each package to be the only one package_sign.py can
make from the sealed server, the committed installer and the build number, with
a valid signature.

The seal is an attestation of the build host, like the run receipt it replaces:
it does not prove that host compiled the binaries honestly. A server ELF must
also carry the sealed commit; the Mach-O files do not embed one.

`--server-commit` lets a Mac-only release reuse servers already built, gated
and signed at an earlier commit. The seal then records `server_commit`; the
server ELFs must carry that commit, it must be an ancestor of the sealed
commit, and every path changed between the two must lie under MAC_ONLY. Any
other change refuses: the servers are then rebuilt at the sealed commit.
Build tooling only: nothing here is shipped, signs or reaches the network.
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import stat
import subprocess
import sys

SEAL_NAME = 'build-seal.json'
SCHEMA = 'aegis-macos-build-seal/1'
LIMIT = 200 * 1024 * 1024
EXECUTABLES = ('aegis-ne-host', 'aegis-ne-provider', 'libaegis_provision.dylib',
               'aegis-provision')
GATEWAY = 'aegis-gateway-helper'
DYLIB = 'libaegis_provision.dylib'
PROVIDER = 'Contents/Library/SystemExtensions/dev.aegis.macos.PacketTunnel.systemextension'
PLACES = {'aegis-ne-host': 'Contents/MacOS/aegis-ne-host',
          'aegis-ne-provider': PROVIDER + '/Contents/MacOS/aegis-ne-provider',
          DYLIB: 'Contents/Frameworks/' + DYLIB, GATEWAY: 'Contents/MacOS/' + GATEWAY}
SERVERS = {'aegis-server-x86_64': 62, 'aegis-server-aarch64': 183}
SOURCES = {
    'script_sha256': 'tools/macos/aegis-network-extension/packaging/build-sign-notarize.sh',
    'sealed_build_sha256': 'tools/macos/aegis-network-extension/packaging/sealed-build.sh',
    'build_seal_sha256': 'tools/macos/aegis-network-extension/packaging/build_seal.py',
    'sealed_cli_sha256': 'tools/macos/aegis-network-extension/packaging/sealed-provision-cli.sh',
    'package_sign_sha256': 'tools/macos/aegis-network-extension/packaging/package_sign.py',
    'provision_manifest_sha256': 'aegis-provision/Cargo.toml',
    'pipeline_sha256': 'tools/macos/aegis-network-extension/packaging/pipeline.py',
    'native_verifier_sha256': 'tools/macos/aegis-network-extension/packaging/verify-native-vp8.py',
    'assembler_sha256': 'tools/macos/aegis-network-extension/assemble-unsigned.py',
    'cargo_lock_sha256': 'tools/macos/aegis-network-extension/Cargo.lock',
    'root_cargo_lock_sha256': 'Cargo.lock',
    'installer_source_sha256': 'aegis-provision/installer/install-own-server.py',
}
FACTS = ('build_features', 'build_host', 'build_log_sha256', 'build_provision_log_sha256',
         'rustc', 'target', 'toolchain')
KEYS = frozenset({'schema', 'commit', 'source_dirty', 'sealed_utc', 'native_vp8', 'files',
                  'sources', *FACTS})
HEX40 = re.compile(r'[0-9a-f]{40}')
HEX64 = re.compile(r'[0-9a-f]{64}')
# Paths a Mac-only release may change after the commit its servers carry.
MAC_ONLY = ('tools/macos/aegis-network-extension/src/bin/host/',
            'tools/macos/aegis-network-extension/tests/test_build_seal.py',
            'tools/macos/aegis-network-extension/tests/test_build_seal_server_commit.py',
            'scripts/qa/ci-test-suite-manifest.json',
            'tools/macos/aegis-network-extension/packaging/build_seal.py',
            'tools/macos/aegis-network-extension/packaging/sealed-build.sh',
            'docs/operations/')

SPEC = importlib.util.spec_from_file_location(
    'package_sign', pathlib.Path(__file__).with_name('package_sign.py'))
PACKAGES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGES)


class Refusal(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Refusal(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read_regular(path):
    """One read of a regular, unlinked file; the caller keeps these bytes."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise Refusal(f'{path.name}: missing, linked or unreadable') from error
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode), f'{path.name}: not a regular file')
        need(0 < info.st_size <= LIMIT, f'{path.name}: empty or too large')
        raw = stream.read(LIMIT + 1)
    need(len(raw) <= LIMIT, f'{path.name}: too large')
    return raw


def git(root, *args):
    result = subprocess.run(['git', '-C', str(root), *args], capture_output=True,
                            env={'PATH': '/usr/bin:/bin:/opt/homebrew/bin', 'LC_ALL': 'C'},
                            check=False)
    return result.returncode, result.stdout


def server_provenance(root, commit, server_commit):
    """Servers built at `server_commit` stay valid for `commit` only when
    nothing outside MAC_ONLY changed between the two."""
    if server_commit == commit:
        return
    need(HEX40.fullmatch(server_commit or ''), 'server commit is not a full hash')
    code, _ = git(root, 'merge-base', '--is-ancestor', server_commit, commit)
    need(code == 0, f'server commit {server_commit} is not an ancestor of {commit}')
    code, out = git(root, 'diff', '--no-renames', '--name-only', '-z',
                    server_commit, commit, '--')
    need(code == 0, 'cannot list the changes since the server commit')
    changed = [path for path in out.decode().split('\0') if path]
    outside = sorted(path for path in changed if not path.startswith(MAC_ONLY))
    need(not outside, 'server inputs changed since the server commit: ' + ', '.join(outside))


def check_kind(name, raw, commit, server_commit=None):
    if name in SERVERS:
        need(raw[:6] == b'\x7fELF\x02\x01' and len(raw) >= 64, f'{name}: not a 64-bit ELF')
        need(int.from_bytes(raw[18:20], 'little') == SERVERS[name], f'{name}: wrong architecture')
        carried = server_commit or commit
        need(carried.encode() in raw, f'{name}: does not carry commit {carried}')
    else:
        need(raw[:4] == b'\xcf\xfa\xed\xfe'
             and int.from_bytes(raw[4:8], 'little') == 0x0100000C,
             f'{name}: not an arm64 Mach-O')


def source_hashes(root):
    return {key: digest(read_regular(root / path)) for key, path in SOURCES.items()}


def roster(names):
    need(set(names) in (set(EXECUTABLES) | set(SERVERS),
                        set(EXECUTABLES) | set(SERVERS) | {GATEWAY}),
         'sealed file roster differs: ' + ', '.join(sorted(names)))


def write_new(path, raw, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    path.chmod(mode)


def absolute(text, label):
    path = pathlib.Path(text)
    need(path.is_absolute(), f'absolute {label} required')
    return path


def cmd_seal(args):
    need(re.fullmatch('[0-9a-f]{40}', args.commit), 'commit is not a full hash')
    root = absolute(args.root, 'root')
    server_commit = args.server_commit or args.commit
    server_provenance(root, args.commit, server_commit)
    given = {}
    for item in args.file:
        name, sep, path = item.partition('=')
        need(sep and name not in given, '--file requires a unique NAME=PATH')
        given[name] = absolute(path, name)
    roster(given)
    facts = {}
    for item in args.fact:
        key, sep, value = item.partition('=')
        need(sep and key in FACTS and key not in facts and value, f'unexpected build fact: {item}')
        facts[key] = value
    need(set(facts) == set(FACTS), 'build facts incomplete')
    native = json.loads(args.native_vp8)
    need((native is not None) == ('sfu-media-vp8' in facts['build_features'].split(',')),
         'native VP8 proof does not match the build features')
    captured = {}
    for name, path in given.items():
        captured[name] = read_regular(path)
        check_kind(name, captured[name], args.commit, server_commit)
    extra = {} if server_commit == args.commit else {'server_commit': server_commit}
    document = {
        'schema': SCHEMA, 'commit': args.commit, 'source_dirty': False,
        'sealed_utc': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'native_vp8': native, 'sources': source_hashes(root), **extra,
        'files': {name: {'sha256': digest(raw), 'size': len(raw)}
                  for name, raw in captured.items()}, **facts,
    }
    out = absolute(args.out, 'seal directory')
    out.mkdir(mode=0o700)
    for name, raw in captured.items():
        write_new(out / name, raw, 0o755)
    raw = (json.dumps(document, sort_keys=True, indent=2) + '\n').encode()
    write_new(out / SEAL_NAME, raw, 0o644)
    print(digest(raw))


def load(directory, approved):
    """The seal document, admitted by its approved hash before it is parsed."""
    need(HEX64.fullmatch(approved or ''), 'approved build seal SHA-256 required')
    info = directory.lstat() if directory.exists() else None
    need(info is not None and stat.S_ISDIR(info.st_mode), 'sealed build directory missing or linked')
    raw = read_regular(directory / SEAL_NAME)
    need(digest(raw) == approved, 'build seal differs from the approved SHA-256')
    seal = json.loads(raw)
    need(isinstance(seal, dict) and set(seal) in (KEYS, KEYS | {'server_commit'})
         and seal['schema'] == SCHEMA and seal['source_dirty'] is False
         and seal.get('server_commit', '') != seal['commit'],
         'build seal has an unexpected form')
    roster(seal['files'])
    return raw, seal


def admit(directory, approved, commit, root):
    raw, seal = load(directory, approved)
    need(seal['commit'] == commit, f"sealed commit {seal['commit']} is not this commit {commit}")
    server_commit = seal.get('server_commit', commit)
    server_provenance(root, commit, server_commit)
    local = source_hashes(root)
    changed = sorted(key for key in SOURCES if seal['sources'].get(key) != local[key])
    need(not changed and set(seal['sources']) == set(SOURCES),
         'sealed build inputs differ from this tree: ' + ', '.join(changed))
    present = {entry.name for entry in os.scandir(directory)}
    need(present == set(seal['files']) | {SEAL_NAME},
         'sealed build directory differs: ' + ', '.join(sorted(
             present ^ (set(seal['files']) | {SEAL_NAME}))))
    captured = {}
    for name, entry in seal['files'].items():
        captured[name] = read_regular(directory / name)
        need(entry == {'sha256': digest(captured[name]), 'size': len(captured[name])},
             f'{name}: differs from the sealed bytes')
        check_kind(name, captured[name], commit, server_commit)
    return raw, seal, captured


def cmd_check(args):
    _, seal, _ = admit(absolute(args.dir, 'sealed build'), args.approve, args.commit,
                       absolute(args.root, 'root'))
    print(json.dumps(seal, sort_keys=True))


def cmd_open(args):
    raw, seal, captured = admit(absolute(args.dir, 'sealed build'), args.approve, args.commit,
                                absolute(args.root, 'root'))
    out = absolute(args.out, 'output')
    out.mkdir(mode=0o700)
    for name, data in captured.items():
        write_new(out / name, data, 0o755)
    write_new(out / SEAL_NAME, raw, 0o644)
    print(json.dumps(seal, sort_keys=True))


def cmd_copied(args):
    admit(absolute(args.dir, 'sealed copy'), args.approve, args.commit,
          absolute(args.root, 'root'))


def cmd_bundle(args):
    root = absolute(args.root, 'root')
    _, _, captured = admit(absolute(args.dir, 'sealed copy'), args.approve, args.commit, root)
    app = absolute(args.app, 'bundle')
    for name, place in PLACES.items():
        path = app / place
        if name not in captured:
            need(not os.path.lexists(path), f'{name}: not part of the sealed build')
            continue
        if args.restore:
            temp = path.with_name('.' + path.name + '.sealed')
            temp.unlink(missing_ok=True)
            write_new(temp, captured[name], 0o755)
            os.replace(temp, path)
        need(digest(read_regular(path)) == digest(captured[name]),
             f'{name}: bundle differs from the sealed bytes')
    public = read_regular(app / 'Contents/Resources/own-server.pub').decode().strip()
    need(HEX64.fullmatch(public.lower()), 'own-server.pub is not a 32-byte hex key')
    need(re.fullmatch('[1-9][0-9]*', args.number), 'package build number missing')
    for arch in ('x86_64', 'aarch64'):
        try:
            PACKAGES.check_package(read_regular(app / f'Contents/Resources/own-server-{arch}.aegis'),
                                   root, arch, captured['aegis-server-' + arch],
                                   bytes.fromhex(public), int(args.number))
        except PACKAGES.Refusal as error:
            raise Refusal(str(error)) from error


def cmd_get(args):
    value = json.loads(sys.stdin.read())
    for part in args.key.split('/'):
        value = value.get(part) if isinstance(value, dict) else None
    print('' if value is None else value if isinstance(value, str)
          else json.dumps(value, sort_keys=True))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('seal')
    for name in ('out', 'root', 'commit'):
        p.add_argument('--' + name, required=True)
    p.add_argument('--native-vp8', required=True)
    p.add_argument('--server-commit', default='')
    p.add_argument('--fact', action='append', default=[])
    p.add_argument('--file', action='append', default=[])
    p.set_defaults(func=cmd_seal)
    for name, func in (('check', cmd_check), ('open', cmd_open), ('copied', cmd_copied),
                       ('bundle', cmd_bundle)):
        p = sub.add_parser(name)
        for option in ('dir', 'approve', 'commit', 'root'):
            p.add_argument('--' + option, required=True)
        if name == 'open':
            p.add_argument('--out', required=True)
        if name == 'bundle':
            p.add_argument('--app', required=True)
            p.add_argument('--number', required=True)
            p.add_argument('--restore', action='store_true')
        p.set_defaults(func=func)
    p = sub.add_parser('get')
    p.add_argument('--key', required=True)
    p.set_defaults(func=cmd_get)
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except (Refusal, OSError, ValueError, AttributeError, TypeError) as error:
        print(f'refused: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
