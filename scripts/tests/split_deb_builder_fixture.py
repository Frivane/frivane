"""Assembly of a real split-DEB package under an inert fixture root."""
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import textwrap


@lru_cache(maxsize=1)
def compiled_ownership_bytes(root):
    assert os.getuid() != 0 and os.geteuid() != 0, 'prepare the native fixture without root'
    built = subprocess.run(
        ['cargo', 'build', '--locked', '-p', 'aegis-measure',
         '--bin', 'aegis-deb-ownership', '--message-format=json'],
        cwd=root, capture_output=True, text=True, timeout=600, check=True)
    artifacts = [row for line in built.stdout.splitlines()
                 if (row := json.loads(line)).get('reason') == 'compiler-artifact'
                 and row['target']['name'] == 'aegis-deb-ownership'
                 and row.get('executable')]
    assert len(artifacts) == 1, 'one native ownership verifier required'
    artifact = artifacts[0]
    assert Path(artifact['manifest_path']).resolve() == (root / 'tools/measure/Cargo.toml').resolve()
    binary = Path(artifact['executable'])
    assert binary.is_file() and not binary.is_symlink()
    raw = binary.read_bytes()
    assert 0 < len(raw) <= 64 * 1024 * 1024
    return raw


def source_head(root):
    head = subprocess.check_output(
        ['/usr/bin/git', '-c', 'safe.directory=' + str(root.resolve()),
         '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
    assert re.fullmatch('[0-9a-f]{40}', head)
    return head


def snapshot_directory(root):
    key = hashlib.sha256(str(root.resolve()).encode()).hexdigest()[:16]
    return root / 'target/qa-native-deb' / (key + '-' + source_head(root))


def checked_snapshot_directory(root):
    folder = snapshot_directory(root)
    info = folder.lstat()
    owner = (root / 'Cargo.toml').stat().st_uid
    assert stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
    assert info.st_uid == owner
    return folder, owner


def read_snapshot_file(path, owner, mode, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as stream:
        info = os.fstat(stream.fileno())
        assert stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1
        assert stat.S_IMODE(info.st_mode) == mode and 0 < info.st_size <= limit
        raw = stream.read(limit + 1)
        assert len(raw) == info.st_size
        return raw


def snapshot_bytes(root):
    folder, owner = checked_snapshot_directory(root)
    receipt = json.loads(read_snapshot_file(folder / 'receipt.json', owner, 0o444, 4096))
    assert set(receipt) == {'schema', 'source_git_sha', 'source_root', 'sha256'}
    assert receipt['schema'] == 'aegis_test_deb_ownership_fixture_v1'
    assert receipt['source_git_sha'] == source_head(root)
    assert receipt['source_root'] == str(root.resolve())
    raw = read_snapshot_file(folder / 'verifier', owner, 0o555, 64 * 1024 * 1024)
    assert hashlib.sha256(raw).hexdigest() == receipt['sha256']
    return raw


def native_ownership_bytes(root):
    if os.getuid() == 0 or os.geteuid() == 0:
        return snapshot_bytes(root)
    return compiled_ownership_bytes(root)


def cleanup_snapshot(root):
    if not snapshot_directory(root).exists():
        return
    folder, owner = checked_snapshot_directory(root)
    for name in ('verifier', 'receipt.json'):
        path = folder / name
        if path.exists() or path.is_symlink():
            info = path.lstat()
            assert stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1
            path.unlink()
    folder.rmdir()


def prepare_snapshot(root):
    assert os.getuid() != 0 and os.geteuid() != 0, 'native fixture producer must be unprivileged'
    assert (root / 'Cargo.toml').stat().st_uid == os.getuid()
    subprocess.run(['git', 'diff', '--exit-code', 'HEAD', '--'], cwd=root, check=True)
    head = source_head(root)
    raw = compiled_ownership_bytes(root)
    assert source_head(root) == head
    subprocess.run(['git', 'diff', '--exit-code', 'HEAD', '--'], cwd=root, check=True)
    cleanup_snapshot(root)
    folder = snapshot_directory(root)
    folder.mkdir(mode=0o700, parents=True)
    receipt = {'schema': 'aegis_test_deb_ownership_fixture_v1',
               'source_git_sha': head, 'source_root': str(root.resolve()),
               'sha256': hashlib.sha256(raw).hexdigest()}
    for name, body, mode in (('verifier', raw, 0o555),
                             ('receipt.json', (json.dumps(receipt) + '\n').encode(), 0o444)):
        with (folder / name).open('xb') as stream:
            stream.write(body)
        (folder / name).chmod(mode)
    assert snapshot_bytes(root) == raw
    print('Prepared source-bound native DEB ownership fixture: ' + receipt['sha256'])


def build_with_builder(base, package, inert_hooks, ROOT, BUILDER, function, builder_region):
    """Run the real build_package with native ownership verification.

    The rootfs holds small stand-ins for every packaged file except the real THIRD-PARTY-NOTICES,
    whose inventory the builder's pinned license helper parses. inert_hooks replaces the maintainer
    scripts with no-ops (the client hooks need root and PID1); otherwise the real hooks are packaged.
    """
    source = BUILDER.read_text()
    arrays = "".join(re.findall(r"^[A-Z][A-Z0-9_]*=\(\n.*?^\)\n", source, re.M | re.S))
    scalars = "".join(re.findall(r'^[A-Z][A-Z0-9_]*="[^"$`\\]*"\n', source, re.M))
    helpers = "".join(re.search(r"^" + name + r"\(\) \{\n.*?^\}\n", source, re.M | re.S).group(0)
                      for name in ("copy_rootfs_file", "write_control"))
    # build_package also calls the release SFU helper; it is a no-op unless SFU media is built.
    sfu = (ROOT / "scripts/lib/release-sfu.sh").read_text()
    helpers += re.search(r"^copy_release_sfu_documents\(\) \{\n.*?^\}\n", sfu, re.M | re.S).group(0)
    hooks = "\n".join(function(source, name) for name in (
        "write_client_removal_hook", "write_client_preinst", "write_postinst", "write_prerm",
        "write_postrm", "write_client_upgrade_roster"))
    call = re.search(r'^build_package \\\n  "' + package + r'" \\\n(?:[^\n]*\\\n)*[^\n]*\n',
                     source, re.M).group(0)
    build_function = re.search(r"^build_package\(\) \{\n.*?^\}\n", source, re.M | re.S).group(0)
    arch = subprocess.run(["dpkg", "--print-architecture"], capture_output=True, text=True,
                          check=True).stdout.strip()
    rootfs, work, out = base / "rootfs", base / "work", base / "out"
    for path in (rootfs, work, out):
        path.mkdir(parents=True)
    native = base / 'native-deb-ownership'
    with native.open('xb') as stream:
        stream.write(native_ownership_bytes(ROOT))
    native.chmod(0o555)
    listing = subprocess.run(["bash", "-eu", "-c", arrays + scalars +
                              'build_package() { shift 2; printf "%s\\n" "$@"; }\n' + call],
                             capture_output=True, text=True, timeout=30, check=True)
    for relative in listing.stdout.split():
        path = rootfs / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text((ROOT / path.name).read_text() if path.name == "THIRD-PARTY-NOTICES" else "#!/bin/sh\nexit 0\n")
        path.chmod(0o755 if "/bin/" in relative else 0o644)
    stubs = "write_md5sums() { :; }\ncargo() { :; }\n"
    if inert_hooks:
        stubs += textwrap.dedent("""
            inert() { printf '#!/bin/sh\\nexit 0\\n' > "$1"; chmod 0755 "$1"; }
            write_client_preinst() { inert "$1"; }
            write_server_preinst() { inert "$1"; }
            write_postinst() { inert "$1"; }
            write_prerm() { inert "$1"; }
            write_postrm() {
              printf '%s\\n' '#!/bin/sh' 'set -e' \\
                '# Inert test hook; the generated purge removes the install.sh copies.' \\
                'if [ "${1:-}" = purge ]; then rm -f -- "${DPKG_ROOT:-}"/usr/local/bin/aegis-*.bak.*; fi' \\
                'exit 0' > "$1"
              chmod 0755 "$1"
            }
            write_client_upgrade_roster() { :; }
            """)
    script = ("set -euo pipefail\numask 022\n" +
              "ROOT=%s\nROOTFS_DIR=%s\nTMP_DIR=%s\nUNVERIFIED_DIR=%s\nVERSION=0.3.50-1\n"
              "DEB_ARCH=%s\n" % tuple(shlex.quote(str(value)) for value in
                                     (ROOT, rootfs, work, out, arch)) + '. "${ROOT}/scripts/lib/release-path-remap.sh"\n' +
              '. "${ROOT}/scripts/lib/release-sfu.sh"\n' +
              arrays + scalars + helpers + hooks + "\n" + builder_region() + build_function +
              stubs + call)
    # A file, not `bash -c`: the builder region exceeds Linux's 128 KiB limit
    # for one argument (MAX_ARG_STRLEN) since CHG-2026-11-14-21.
    script_path = base / "build-package.sh"
    script_path.write_text(script)
    built = subprocess.run(["bash", str(script_path)], capture_output=True, text=True, timeout=300,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C",
                                "AEGIS_DEB_OWNERSHIP_BINARY": str(native)})
    if built.returncode != 0:
        raise AssertionError(built.stdout[-2000:] + built.stderr[-2000:])
    return out / ("%s_0.3.50-1_%s.deb" % (package.replace("aegis-", "frivane-", 1), arch))


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[2]
    if sys.argv[1:] == ['--prepare']:
        prepare_snapshot(root)
    elif sys.argv[1:] == ['--cleanup']:
        cleanup_snapshot(root)
    else:
        raise SystemExit('usage: split_deb_builder_fixture.py --prepare|--cleanup')
