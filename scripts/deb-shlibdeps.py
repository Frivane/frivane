#!/usr/bin/env python3
"""Derive DEB runtime dependencies offline from the final staged ELF payload.

Use dpkg-dev's symbol/shlibs database, not the builder's installed libc version
or a hand-written SONAME/version table. Never execute the inspected binaries.
"""
import argparse
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib import deb_dependency_reference  # noqa: E402
from lib.deb_dependency_resolution import audited_output  # noqa: E402


ARCHES = {'amd64': (2, 62), 'arm64': (2, 183), 'armhf': (1, 40)}
USR_MERGE_LOADERS = {
    'amd64': '/lib64/ld-linux-x86-64.so.2',
    'arm64': '/lib/ld-linux-aarch64.so.1',
    'armhf': '/lib/ld-linux-armhf.so.3',
}


def benign_usrmerge_warnings(stderr, arch):
    """Only complete libc6 loader diversion pairs in dpkg's C-locale format.

    Do not whitelist the generic 'diversions involved' headline: the package,
    source, destination and architecture must all match the usr-merge case.
    Repeated lookups can emit the same complete pair more than once.
    """
    loader = USR_MERGE_LOADERS[arch]
    header = 'dpkg-shlibdeps: warning: diversions involved - output may be incorrect\n'
    pair = (header + ' diversion by libc6 from: ' + loader + '\n' +
            header + ' diversion by libc6 to: ' + loader + '.usr-is-merged\n')
    while stderr.startswith(pair):
        stderr = stderr[len(pair):]
    return not stderr


def elf_files(stage, arch):
    expected = ARCHES[arch]
    result = []
    def refuse_walk(error):
        raise error

    for current, dirs, files in os.walk(stage, followlinks=False, onerror=refuse_walk):
        if Path(current) == stage:
            dirs[:] = [name for name in dirs if name != 'DEBIAN']
        for name in sorted(files):
            path = Path(current) / name
            if not stat.S_ISREG(path.lstat().st_mode):
                continue
            with path.open('rb') as stream:
                header = stream.read(64)
            if not header.startswith(b'\x7fELF'):
                continue
            if (len(header) < 52 or header[5:7] != b'\x01\x01' or
                    (header[4], int.from_bytes(header[18:20], 'little')) != expected):
                raise ValueError('truncated or wrong-architecture ELF: ' + str(path))
            result.append(path)
    return sorted(result)


def dependencies(stage, arch, base, reference=None):
    stage = stage.resolve(strict=True)
    files = elf_files(stage, arch)
    # Script-only package roots (also used by lifecycle contract fixtures)
    # have no shared-library dependencies. Production ELF admission remains
    # the package-root/final check-linux-elf-imports gate.
    if not files:
        return base
    # Use a sibling on the stage filesystem, so hardlinks need no ELF-sized
    # copy or cross-device fallback. dpkg-shlibdeps expects installed payload
    # paths under debian/<pkg>/, not arbitrary loose files outside its cwd.
    with tempfile.TemporaryDirectory(prefix='aegis-shlibdeps-', dir=stage.parent) as temporary:
        work = Path(temporary)
        package = work / 'debian/aegis-shlibdeps'
        (package / 'DEBIAN').mkdir(parents=True)
        (work / 'debian/control').write_text(
            'Source: aegis-shlibdeps\nSection: net\nPriority: optional\n'
            'Maintainer: AEGIS Packaging <packaging@aegis.invalid>\n\n'
            'Package: aegis-shlibdeps\nArchitecture: ' + arch + '\n'
            'Description: temporary offline ELF dependency calculation\n')
        installed = []
        for path in files:
            target = package / path.relative_to(stage)
            target.parent.mkdir(parents=True, exist_ok=True)
            os.link(path, target)
            installed.append(target.relative_to(work).as_posix())
        env = dict(os.environ, LC_ALL='C', DEB_HOST_ARCH=arch)
        # No ambient loader search override; use the build distro's installed
        # target libraries and dpkg metadata. Cross builds need a matching
        # installed multiarch library/symbol database, never host substitution.
        env.pop('LD_LIBRARY_PATH', None)
        options = []
        context = None
        if reference is not None:
            options, context = deb_dependency_reference.backend_options(reference, arch, files, work)
            # Do not inherit an alternative dpkg root/database from the runner.
            env = {key: value for key, value in env.items()
                   if not key.startswith(('DPKG_', 'DEB_'))}
            env['DEB_HOST_ARCH'] = arch
        result = subprocess.run(
            ['dpkg-shlibdeps', '--warnings=1', '-O'] + options + ['-e' + path for path in installed],
            cwd=work, env=env, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=120, check=False)
        output = audited_output(result.stdout, context, installed) if context is not None else result.stdout
    # Missing DT_NEEDED/library metadata is normally a hard error. Missing
    # symbols are only warnings in dpkg-shlibdeps: promote those too, rather
    # than publishing a plausible but insufficient minimum version.
    if result.returncode or not benign_usrmerge_warnings(result.stderr, arch):
        raise ValueError('dpkg-shlibdeps refused payload: ' + result.stderr.strip())
    if result.stderr:
        # Preserve the admitted diagnostic for the build receipt; only stdout
        # is substituted into Depends by the shell builders.
        print(result.stderr, end='', file=sys.stderr)
    match = re.fullmatch(r'shlibs:Depends=([^\r\n]+)\n?', output)
    if match is None or not match[1].strip():
        raise ValueError('dpkg-shlibdeps returned no valid dependencies')
    return ', '.join(part for part in (base, match[1].strip()) if part)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', required=True, type=Path)
    parser.add_argument('--arch', required=True, choices=ARCHES)
    parser.add_argument('--base', default='')
    parser.add_argument('--reference', type=Path,
                        default=os.environ.get('AEGIS_DEB_SHLIBDEPS_REFERENCE'),
                        help='explicit Debian runtime snapshot; defaults to AEGIS_DEB_SHLIBDEPS_REFERENCE')
    parser.add_argument('--check-control', type=Path,
                        help='verify extracted control covers every derived dependency')
    args = parser.parse_args()
    try:
        derived = dependencies(args.stage, args.arch, args.base, reference=args.reference)
        if args.check_control:
            control = re.sub(r'\n[ \t]+', ' ', args.check_control.read_text())
            fields = re.findall(r'^Depends: (.+)$', control, re.MULTILINE)
            if len(fields) != 1:
                raise ValueError('control must contain exactly one Depends field')
            declared = {part.strip() for part in fields[0].split(',')}
            required = {part.strip() for part in derived.split(',') if part.strip()}
            if not required or not required <= declared:
                raise ValueError('control does not cover ELF dependencies: ' +
                                 ', '.join(sorted(required - declared)))
        else:
            print(derived)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, 'DEB dependency generation failed: ' + str(error) + '\n')


if __name__ == '__main__':
    main()
