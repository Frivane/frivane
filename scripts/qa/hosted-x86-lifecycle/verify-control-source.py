#!/usr/bin/env python3
"""Bind installed DEB maintainer scripts to the reviewed source generator."""
import hashlib
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile

GENERATOR_SHA256 = '4ccc82789b8faacdcef3695e5a7c43a37421213cf2bff4c8e264a2fccdf8f991'
NAMES = ('postinst', 'prerm', 'postrm')
RENDER = (
    'write_postinst "$1/postinst" aegis-client\n'
    'write_prerm "$1/prerm" aegis-client\n'
    'write_postrm "$1/postrm" aegis-client\n'
)


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def reviewed_generator(source):
    """Install and removal generators, including the removal hook they call."""
    hook = source.find('write_client_removal_hook() {\n')
    begin = source.find('write_postinst() {\n')
    end = source.find('write_md5sums() {\n', begin if begin >= 0 else 0)
    roster = source.find('\nwrite_client_upgrade_roster() {\n', hook if hook >= 0 else 0)
    require(hook >= 0 and roster > hook and begin > roster and end > begin,
            'generator boundary changed')
    require(source.count('write_client_removal_hook() {\n') == 1 and
            source.count('write_postinst() {\n') == 1 and
            source.count('write_md5sums() {\n') == 1 and
            source.count('\nwrite_client_upgrade_roster() {\n') == 1,
            'generator boundary changed')
    return source[hook:roster + 1] + source[begin:end]


def render_command(source):
    return reviewed_generator(source) + '\n' + RENDER


def render_scripts(source, destination, source_root):
    """Write the generator to a file: the reviewed region exceeds one argv slot."""
    script = Path(destination).parent / 'render-control.sh'
    # The removal generator reads its hash-bound fragment relative to ROOT.
    script.write_text('ROOT=' + shlex.quote(str(source_root)) + '\n' + render_command(source),
                      encoding='utf-8')
    subprocess.run(['bash', str(script), str(destination)], check=True, timeout=10,
                   env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})


def main(builder, actual):
    source = Path(builder).read_text(encoding='utf-8')
    reviewed = reviewed_generator(source)
    require(hashlib.sha256(reviewed.encode()).hexdigest() == GENERATOR_SHA256,
            'reviewed maintainer-script generator changed')
    folder = Path(actual)
    require(folder.is_dir() and not folder.is_symlink(), 'control directory unsafe')
    require(not (folder / 'preinst').exists() and not (folder / 'preinst').is_symlink(),
            'preinst is not reviewed')
    with tempfile.TemporaryDirectory(prefix='aegis-reviewed-control-') as temp:
        rendered = Path(temp) / 'scripts'
        rendered.mkdir()
        render_scripts(source, rendered, Path(builder).resolve().parents[1])
        for name in NAMES:
            candidate = folder / name
            info = candidate.lstat()
            # Client prerm/postrm embed the removal hook (about 90 KiB). Keep a
            # hard cap so a substituted control file cannot be unbounded.
            require(stat.S_ISREG(info.st_mode) and not candidate.is_symlink() and
                    info.st_size <= 128 * 1024, f'unsafe {name}')
            require(candidate.read_bytes() == (rendered / name).read_bytes(),
                    f'{name} differs from reviewed generator')
    print('PASS exact reviewed client maintainer scripts: postinst, prerm, postrm')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: verify-control-source.py BUILDER_SH EXTRACTED_CONTROL_DIR')
    main(*sys.argv[1:])
