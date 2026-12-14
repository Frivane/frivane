#!/usr/bin/env python3
"""Проверить установленный vpx.pc двумя реализациями pkg-config."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_flags(text, prefix):
    """Обе группы флагов обязаны ссылаться только на выбранную установку."""
    includes, libraries, links = [], [], []
    for flag in shlex.split(text):
        if flag.startswith('-I') and len(flag) > 2:
            includes.append(Path(flag[2:]).resolve(strict=True))
        elif flag.startswith('-L') and len(flag) > 2:
            libraries.append(Path(flag[2:]).resolve(strict=True))
        elif flag in ('-lvpx', '-lm', '-lpthread', '-pthread'):
            links.append(flag)
        else:
            raise ValueError('unexpected_pkg_config_flag')
    if (includes != [prefix / 'include'] or libraries != [prefix / 'lib']
            or '-lvpx' not in links):
        raise ValueError('pkg_config_foreign_or_missing_path')


def check_tool(binary, prefixes):
    version = subprocess.check_output([str(binary), '--version'], text=True, timeout=10).strip()
    if not version or not all(c.isdigit() or c in '.-' for c in version):
        raise ValueError('pkg_config_version_refusal')
    record = {'version': version, 'binary_sha256': sha(binary), 'installations': []}
    for number, prefix in enumerate(prefixes):
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith('PKG_CONFIG')}
        environment.update(PKG_CONFIG_LIBDIR=str(prefix / 'lib/pkgconfig'),
                           PKG_CONFIG_PATH='', PKG_CONFIG_DISABLE_UNINSTALLED='1')

        def query(*args):
            return subprocess.check_output([str(binary), *args, 'vpx'], env=environment,
                                           text=True, timeout=10).strip()

        if query('--modversion') != '1.17.0':
            raise ValueError('vpx_version_refusal')
        flags = query('--cflags', '--libs')
        static_flags = query('--static', '--cflags', '--libs')
        check_flags(flags, prefix)
        check_flags(static_flags, prefix)
        record['installations'].append({
            'index': number, 'modversion': '1.17.0', 'own_include_and_lib': True,
            'pc_sha256': sha(prefix / 'lib/pkgconfig/vpx.pc'),
            'library_sha256': sha(prefix / 'lib/libvpx.a'),
        })
    return record


def check(pkgconf, freedesktop, prefixes):
    binaries = [path.resolve(strict=True) for path in (pkgconf, freedesktop)]
    if len({sha(binary) for binary in binaries}) != 2:
        raise ValueError('distinct_pkg_config_implementations_required')
    prefixes = [prefix.resolve(strict=True) for prefix in prefixes]
    records = [check_tool(binary, prefixes) for binary in binaries]
    if records[1]['version'] != '0.29.2':
        raise ValueError('freedesktop_pkg_config_version_refusal')
    return {'schema': 'aegis_vpx_pkg_config_comparison_v1',
            'pkgconf': records[0], 'freedesktop': records[1]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pkgconf', required=True, type=Path)
    parser.add_argument('--freedesktop', required=True, type=Path)
    parser.add_argument('--prefix', required=True, action='append', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(args.pkgconf, args.freedesktop, args.prefix),
                     ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
