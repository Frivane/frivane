#!/usr/bin/env python3
"""Только сборка: файлы страницы LuCI для apk и ipk."""
import argparse
import json
from pathlib import Path
import shutil
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ipk  # noqa: E402

PACKAGE = Path(__file__).resolve().parent
NAME = 'luci-app-frivane'
DEPENDS = ('frivane', 'luci-base', 'rpcd')
# Закрытый список: новый файл страницы не попадёт в пакет незаметно.
FILES = {
    'usr/share/luci/menu.d/luci-app-aegis.json': 0o644,
    'usr/share/rpcd/acl.d/luci-app-aegis.json': 0o644,
    'usr/libexec/rpcd/aegis': 0o755,
    'www/luci-static/resources/aegis/strings.js': 0o644,
    'www/luci-static/resources/view/aegis/main.js': 0o644,
}


def stage(output, manager, version):
    if output.exists():
        raise ValueError('Каталог результата уже существует')
    source = PACKAGE / 'luci/root'
    found = {str(path.relative_to(source)) for path in source.rglob('*') if not path.is_dir()}
    if found != set(FILES):
        raise ValueError(f'Состав страницы не совпадает со списком: {sorted(found ^ set(FILES))}')
    output.mkdir(mode=0o755, parents=True)
    root = PACKAGE.parents[1]
    entries = [(source / name, name, mode) for name, mode in FILES.items()]
    entries += [(root / name, f'usr/share/doc/{NAME}/{name}', 0o644)
                for name in ('LICENSE-MIT', 'LICENSE-APACHE')]
    for path, name, mode in entries:
        if path.is_symlink() or not path.is_file():
            raise ValueError('Источник должен быть обычным файлом')
        destination = output / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
        destination.chmod(mode)
    if manager == 'ipk':
        # Архитектура all: в пакете нет исполняемых файлов процессора.
        ipk.write(output, ipk.control(NAME, version, 'all', DEPENDS, 'Frivane page for LuCI'),
                  {'postinst': PACKAGE / 'luci/reload', 'postrm': PACKAGE / 'luci/reload'})
    return {str(path.relative_to(output)): oct(stat.S_IMODE(path.stat().st_mode))
            for path in sorted(output.rglob('*'))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--format', choices=('apk', 'ipk'), required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(stage(args.output, args.format, args.version), ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
