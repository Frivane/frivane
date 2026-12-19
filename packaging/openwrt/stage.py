#!/usr/bin/env python3
"""Только сборка: закрытый список файлов пакета и проверка статических ELF."""
import argparse
import json
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ipk  # noqa: E402

# Имя Rust-цели: (класс ELF, машина).
MACHINES = {'aarch64': (2, 183), 'x86_64': (2, 62), 'armv7': (1, 40)}
# Имя архитектуры пакетов OpenWrt для статического файла каждой цели.
PACKAGE_ARCHES = {
    'aarch64': ('aarch64_cortex-a53', 'aarch64_cortex-a72', 'aarch64_cortex-a76', 'aarch64_generic'),
    'x86_64': ('x86_64',),
    'armv7': ('arm_cortex-a7_neon-vfpv4', 'arm_cortex-a9_vfpv3-d16', 'arm_cortex-a15_neon-vfpv4'),
}


def static_elf(path, arch):
    if path.is_symlink() or not path.is_file():
        raise ValueError('ELF должен быть обычным файлом')
    with path.open('rb') as stream:
        header = stream.read(64)
    elf_class, machine = MACHINES[arch]
    # Поля до e_machine общие; дальше смещения зависят от класса ELF.
    if len(header) != 64 or header[:4] != b'\x7fELF' or header[5] != 1 or header[4] != elf_class:
        raise ValueError('Неверный класс ELF или порядок байтов')
    if struct.unpack_from('<H', header, 18)[0] != machine:
        raise ValueError('Неверная архитектура ELF')
    if struct.unpack_from('<H', header, 16)[0] not in (2, 3):
        raise ValueError('Нужен исполняемый ELF, а не объектный файл')
    entry, count = (('<Q', 56) if elf_class == 2 else ('<I', 44))
    if not struct.unpack_from(entry, header, 24)[0] or not struct.unpack_from('<H', header, count)[0]:
        raise ValueError('У ELF нет точки входа или программных заголовков')
    for args, forbidden in ((['-lW'], 'INTERP'), (['-dW'], 'NEEDED')):
        output = subprocess.check_output(['readelf', *args, str(path)], text=True)
        if forbidden in output:
            raise ValueError('Динамический файл нельзя включить в статический пакет')


def copy(source, destination, mode):
    if source.is_symlink() or not source.is_file():
        raise ValueError('Источник должен быть обычным файлом')
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(mode)


def keep(manager):
    """Список sysupgrade без файлов чужого менеджера пакетов."""
    lines = (ROOT / 'packaging/openwrt/files/aegis.keep').read_text().splitlines()
    return ''.join(f'{line}\n' for line in lines
                   if line and (manager == 'apk' or not line.startswith('/etc/apk/')))


def describe(args, out):
    """Сведения пакета, которые каждый менеджер хранит по-своему."""
    conffiles = ('/etc/config/aegis', '/etc/aegis/')
    users = 'aegis-gateway:aegis-gateway'
    if args.format == 'ipk':
        hooks = ROOT / 'packaging/openwrt/hooks'
        text = ipk.control('frivane', args.version, args.package_arch, ipk.DEPENDS,
                           'Frivane client and protected LAN gateway', users)
        ipk.write(out, text, {'postinst': hooks / 'post-install', 'prerm': hooks / 'prerm-opkg'},
                  conffiles)
        return
    # Формат conffiles OpenWrt apk; /etc/aegis заполняется только после установки.
    folder = out / 'lib/apk/packages'
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in (('frivane.conffiles', ''.join(f'{path}\n' for path in conffiles)),
                       ('frivane.rusers', f'{users}\n')):
        (folder / name).write_text(text)
        (folder / name).chmod(0o644)


def stage(args):
    if args.package_arch not in PACKAGE_ARCHES[args.arch]:
        raise ValueError('Имя архитектуры пакета не подходит этой цели')
    if args.output.exists():
        raise ValueError('Каталог результата уже существует')
    for source in (args.client, args.gateway, args.control):
        static_elf(source, args.arch)
    # Новый helper не может принести библиотеку, которой нет в проверенном NOTICE.
    def dependencies(path):
        lock = tomllib.loads(path.read_text())
        return {(p['name'], p['version'], p.get('checksum')) for p in lock['package']
                if 'source' in p}
    if not dependencies(ROOT / 'packaging/openwrt/control/Cargo.lock') <= dependencies(ROOT / 'Cargo.lock'):
        raise ValueError('Зависимость helper отсутствует в проверенном наборе лицензий workspace')
    # Уведомления gateway обязательны и при передаче внешнего бинарного файла.
    for name in ('LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE', 'THIRD-PARTY-NOTICES'):
        if not (args.gateway_legal / name).is_file():
            raise ValueError('Нет полного набора лицензий gateway')
    subprocess.run(['python3', '-I', '-B', str(ROOT / 'scripts/generate-third-party-notices.py'),
                    '--check'], check=True, cwd=ROOT, stdout=sys.stderr)
    out = args.output
    out.mkdir(mode=0o755, parents=True)
    for source, name in ((args.client, 'aegis-client'), (args.gateway, 'aegis-openwrt-gateway'),
                         (args.control, 'aegis-openwrt-control')):
        copy(source, out / 'usr/sbin' / name, 0o755)
        (out / 'usr/sbin' / name.replace('aegis-', 'frivane-')).symlink_to(name)
    files = {
        'aegis.firewall': ('usr/share/aegis/aegis.firewall', 0o755),
        'aegis.config': ('etc/config/aegis', 0o600),
        'aegis.init': ('etc/init.d/aegis', 0o755),
        'capabilities.json': ('usr/share/aegis/openwrt-capabilities.json', 0o644),
        'aegis.hotplug': ('etc/hotplug.d/iface/21-aegis', 0o755),  # после 20-firewall: метка события идёт после перезагрузки fw4
    }
    if args.format == 'apk':
        files['apk-guard'] = ('etc/apk/commit_hooks.d/aegis', 0o755)
    for name, (destination, mode) in files.items():
        copy(ROOT / 'packaging/openwrt/files' / name, out / destination, mode)
    kept = out / 'lib/upgrade/keep.d/aegis'
    kept.parent.mkdir(parents=True)
    kept.write_text(keep(args.format))
    kept.chmod(0o644)
    (out / 'etc/aegis').mkdir(mode=0o700)
    legal = out / 'usr/share/doc/aegis'
    subprocess.run(['python3', '-I', '-B', str(ROOT / 'scripts/lib/musl_legal.py'),
                    '--root', str(ROOT), '--output', str(legal),
                    '--copyright', str(ROOT / 'packaging/licenses/musl/COPYRIGHT'),
                    '--copyright-sha256',
                    'f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af',
                    '--toolchain-copyright', str(args.musl_copyright),
                    '--toolchain-copyright-sha256', args.musl_sha256],
                   check=True, stdout=sys.stderr)
    for name in ('LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE', 'THIRD-PARTY-NOTICES'):
        copy(args.gateway_legal / name, legal / 'gateway' / name, 0o644)
    for name in ('COPYING3', 'COPYING.RUNTIME'):
        copy(args.gcc_legal / name, legal / 'gcc-runtime' / name, 0o644)
    copy(ROOT / 'packaging/licenses/rust-standard-library.txt', legal / 'rust-standard-library.txt', 0o644)
    describe(args, out)
    inventory = {str(p.relative_to(out)): oct(stat.S_IMODE(p.stat().st_mode))
                 for p in sorted(out.rglob('*'))}
    print(json.dumps(inventory, ensure_ascii=False, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--arch', choices=tuple(MACHINES), required=True)
    parser.add_argument('--format', choices=('apk', 'ipk'), default='apk')
    parser.add_argument('--version', required=True)
    parser.add_argument('--package-arch', required=True)
    for name in ('client', 'gateway', 'control', 'gateway-legal', 'musl-copyright',
                 'gcc-legal', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--musl-sha256', required=True)
    stage(parser.parse_args())


if __name__ == '__main__':
    main()
