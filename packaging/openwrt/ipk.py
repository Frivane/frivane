"""Только сборка: каталог CONTROL для ipk (OpenWrt 24.10, opkg)."""
import re
import shutil

DEPENDS = ('firewall4', 'nftables-json', 'uci', 'procd', 'procd-ujail', 'kmod-tun',
           'kmod-nft-tproxy', 'kmod-nft-socket', 'ip-full')
VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+')


def control(name, version, arch, depends, description, users=None):
    if not VERSION.fullmatch(version):
        raise ValueError('Неверная версия пакета')
    for word in (name, arch, *depends):
        if not re.fullmatch(r'[a-z0-9][a-z0-9_.+-]*', word):
            raise ValueError('Недопустимое имя в описании пакета')
    if '\n' in description:
        raise ValueError('Описание должно занимать одну строку')
    lines = [f'Package: {name}', f'Version: {version}', f'Depends: {", ".join(depends)}',
             'License: MIT OR Apache-2.0', 'Section: net']
    previous = {'frivane': 'aegis', 'luci-app-frivane': 'luci-app-aegis'}.get(name)
    if previous:
        lines.extend(f'{field}: {previous}' for field in ('Provides', 'Replaces', 'Conflicts'))
    if users:
        # add_group_and_user читает это поле из базы opkg.
        lines.append(f'Require-User: {users}')
    # Installed-Size подставляет официальный ipkg-build из SDK.
    lines += ['Maintainer: degree team', f'Architecture: {arch}', 'Installed-Size: 0',
              f'Description: {description}']
    return '\n'.join(lines) + '\n'


def write(root, text, scripts, conffiles=()):
    folder = root / 'CONTROL'
    folder.mkdir(mode=0o755)
    (folder / 'control').write_text(text)
    (folder / 'control').chmod(0o644)
    if conffiles:
        (folder / 'conffiles').write_text(''.join(f'{path}\n' for path in conffiles))
        (folder / 'conffiles').chmod(0o644)
    for name, source in scripts.items():
        if source.is_symlink() or not source.is_file():
            raise ValueError('Сценарий пакета должен быть обычным файлом')
        shutil.copyfile(source, folder / name)
        (folder / name).chmod(0o755)
