#!/usr/bin/env python3
"""Только сборка: пакеты Cargo.lock, которые нельзя уменьшать ценой скорости."""
import sys
import tomllib

# Шифры, подписи, хеши и библиотеки TLS. Остальной код не работает с каждым байтом.
NAMES = frozenset((
    'aes', 'aes-gcm', 'aws-lc-sys', 'blake2', 'chacha20', 'chacha20poly1305',
    'cipher', 'ctr', 'curve25519-dalek', 'ghash', 'keccak', 'ml-kem', 'poly1305', 'polyval',
    'ring', 'sha2', 'smoltcp', 'universal-hash',
))
# Без них профиль теряет смысл: это TLS и шифр туннеля.
REQUIRED = frozenset(('aws-lc-sys', 'chacha20poly1305'))


def crates(path):
    with open(path, 'rb') as stream:
        packages = tomllib.load(stream)['package']
    found = [(package['name'], package['version']) for package in packages if package['name'] in NAMES]
    if not REQUIRED <= {name for name, _ in found}:
        raise ValueError('В Cargo.lock нет обязательных криптографических пакетов')
    # Версия обязательна: у одного имени в Cargo.lock бывает несколько версий.
    return [f'{name}:{version}' for name, version in sorted(found)]


if __name__ == '__main__':
    print('\n'.join(crates(sys.argv[1])))
