#!/usr/bin/env python3
"""The committed notice is bound to both current locks and its consumer pin.

Cargo is not run: this is the cheap source-byte half of
`generate-third-party-notices.py --check`. It fails when a lock changes
without regenerating the notice, when the macOS product pin is stale, and when
the table, the no-license-file section, the reviewed supplements and the text
blocks disagree with each other.
"""
import hashlib
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
NOTICE = ROOT / 'THIRD-PARTY-NOTICES'
LOCKS = {'Cargo.lock SHA-256': ROOT / 'Cargo.lock',
         'macOS extension Cargo.lock SHA-256': ROOT / 'tools/macos/aegis-network-extension/Cargo.lock'}
PIN_FILE = ROOT / 'tools/macos/aegis-network-extension/assemble-unsigned.py'
SUPPLEMENTS = ROOT / 'scripts/third-party-notice-supplements.json'
TABLE = 'name | version | source | SPDX license expression | scopes | upstream license files'
WITHOUT = ('name | version | source | SPDX license expression (Cargo.toml) | repository | '
           'VCS commit:path | supplement')
TEXTS = 'UPSTREAM LICENSE AND NOTICE TEXTS'


def sections():
    lines = NOTICE.read_bytes().decode('utf-8').split('\n')
    table = lines.index(TABLE)
    without_title = lines.index('PACKAGES PUBLISHED WITHOUT AN IN-PACKAGE LICENSE FILE')
    without = lines.index(WITHOUT)
    texts = lines.index(TEXTS)
    rows = [line.split(' | ') for line in lines[table + 1:without_title - 1]]
    missing = [line.split(' | ') for line in lines[without + 1:texts - 1]]
    blocks = [line for line in lines[texts:] if line.startswith('===== ')]
    return lines, rows, missing, blocks


class LockBinding(unittest.TestCase):
    def test_header_names_both_current_lock_digests(self):
        lines = NOTICE.read_bytes().decode('utf-8').split('\n')
        for label, path in LOCKS.items():
            expected = f'{label}: {hashlib.sha256(path.read_bytes()).hexdigest()}'
            self.assertIn(expected, lines[1:3], f'{path.relative_to(ROOT)} changed; regenerate '
                          'THIRD-PARTY-NOTICES with scripts/generate-third-party-notices.py')

    def test_macos_product_pin_names_the_committed_notice_bytes(self):
        pins = re.findall(r"'THIRD-PARTY-NOTICES': '([0-9a-f]{64})'", PIN_FILE.read_text())
        self.assertEqual(pins, [hashlib.sha256(NOTICE.read_bytes()).hexdigest()])

    def test_counts_rows_supplements_and_text_blocks_agree(self):
        lines, rows, missing, blocks = sections()
        self.assertTrue(rows and all(len(row) == 6 for row in rows))
        self.assertTrue(all(len(row) == 7 for row in missing))
        self.assertIn(f'Third-party crates: {len(rows)}. Distinct upstream license, notice and '
                      f'attribution texts: {len(blocks)}.', lines)
        digests = [block.split()[1] for block in blocks]
        self.assertEqual(len(set(digests)), len(digests))
        for row in rows:
            for ref in re.findall(r'@([0-9a-f]{16})', row[5]):
                self.assertEqual(sum(digest.startswith(ref) for digest in digests), 1, row[:2])
        self.assertFalse([row for row in rows if row[5] == 'upstream archive has no license file'])
        without_rows = {tuple(row[:3]) for row in rows
                        if row[5].startswith('no license file in package; ')}
        self.assertEqual({tuple(row[:3]) for row in missing}, without_rows)
        document = json.loads(SUPPLEMENTS.read_text())
        reviewed = {(item['name'], item['version'], item['source']): item['kind']
                    for item in document['packages']}
        self.assertEqual(set(reviewed), without_rows, 'stale or missing notice supplement')
        for row in missing:
            self.assertTrue(row[6].startswith(reviewed[tuple(row[:3])]), row[:2])
        kinds = list(reviewed.values())
        self.assertIn(f'Packages without an in-package license file: {len(missing)} '
                      f'(workspace-root crate texts: {kinds.count("vcs-root-crate")}; attribution '
                      f'excerpts only: {kinds.count("attribution-excerpts")}; no license or '
                       f'attribution text: {kinds.count("absent")}; standard license text: '
                       f'{sum(kind.startswith("canonical-") for kind in kinds)}; reviewed upstream VCS texts: '
                       f'{kinds.count("reviewed-upstream-license")}).', lines)


if __name__ == '__main__':
    unittest.main()
