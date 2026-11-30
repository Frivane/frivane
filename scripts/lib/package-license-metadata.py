#!/usr/bin/env python3
"""Derive DEP-5 and RPM metadata from the exact staged notice inputs.

This inventories declared terms; it is not artifact linkage or legal approval.
No Cargo, network, root operations or package-manager calls.
"""
import argparse
from pathlib import Path
import re

TABLE = 'name | version | source | SPDX license expression | scopes | upstream license files'


def license_expression(text):
    # Cargo's historical slash notation means alternatives, not conjunction.
    value = re.sub(r'\s*/\s*', ' OR ', text)
    tokens = re.findall(r'\(|\)|[A-Za-z0-9][A-Za-z0-9.+-]*', value)
    if ''.join(tokens) != re.sub(r'\s+', '', value):
        raise ValueError('invalid dependency license expression')
    offset = 0
    def atom():
        nonlocal offset
        if offset >= len(tokens):
            raise ValueError('incomplete dependency license expression')
        item = tokens[offset]
        offset += 1
        if item == '(':
            expression()
            if offset >= len(tokens) or tokens[offset] != ')':
                raise ValueError('unbalanced dependency license expression')
            offset += 1
        elif item in ('AND', 'OR', 'WITH', ')', 'NONE', 'NOASSERTION'):
            raise ValueError('invalid dependency license operand')
        elif offset < len(tokens) and tokens[offset] == 'WITH':
            offset += 1
            if offset >= len(tokens) or tokens[offset] in ('AND', 'OR', 'WITH', '(', ')'):
                raise ValueError('invalid license exception')
            offset += 1
    def expression():
        nonlocal offset
        atom()
        while offset < len(tokens) and tokens[offset] in ('AND', 'OR'):
            offset += 1
            atom()
    expression()
    if offset != len(tokens):
        raise ValueError('trailing dependency license expression')
    return ' '.join(tokens).replace('( ', '(').replace(' )', ')')


def rpm_license(notice):
    try:
        lines = notice.split(TABLE + '\n', 1)[1].split('\n\n', 1)[0].splitlines()
    except IndexError:
        raise ValueError('notice inventory table missing') from None
    expressions = {'MIT OR Apache-2.0', 'BSD-3-Clause'}  # authored code + Geneva
    if not lines:
        raise ValueError('empty notice inventory')
    for line in lines:
        fields = line.split(' | ')
        if len(fields) != 6:
            raise ValueError('malformed notice inventory row')
        expressions.add(license_expression(fields[3]))
    return ' AND '.join('(' + item + ')' for item in sorted(expressions))


def dep5(package, legal):
    if not re.fullmatch(r'aegis(?:-client|-server)?', package):
        raise ValueError('unsupported package copyright scope')
    def body(name):
        path = legal / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
            raise ValueError('legal input missing or unsafe')
        return path.read_text()
    notice = body('THIRD-PARTY-NOTICES')
    rpm_license(notice)  # refuse empty/malformed inputs, not a legal allowlist
    body('NOTICE')
    lines = [
        'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/',
        'Upstream-Name: AEGIS',
        'Source: See the package build identity and accompanying README for its source.',
        '', 'Files: *',
        'Copyright: AEGIS contributors; third-party holders as listed in NOTICE and THIRD-PARTY-NOTICES',
        'License: (MIT or Apache-2.0) and Third-party-notices',
        'Comment: MIT OR Apache-2.0 applies to AEGIS-authored work, not to all incorporated code.',
        f' Full third-party terms and copyright attributions: /usr/share/doc/{package}/THIRD-PARTY-NOTICES',
        f' Additional source/provenance notices: /usr/share/doc/{package}/NOTICE',
        ' This inventory does not assert that every dependency is relicensed under the project terms.',
    ]
    for name, filename in [('MIT', 'LICENSE-MIT'), ('Apache-2.0', 'LICENSE-APACHE')]:
        lines += ['', 'License: ' + name]
        lines += [' ' + line if line else ' .' for line in body(filename).splitlines()]
    lines += ['', 'License: Third-party-notices',
              ' The complete collected third-party license texts accompany this file in',
              ' THIRD-PARTY-NOTICES. Preserve that file, NOTICE and all supplied third-party',
              ' source/license supplements. Outstanding upstream-text/legal-review gaps',
              ' recorded there must be resolved before redistribution.', '']
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('dep5')
    p.add_argument('--package', required=True)
    p.add_argument('--license-dir', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p = sub.add_parser('rpm-license')
    p.add_argument('--notice-file', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'dep5':
        text = dep5(args.package, args.license_dir)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text)
        args.output.chmod(0o644)
    else:
        print(rpm_license(args.notice_file.read_text()))


if __name__ == '__main__':
    main()
