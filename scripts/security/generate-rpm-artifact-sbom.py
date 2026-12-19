#!/usr/bin/env python3
"""CDX, SPDX and binding for one ready split or Desktop companion RPM file.

  python3 -I -B scripts/security/generate-rpm-artifact-sbom.py \\
      --rpm /path/frivane-client-VERSION-1.ARCH.rpm \\
      --source-root /path/clean-tree --source-commit H --output /path/new-dir

The payload is read in memory and checked against scripts/build-rpm-packages.sh.
An extra file, a digest that does not match its member, or a Cargo.lock that
is not the one at H refuses before an SBOM is written. The ELF inside the RPM
stays the subject of generate-binary-sbom.py; this document is the RPM itself.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import artifact_sbom_facts as facts
import desktop_rpm_inventory as desktop
import rpm_payload as rpm


MAX_RPM = 512 << 20
LIMITATIONS = (
    'This document inventories the RPM payload and header. It does not replace '
    'the ELF SBOM of the binary inside the package.',
    'Scriptlets are hashed and not executed. System Requires are names only.',
    'Static native objects linked into the ELF are not expanded here.',
)


def _names(parsed, filename):
    expected = '{name}-{version}-{release}.{arch}.rpm'.format(**parsed)
    facts.require(filename == expected, 'RPM filename does not match its header')
    stem = parsed['name'] + '.' + parsed['arch']
    facts.require(re.fullmatch(r'[a-z0-9._-]+', stem), 'unsafe RPM document name')
    return stem


def alma_notice(source_root, commit):
    """The x86_64 client ELF is covered only by the existing AlmaLinux 9.8 scope."""
    raw = facts.committed(source_root, commit, 'THIRD-PARTY-NOTICES', 4 << 20)
    facts.require(b'linux-x64-alma98' in raw, 'linux-x64-alma98 notice scope missing')


def generate(rpm_path, source_root, commit, output):
    facts.require(rpm_path.is_absolute() and source_root.is_absolute(),
                  'RPM path and source root must be absolute')
    raw = facts.read_regular(rpm_path, MAX_RPM, linked=True)
    source = facts.clean_commit(source_root, commit, ('Cargo.lock',))
    parsed = rpm.parse_rpm(raw, allow_desktop=True)
    if parsed['name'] == 'frivane-desktop':
        desktop.check(parsed, source_root, source['commit'])
    else:
        script = facts.committed(source_root, commit, 'scripts/build-rpm-packages.sh', 2 << 20)
        rpm.require_build_script(script.decode())
        rows = facts.committed(source_root, commit, 'packaging/rpm/client-payload.tsv', 1 << 20)
        rpm.check_inventory(parsed, rpm.client_payload(rows.decode('utf-8')))
    stem = _names(parsed, rpm_path.name)
    properties = [{'name': 'aegis:rpm-release', 'value': parsed['release']},
                  {'name': 'aegis:rpm-arch', 'value': parsed['arch']},
                  {'name': 'aegis:rpm-license', 'value': parsed['license']}]
    if parsed['name'] == 'frivane-client' and parsed['arch'] == rpm.ALMA_ARCH:
        alma_notice(source_root, source['commit'])
        for path in rpm.ALMA_PATHS:
            properties.append({'name': 'aegis:alma98-path', 'value': path})
        properties.append({'name': 'aegis:notice-scope', 'value': 'linux-x64-alma98'})
    for name in parsed['requires']:
        properties.append({'name': 'aegis:rpm-require', 'value': name})
    for label, digest in sorted(parsed['scripts'].items()):
        properties.append({'name': 'aegis:rpm-script-sha256:' + label, 'value': digest})
    bound = {
        'kind': 'rpm', 'tool': 'generate-rpm-artifact-sbom.py', 'name': parsed['name'],
        'version': parsed['version'] + '-' + parsed['release'], 'commit': source['commit'],
        'epoch': source['epoch'], 'locks': source['locks'],
        'artifact_sha256': facts.sha256(raw), 'artifact_size': len(raw),
        'artifact_name': rpm_path.name, 'files': parsed['files'], 'components': [],
        'properties': properties, 'limitations': LIMITATIONS + ((
            'The Desktop administrative release archive is inventoried as one opaque file; '
            'its published provenance and embedded contents require separate verification.',
            'Desktop build-id symlinks are hashed as link target text and never followed.',
        ) if parsed['name'] == 'frivane-desktop' else ()),
    }
    cdx_raw, spdx_raw, binding_raw = facts.render_twice(bound)
    facts.publish(output, {stem + '.cdx.json': cdx_raw, stem + '.spdx.json': spdx_raw,
                           'binding.json': binding_raw})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rpm', type=Path, required=True)
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--source-commit', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        generate(args.rpm.absolute(), args.source_root.absolute(), args.source_commit,
                 args.output.absolute())
    except facts.Refusal as error:
        print(error, file=sys.stderr)
        return 2
    print('PASS: two matching CycloneDX and SPDX files bound to the RPM')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
