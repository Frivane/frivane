"""Validate the companion RPM against its committed recipe and static assets.

This is developer tooling. The administrative archive is an opaque payload;
its published release identity and the two ELF dependency graphs need their
separate release and binary attestations.
"""
import re

import artifact_sbom_facts as facts
import rpm_payload as rpm


RECIPE = 'aegis-desktop/packaging/aegis-desktop.spec.in'
ELFS = ('usr/bin/aegis-desktop', 'usr/libexec/aegis-desktop-helper')
ARCHIVE = 'usr/share/aegis-desktop/release.tar.gz'
ASSETS = {
    'usr/share/applications/dev.aegis.desktop.desktop':
        'aegis-desktop/packaging/dev.aegis.desktop.desktop',
    'usr/share/polkit-1/actions/dev.aegis.desktop.policy':
        'aegis-desktop/packaging/dev.aegis.desktop.policy',
    'usr/share/icons/hicolor/scalable/apps/dev.aegis.desktop.svg':
        'aegis-desktop/packaging/dev.aegis.desktop.svg',
}
ASSETS.update(('usr/share/doc/aegis-desktop/' + name, name)
              for name in ('LICENSE-MIT', 'LICENSE-APACHE', 'NOTICE', 'THIRD-PARTY-NOTICES'))
DIRECTORIES = {'usr/share/doc/aegis-desktop', 'usr/share/aegis-desktop'}


def check(parsed, source_root, commit):
    facts.require(parsed['arch'] in ('x86_64', 'aarch64'), 'Desktop RPM architecture refused')
    facts.require(not parsed['scripts'], 'Desktop RPM must not contain scriptlets')
    recipe = facts.committed(source_root, commit, RECIPE, 1 << 20).decode('utf-8')
    facts.require(recipe.count('\n%files\n') == 1, 'Desktop RPM recipe inventory missing')
    declared, directories = set(), set()
    for line in recipe.split('\n%files\n', 1)[1].splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r'(?:(%dir|%doc|%license) )?/([A-Za-z0-9._/-]+)', line)
        facts.require(match is not None, 'Desktop RPM recipe inventory drifted')
        role, path = match.groups()
        if role == '%dir' or path == 'usr/share/aegis-desktop':
            directories.add(path)
        else:
            declared.add(path)
    declared_expected = set(ASSETS) | set(ELFS) | {'usr/bin/frivane-desktop'}
    facts.require(declared == declared_expected and directories == DIRECTORIES,
                  'Desktop RPM recipe inventory drifted')
    client = ('usr/share/aegis-desktop/packages/frivane-client-0.3.55-16411.el9.' +
              parsed['arch'] + '.rpm')
    expected = declared_expected | {ARCHIVE, client}
    rows = {row['path']: row for row in parsed['files']}
    links = {path: row for path, row in rows.items() if 'link_target' in row}
    alias = 'usr/bin/frivane-desktop'
    facts.require(links.get(alias, {}).get('link_target') == 'aegis-desktop', 'Desktop RPM alias refused')
    targets = set()
    for path, row in links.items():
        if path == alias:
            continue
        facts.require(re.fullmatch(r'usr/lib/\.build-id/[0-9a-f]{2}/[0-9a-f]{38}', path) and
                      row['mode'] == 0o120777 and row['link_target'] in
                      {'../../../../' + name for name in ELFS}, 'Desktop RPM build-id link refused')
        facts.require(row['link_target'] not in targets, 'duplicate Desktop RPM build-id link')
        targets.add(row['link_target'])
    facts.require(not set(rows) - expected - set(links), 'extra file in Desktop RPM')
    facts.require(not expected - set(rows), 'Desktop RPM is missing a required file')
    allowed = set(DIRECTORIES)
    for path in expected | set(links):
        while '/' in path:
            path = path.rsplit('/', 1)[0]
            allowed.add(path)
    facts.require(not set(parsed['directories']) - allowed, 'extra directory in Desktop RPM')
    facts.require(DIRECTORIES <= set(parsed['directories']), 'Desktop RPM required directory missing')
    for path, row in rows.items():
        if path in links:
            continue
        if path in ELFS:
            facts.require(row['elf'] and row['size'] > 0, 'Desktop RPM executable is not ELF')
            facts.require(row['mode'] & 0o7777 == 0o755, 'Desktop RPM executable mode refused')
        else:
            facts.require(not row['elf'], 'foreign ELF in Desktop RPM: ' + path)
            facts.require(row['mode'] & 0o7777 == 0o644, 'Desktop RPM asset mode refused')
    for path, relative in ASSETS.items():
        data = facts.committed(source_root, commit, relative, 4 << 20)
        facts.require(rows[path]['sha256'] == facts.sha256(data),
                      'Desktop RPM asset differs from committed source: ' + path)
