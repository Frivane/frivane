#!/usr/bin/env python3
"""Reviewed supplements for packages without a license file; Cargo is not run."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location(
    'notices', Path(__file__).with_name('generate-third-party-notices.py'))
notices = importlib.util.module_from_spec(spec); spec.loader.exec_module(notices)

REG = notices.REGISTRY
SHA1 = 'a' * 40
ROOT_LICENSE = b'Workspace root MIT text\n'
README = b'# fixture\n\n## License\n\nLicensed under MIT.\n'


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Supplements(unittest.TestCase):
    def setUp(self):
        # The generator refuses group-writable package trees; a host umask of
        # 002 must not turn every fixture into a refusal.
        previous = os.umask(0o022); self.addCleanup(os.umask, previous)
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        os.chmod(temp.name, 0o755)
        self.src = Path(temp.name).resolve() / 'src'; self.src.mkdir()
        self.package = self.crate('member', '1.0.0', 'member', {'README.md': README})
        self.root = self.crate('root', '1.0.0', '', {'LICENSE-MIT': ROOT_LICENSE})
        self.locked = {('root', '1.0.0', REG)}
        self.supplement = {'name': 'member', 'version': '1.0.0', 'source': REG,
                           'kind': 'vcs-root-crate', 'vcs_sha1': SHA1,
                           'root_crate': {'name': 'root', 'version': '1.0.0'},
                           'files': {'LICENSE-MIT': sha(ROOT_LICENSE)}}
        self.file = Path(temp.name).resolve() / 'supplements.json'
        self.entries = {('member', '1.0.0', REG): self.package}
        def scope(entries, *_args, **_kwargs):
            for key, directory in self.entries.items():
                entries[key] = {'package': {'manifest_path': str(directory / 'Cargo.toml'),
                                            'license': 'MIT', 'license_file': None,
                                            'repository': 'https://example.invalid/fixture'},
                                'scopes': {'fixture'}}
        for name, value in (('add_scope', mock.Mock(side_effect=scope)),
                            ('lock_identities', mock.Mock(side_effect=lambda: self.locked)),
                            ('SUPPLEMENTS', self.file)):
            patch = mock.patch.object(notices, name, value); patch.start(); self.addCleanup(patch.stop)

    def crate(self, name, version, path, files, sha1=SHA1, dirty=False):
        directory = self.src / f'{name}-{version}'; directory.mkdir()
        (directory / 'Cargo.toml').write_text(f'[package]\nname="{name}"\n')
        git = {'sha1': sha1, **({'dirty': True} if dirty else {})}
        (directory / '.cargo_vcs_info.json').write_text(json.dumps({'git': git, 'path_in_vcs': path}))
        for relative, data in files.items():
            (directory / relative).parent.mkdir(parents=True, exist_ok=True)
            (directory / relative).write_bytes(data)
        return directory

    def render(self, *items):
        self.file.write_text(json.dumps({'schema': notices.SUPPLEMENT_SCHEMA,
                                         'packages': list(items)}))
        return notices.render(live_scopes=True)

    def refuses(self, *items):
        with self.assertRaises((RuntimeError, ValueError)):
            self.render(*items)

    def test_workspace_root_license_of_the_same_clean_commit_is_named_not_synthesized(self):
        text = self.render(self.supplement)
        self.assertIn('member | 1.0.0 | ' + REG + ' | MIT | fixture | no license file in package; '
                      'workspace-root crate root 1.0.0 at VCS aaaaaaaaaaaa: LICENSE-MIT@'
                      + sha(ROOT_LICENSE)[:16], text)
        self.assertIn(f'===== {sha(ROOT_LICENSE)} root 1.0.0 LICENSE-MIT =====\n'
                      + ROOT_LICENSE.decode(), text)
        self.assertIn('workspace-root crate texts: 1; attribution excerpts only: 0', text)
        self.assertIn(f'member | 1.0.0 | {REG} | MIT | https://example.invalid/fixture | '
                      f'{SHA1}:member | vcs-root-crate root 1.0.0', text)

    def test_workspace_root_refuses_changed_bytes_commit_path_dirt_or_unlocked_root(self):
        self.refuses({**self.supplement, 'files': {'LICENSE-MIT': '0' * 64}})
        self.refuses({**self.supplement, 'vcs_sha1': 'b' * 40})
        self.locked = set(); self.refuses(self.supplement); self.locked = {('root', '1.0.0', REG)}
        info = self.root / '.cargo_vcs_info.json'
        info.write_text(json.dumps({'git': {'sha1': SHA1}, 'path_in_vcs': 'nested'}))
        self.refuses(self.supplement)
        info.write_text(json.dumps({'git': {'sha1': SHA1, 'dirty': True}, 'path_in_vcs': ''}))
        self.refuses(self.supplement)

    def test_attribution_excerpt_is_exact_package_bytes(self):
        excerpt = b'## License\n\nLicensed under MIT.\n'
        item = {'name': 'member', 'version': '1.0.0', 'source': REG, 'kind': 'attribution-excerpts',
                'excerpts': [{'path': 'README.md', 'lines': [3, 5], 'sha256': sha(excerpt)}]}
        text = self.render(item)
        self.assertIn(f'attribution excerpts README.md:3-5@{sha(excerpt)[:16]}', text)
        self.assertIn(f'===== {sha(excerpt)} member 1.0.0 README.md:3-5 attribution excerpt', text)
        self.refuses({**item, 'excerpts': [{**item['excerpts'][0], 'sha256': '0' * 64}]})
        self.refuses({**item, 'excerpts': [{**item['excerpts'][0], 'lines': [3, 9]}]})
        self.refuses({**item, 'excerpts': [{**item['excerpts'][0], 'path': '../root-1.0.0/LICENSE-MIT'}]})
        (self.package / 'linked').symlink_to(self.root / 'LICENSE-MIT')
        self.refuses({**item, 'excerpts': [{**item['excerpts'][0], 'path': 'linked', 'lines': [1, 1]}]})

    def test_absent_record_carries_no_text_and_unreviewed_gaps_refuse(self):
        item = {'name': 'member', 'version': '1.0.0', 'source': REG, 'kind': 'absent',
                'note': 'fixture has no license text'}
        text = self.render(item)
        self.assertIn('no license file in package; no license or attribution text in package', text)
        self.assertIn('absent; reviewer note: fixture has no license text', text)
        self.refuses({**item, 'files': {'LICENSE-MIT': sha(ROOT_LICENSE)}})
        self.refuses({**item, 'note': 'pipe | breaks the table'})
        self.refuses()

    def test_upstream_license_keeps_the_excerpts_of_the_package_itself(self):
        relative = 'packaging/licenses/mpl/MPL-2.0.txt'
        data = (notices.ROOT / relative).read_bytes()
        (self.package / 'Cargo.toml').write_text('[package]\nname="member"\nlicense="MIT"\n')
        excerpt = {'path': 'README.md', 'lines': [3, 5], 'sha256': sha(b''.join(README.splitlines(keepends=True)[2:5]))}
        item = {'name': 'member', 'version': '1.0.0', 'source': REG, 'kind': 'reviewed-upstream-license',
                'vcs_sha1': SHA1, 'spdx': 'MIT', 'source_url': 'https://example.invalid/LICENSE',
                'files': {relative: sha(data)}, 'excerpts': [excerpt]}
        text = self.render(item)
        self.assertIn(f'attribution excerpts README.md:3-5@{excerpt["sha256"][:16]}', text)
        self.assertIn(f'===== {sha(data)} ', text)
        self.assertIn(f'===== {excerpt["sha256"]} ', text)
        for changed in ({'sha256': '0' * 64}, {'lines': [3, 9]}, {'path': 'missing'}):
            self.refuses({**item, 'excerpts': [{**excerpt, **changed}]})
        self.refuses({**item, 'excerpts': []})
        self.refuses({**item, 'spdx': 'Apache-2.0'})

    def test_standard_text_needs_exactly_its_declared_license(self):
        for kind, (license_id, relative) in notices.CANONICAL_TEXTS.items():
            digest = sha((notices.ROOT / relative).read_bytes())
            item = {'name': 'member', 'version': '1.0.0', 'source': REG, 'kind': kind, 'sha256': digest}
            for declared, accepted in ((license_id, True), (license_id + ' OR MIT', False), ('MIT', False)):
                (self.package / 'Cargo.toml').write_text(f'[package]\nname="member"\nlicense="{declared}"\n')
                if accepted:
                    self.assertIn(f'standard {license_id} text supplied alongside', self.render(item))
                    self.refuses({**item, 'sha256': '0' * 64})
                    self.refuses({**item, 'excerpts': []})
                else:
                    self.refuses(item)

    def test_standard_text_may_be_the_selected_option_of_the_exact_declared_choice(self):
        for kind, (license_id, relative) in notices.CANONICAL_TEXTS.items():
            digest = sha((notices.ROOT / relative).read_bytes())
            item = {'name': 'member', 'version': '1.0.0', 'source': REG, 'kind': kind, 'sha256': digest}
            for declared in (f'MIT/{license_id}', f'MIT OR {license_id}', f'{license_id} OR MIT'):
                (self.package / 'Cargo.toml').write_text(f'[package]\nname="member"\nlicense="{declared}"\n')
                text = self.render({**item, 'selected_from': declared})
                self.assertIn(f'{license_id} selected from {declared}', text)
                self.refuses(item)                                   # not silently a single licence
                self.refuses({**item, 'selected_from': 'MIT'})        # must repeat the exact expression
            (self.package / 'Cargo.toml').write_text('[package]\nname="member"\nlicense="MIT OR ISC"\n')
            self.refuses({**item, 'selected_from': 'MIT OR ISC'})     # the text must be one option

    def test_standard_text_accepts_a_registry_package_without_vcs_info(self):
        license_id, relative = notices.CANONICAL_TEXTS['canonical-apache-2.0']
        item = {'name': 'member', 'version': '1.0.0', 'source': REG, 'kind': 'canonical-apache-2.0',
                'sha256': sha((notices.ROOT / relative).read_bytes()), 'selected_from': 'MIT/Apache-2.0'}
        (self.package / 'Cargo.toml').write_text('[package]\nname="member"\nlicense="MIT/Apache-2.0"\n')
        (self.package / '.cargo_vcs_info.json').unlink()
        self.assertIn('no .cargo_vcs_info.json in the registry package', self.render(item))
        self.refuses(self.supplement)                                # a commit claim still needs it

    def test_supplement_for_a_package_that_ships_a_license_refuses(self):
        (self.package / 'LICENSE').write_bytes(b'Own license\n')
        self.refuses(self.supplement)
        self.assertIn('LICENSE@', self.render())

    def test_license_directory_files_are_license_texts_and_stay_confined(self):
        folder = self.package / 'LICENSES'; folder.mkdir()
        (folder / 'MIT.txt').write_bytes(b'MIT text\n')
        (folder / 'nested').mkdir()
        (self.package / 'license_tool').mkdir()
        (self.package / 'license_tool' / 'code.rs').write_bytes(b'not a license\n')
        text = self.render()
        self.assertIn(f'LICENSES/MIT.txt@{sha(b"MIT text" + bytes([10]))[:16]}', text)
        self.assertNotIn('not a license', text)
        (folder / 'link').symlink_to(self.root / 'LICENSE-MIT')
        self.refuses()
        (folder / 'link').unlink(); os.chmod(folder, 0o777)
        self.refuses()


if __name__ == '__main__':
    unittest.main()
