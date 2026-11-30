#!/usr/bin/env python3
"""Inert source/scriptlet binding checks; never installs a package."""
from pathlib import Path
import importlib.util
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
BUILDER = ROOT / 'scripts/build-split-deb-packages.sh'
VERIFIER = Path(__file__).with_name('verify-control-source.py')
SPEC = importlib.util.spec_from_file_location('control_source', VERIFIER)
control_source = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(control_source)


def run(builder, control, expected, label):
    result = subprocess.run(['python3', '-I', '-B', str(VERIFIER), str(builder), str(control)],
                            capture_output=True, text=True, timeout=20)
    assert (result.returncode == 0) == expected, (label, result.returncode, result.stdout, result.stderr)
    print(f'PASS {label}: exit {result.returncode}')


class ControlSourceBinding(unittest.TestCase):
    def test_rendered_scripts_match_the_generator(self):
        with tempfile.TemporaryDirectory(prefix='aegis-control-source-test-') as temporary:
            root = Path(temporary)
            source = BUILDER.read_text()
            control = root / 'control'
            control.mkdir()
            control_source.render_scripts(source, control, ROOT)
            run(BUILDER, control, True, 'exact-source-control')
            original = (control / 'postinst').read_text()
            for label, injected in [('ip-route', 'ip route add 203.0.113.1/32 via 192.0.2.1\n'),
                                    ('nft', 'nft flush ruleset\n'),
                                    ('systemd-run', 'systemd-run --unit=foreign true\n')]:
                (control / 'postinst').write_text(original + injected)
                run(BUILDER, control, False, label)
            (control / 'postinst').write_text(original)
            postrm = (control / 'postrm').read_text()
            (control / 'postrm').write_text(postrm + '# removal changed\n')
            run(BUILDER, control, False, 'changed-removal-script')
            (control / 'postrm').write_text(postrm)
            (control / 'preinst').write_text('#!/bin/sh\nexit 0\n')
            run(BUILDER, control, False, 'preinst')
            (control / 'preinst').unlink()
            altered = root / 'altered-builder.sh'
            altered.write_text(source.replace('write_postinst() {\n', 'write_postinst() {\n# changed\n', 1))
            run(altered, control, False, 'changed-generator')
            removal = root / 'altered-removal.sh'
            removal.write_text(source.replace("HOOK = 'AEGIS_REMOVAL_HOOK'\n",
                                              "HOOK = 'AEGIS_REMOVAL_HOOK'\n# removal changed\n", 1))
            run(removal, control, False, 'changed-removal-generator')
            builder = root / 'scripts/build-split-deb-packages.sh'
            fragment = root / 'scripts/lib/boot-removal-generation.inc'
            fragment.parent.mkdir(parents=True)
            builder.write_text(source)
            fragment.write_bytes((ROOT / 'scripts/lib/boot-removal-generation.inc').read_bytes())
            run(builder, control, True, 'exact-fragment-control')
            fragment.write_text(fragment.read_text() + '# changed\n')
            run(builder, control, False, 'changed-removal-fragment')

if __name__ == '__main__':
    unittest.main()
