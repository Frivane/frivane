#!/usr/bin/env python3
"""Fresh retained-payload parser admission needs no installed helper."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class FreshParser(unittest.TestCase):
    def test_all_inline_readers_bind_retained_source(self):
        installer = (ROOT / 'install.sh').read_text()
        self.assertIn('"$identity" "$ROOT/scripts/lib"', installer)
        self.assertIn('"$3" "$ROOT/scripts/lib"', installer)
        self.assertEqual(installer.count("sys.path.insert(0, str(source_lib))"), 3)
        self.assertEqual(installer.count("source_lib / 'aegis_toml_loader.py'"), 4)
        self.assertNotIn("sys.path.insert(0, '/usr/local/lib/aegis/helpers/lib')", installer)

    def test_isolated_source_import_without_installed_helper(self):
        with tempfile.TemporaryDirectory(prefix='aegis-fresh-toml-') as temporary:
            source = Path(temporary).resolve() / 'retained' / 'scripts' / 'lib'
            source.mkdir(parents=True)
            shutil.copyfile(ROOT / 'scripts/lib/aegis_toml_loader.py',
                            source / 'aegis_toml_loader.py')
            shutil.copytree(ROOT / 'scripts/lib/aegis_gateway_tomli',
                            source / 'aegis_gateway_tomli')
            script = '''import pathlib,sys
source_lib=pathlib.Path(sys.argv[1])
assert source_lib.is_absolute() and not source_lib.is_symlink()
sys.path.insert(0,str(source_lib))
import aegis_toml_loader
assert pathlib.Path(aegis_toml_loader.__file__).resolve()==source_lib/'aegis_toml_loader.py'
assert aegis_toml_loader.load(force_backport=True).loads('x=1')['x']==1
'''
            result = subprocess.run((sys.executable, '-I', '-B', '-', str(source)),
                                    input=script, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
