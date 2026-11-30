#!/usr/bin/env python3
"""Inert TOML 3.9 backport parity and protected-source refusal controls."""
import importlib.util
import os
from pathlib import Path
import shutil
import sys
import tempfile
import tomllib
import unittest

SOURCE = Path(__file__).parent / "lib"
sys.path.insert(0, str(SOURCE))
import aegis_toml_loader as loader


class ProtectedToml(unittest.TestCase):
    def test_valid_and_invalid_toml_parity(self):
        backport = loader.load(force_backport=True)
        self.assertEqual(backport.__version__, "2.3.1")
        valid = (
            '[ingress]\nprimary = "wide"\n[ingress.wide]\n'
            'enabled = true\nlisten = "0.0.0.0:15080"\n'
            'capture_dns = true\nports = [53, 443]\n',
            'created = 2026-11-03T12:30:00Z\nscopes = ["10.0.0.0/8"]\n',
            'a = { b = "quoted \\u00e9", c = 3.25 }\n',
        )
        invalid = ('a=1\na=2\n', 'a=\n', '[x\na=1\n', 'a="\\uZZZZ"\n')
        for source in valid:
            with self.subTest(source=source):
                self.assertEqual(backport.loads(source), tomllib.loads(source))
        for source in invalid:
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    backport.loads(source)
                with self.assertRaises(ValueError):
                    tomllib.loads(source)

    def test_changed_vendor_byte_or_foreign_member_refuses_before_import(self):
        with tempfile.TemporaryDirectory(prefix="aegis-tomli-custody-") as temporary:
            root = Path(temporary)
            shutil.copyfile(SOURCE / "aegis_toml_loader.py", root / "aegis_toml_loader.py")
            shutil.copytree(SOURCE / "aegis_gateway_tomli", root / "aegis_gateway_tomli")
            spec = importlib.util.spec_from_file_location("candidate_toml_loader", root / "aegis_toml_loader.py")
            candidate = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(candidate)
            parser = root / "aegis_gateway_tomli/_parser.py"
            parser.chmod(0o600)
            parser.write_bytes(parser.read_bytes() + b"\n# changed\n")
            with self.assertRaisesRegex(candidate.TomlSourceRefused, "hash changed"):
                candidate.load(force_backport=True, source_uid=os.getuid())
            shutil.copyfile(SOURCE / "aegis_gateway_tomli/_parser.py", parser)
            (root / "aegis_gateway_tomli/foreign.py").write_text("pass\n")
            with self.assertRaisesRegex(candidate.TomlSourceRefused, "roster changed"):
                candidate.load(force_backport=True, source_uid=os.getuid())

    def test_missing_vendor_and_symlink_refuse_in_both_parser_branches(self):
        with tempfile.TemporaryDirectory(prefix="aegis-tomli-absent-") as temporary:
            root = Path(temporary)
            shutil.copyfile(SOURCE / "aegis_toml_loader.py", root / "aegis_toml_loader.py")
            spec = importlib.util.spec_from_file_location("candidate_toml_absent", root / "aegis_toml_loader.py")
            candidate = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(candidate)
            with self.assertRaises(OSError):
                candidate.load(source_uid=os.getuid())
            shutil.copytree(SOURCE / "aegis_gateway_tomli", root / "aegis_gateway_tomli")
            target = root / "aegis_gateway_tomli/_parser.py"
            target.unlink()
            target.symlink_to(SOURCE / "aegis_gateway_tomli/_parser.py")
            with self.assertRaises(OSError):
                candidate.load(force_backport=True, source_uid=os.getuid())


if __name__ == "__main__":
    unittest.main()
