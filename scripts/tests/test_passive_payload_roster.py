#!/usr/bin/env python3
"""The DEB maintainer scripts and the removal coordinator name one payload.

The package build writes the SHA roster into its hooks, and the coordinator
admits only its own closed set. A binary added to one side alone makes every
removal of an installed client refuse after the guard is already down.
"""
import ast
import importlib.util
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILD = (ROOT / "scripts/build-split-deb-packages.sh").read_text()


def coordinator():
    sys.path.insert(0, str(ROOT / "scripts/lib"))
    try:
        spec = importlib.util.spec_from_file_location(
            "aegis_installer_auto_v2", ROOT / "scripts/lib/aegis_installer_auto_v2.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.pop(0)


def build_binaries():
    head = re.search(r"^paths = \[(.*?)\*roster\('CLIENT_PROTECTED_HELPER_PATHS'\)", BUILD, re.M | re.S)
    return ast.literal_eval("[" + head.group(1) + "]")


def shell_roster(name):
    body = re.search(r"^%s=\(\n(.*?)^\)" % name, BUILD, re.M | re.S).group(1)
    return [line.strip().strip('"') for line in body.splitlines()
            if line.strip() and not line.strip().startswith("#")]


class PassivePayloadRoster(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module = coordinator()

    def payload(self, binaries):
        row = {"sha256": "a" * 64, "retained_mode": 0o555}
        files = {name: dict(row, mode=0o755) for name in binaries}
        for name in self.module.FRESH_CLIENT_HELPERS:
            files["usr/local/lib/aegis/helpers/" + name] = dict(
                row, mode=self.module.client_helper_mode(name))
        for name in self.module.FRESH_CLIENT_UNITS:
            files["etc/systemd/system/" + name] = dict(row, mode=0o644)
        return {"files": files, "install_sha256": "b" * 64, "package_version": "0.3.50-1"}

    def test_the_built_binaries_are_the_admitted_binaries(self):
        binaries = build_binaries()
        self.assertEqual(binaries, ["usr/local/bin/aegis-client", "usr/local/bin/aegis-debian13"])
        self.assertRegex(self.module._passive_removal_payload(self.payload(binaries)), r"^[0-9a-f]{64}$")
        for wrong in (binaries[:1], binaries[1:], binaries + ["usr/local/bin/aegis-other"]):
            with self.assertRaises(self.module.Refused):
                self.module._passive_removal_payload(self.payload(wrong))

    def test_the_built_helpers_and_units_are_the_admitted_ones(self):
        helpers = {name.lstrip("/") for name in shell_roster("CLIENT_PROTECTED_HELPER_PATHS")}
        self.assertEqual(helpers, {"usr/local/lib/aegis/helpers/" + name
                                   for name in self.module.FRESH_CLIENT_HELPERS})
        units = {name.lstrip("/") for name in shell_roster("CLIENT_AUTO_UNIT_PATHS")}
        self.assertEqual(units, {"etc/systemd/system/" + name
                                 for name in self.module.FRESH_CLIENT_UNITS})


if __name__ == "__main__":
    unittest.main()
