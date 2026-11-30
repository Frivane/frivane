#!/usr/bin/env python3
"""An incomplete first device arm continues the same install.

The residue module stays an environment exception. This file loads it by path
and runs only the continuation case, so discovery does not collect the rest.
"""
import importlib.util
import tempfile
import unittest
from pathlib import Path


def load_residue():
    path = Path(__file__).resolve().parent / "test_enrolled_package_residue.py"
    spec = importlib.util.spec_from_file_location("enrolled_package_residue", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class IncompleteFirstArm(unittest.TestCase):
    def test_incomplete_first_arm_continues_without_a_sealed_residue(self):
        module = load_residue()
        function = module.extract_function(module.INSTALL, "install_device_full_wide_role")
        with tempfile.TemporaryDirectory(prefix="aegis-residue-incomplete-") as raw:
            rc, out, calls = module.run_dispatcher(
                Path(raw), function, "absent", staged_guard=True)
        self.assertEqual(rc, 0, out)
        self.assertIn("Incomplete first device arm left no sealed residue", out)
        self.assertLess(calls.index("activate"), calls.index("manifest"))
        self.assertNotIn("device redeem", calls)


if __name__ == "__main__":
    unittest.main()
