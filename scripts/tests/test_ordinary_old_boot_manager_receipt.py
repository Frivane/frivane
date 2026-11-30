"""Ordinary FullTun reboot must drop the previous boot's manager receipt.

The AUTO guardian archives that receipt. A device without an AUTO install
used to leave it beside a binding-free deny. The foreign-policy monitor then
treated the old receipt as authority and wrote a sticky drift record, so the
client never returned after reboot.
"""
from pathlib import Path
import json
import subprocess
import tempfile
import unittest


SOURCE = (Path(__file__).resolve().parents[1] /
          "aegis-device-egress-guard.sh").read_text()
CURRENT = "11111111-1111-1111-1111-111111111111"
OLD = "22222222-2222-2222-2222-222222222222"


def receipt(boot):
    return json.dumps({
        "boot_id": boot,
        "dhcp4_server": None,
        "dhcp6_server": None,
        "ifindex": 2,
        "inode": "9",
        "invocation": "ab" * 16,
        "path": "system.slice/systemd-networkd.service",
        "schema": "aegis_device_guard_binding_v2",
        "state_sha256": "cd" * 32,
    }, sort_keys=True)


class OrdinaryOldBootManagerReceipt(unittest.TestCase):
    def function_body(self):
        marker = "retire_ordinary_old_boot_manager() {\n"
        if marker not in SOURCE:
            self.fail("ordinary old-boot manager retirement is missing")
        body = SOURCE.split(marker, 1)[1]
        return body.split("\n}\n\ncapture_binding_index_legacy()", 1)[0]

    def test_block_calls_ordinary_retirement_before_seal(self):
        if "A reboot can leave an authenticated old-boot manager receipt" not in SOURCE:
            self.fail("reboot manager-receipt comment is missing")
        block = SOURCE.split(
            "A reboot can leave an authenticated old-boot manager receipt", 1)[1].split(
            "auto_seal_policy;;", 1)[0]
        self.assertIn("archive-stale-manager", block)
        self.assertIn("retire_ordinary_old_boot_manager", block)
        self.assertLess(block.index("archive-stale-manager"),
                        block.index("retire_ordinary_old_boot_manager"))

    def run_case(self, *, boot=OLD, manager_path="", auto=False,
                 denied=True, symlink=False, present=True):
        body = self.function_body()
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "device-guard.conf"
            state.write_text("schema=aegis_device_guard_v2\n")
            binding = Path(str(state) + ".manager-binding")
            if present:
                if symlink:
                    target = Path(directory) / "elsewhere.json"
                    target.write_text(receipt(boot))
                    binding.symlink_to(target)
                else:
                    binding.write_text(receipt(boot))
            auto_path = Path(directory) / "auto-guardian-install.json"
            if auto:
                auto_path.write_text("auto")
            script = f"""
set -euo pipefail
STATE={state}
AUTO_INSTALL={auto_path}
boot_id={CURRENT}
manager_path={manager_path}
foreign_assessment() {{ return {0 if denied else 1}; }}
aegis_root_read() {{ cat "$1"; }}
aegis_root_remove() {{ rm -f "$1"; }}
retire_ordinary_old_boot_manager() {{
{body}
}}
retire_ordinary_old_boot_manager
"""
            result = subprocess.run(["bash", "-c", script], capture_output=True,
                                    text=True, timeout=4)
            # The temporary directory is removed when this function returns.
            return result, binding.exists(), binding.is_file(), binding.is_symlink()

    def test_old_boot_receipt_is_removed_after_deny(self):
        result, exists, is_file, _symlink = self.run_case()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(exists or is_file)

    def test_current_boot_receipt_stays(self):
        result, _exists, is_file, _symlink = self.run_case(boot=CURRENT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(is_file)

    def test_unproved_kernel_keeps_the_old_receipt(self):
        result, _exists, is_file, _symlink = self.run_case(denied=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(is_file)

    def test_auto_install_is_left_to_its_archiver(self):
        result, _exists, is_file, _symlink = self.run_case(auto=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(is_file)

    def test_live_manager_path_keeps_the_receipt(self):
        result, _exists, is_file, _symlink = self.run_case(
            manager_path="system.slice/systemd-networkd.service")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(is_file)

    def test_missing_receipt_is_success(self):
        result, exists, is_file, _symlink = self.run_case(present=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(exists or is_file)

    def test_symlink_receipt_is_not_removed(self):
        result, _exists, _is_file, symlink = self.run_case(symlink=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(symlink)


if __name__ == "__main__":
    unittest.main()
