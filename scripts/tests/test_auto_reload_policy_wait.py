#!/usr/bin/env python3
"""CHG-2026-11-15-SLOWHW: the reload phase covers its native reload wait."""
import importlib.util
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "aegis_installer_auto_v2_reload_wait", ROOT / "lib/aegis_installer_auto_v2.py")
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


def native_reload_wait_seconds():
    source = (ROOT.parent / "aegis-client/src/profile_auto_stopped_service.rs").read_text()
    found = re.findall(r"^const RELOAD_WAIT: Duration = Duration::from_secs\((\d+)\);$",
                       source, re.MULTILINE)
    return float(found[0]) if len(found) == 1 else None


class ReloadPolicyWait(unittest.TestCase):
    def test_reload_phase_waits_for_work_plus_the_native_reload(self):
        reload_wait = native_reload_wait_seconds()
        self.assertEqual(reload_wait, 30.0)
        started, now = 100.0, 110.0
        self.assertEqual(installer.worker_phase_deadline(["reload-service-policy"], started, now),
                         now + installer.PHASE_TIMEOUT + reload_wait)
        self.assertGreater(installer.RELOAD_POLICY_TIMEOUT - reload_wait,
                           installer.PHASE_TIMEOUT - 1e-9)

    def test_other_phases_and_the_worker_cap_are_unchanged(self):
        started, now = 100.0, 110.0
        for words in (["publish-service-policy"], ["reload-service-policy", "--x"],
                      ["verify", "--phase", "published-config"]):
            self.assertEqual(installer.worker_phase_deadline(words, started, now), 140.0)
        self.assertEqual(installer.worker_phase_deadline(["reload-service-policy"], 100.0, 990.0),
                         1000.0)


if __name__ == "__main__":
    unittest.main()
