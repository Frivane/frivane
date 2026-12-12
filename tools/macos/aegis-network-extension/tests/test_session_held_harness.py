"""S17b (0.3.52): an epoch the provider holds blocked fails an acceptance
window as the cancelled one before it did. `session_held released` and an
epoch that never was held fail nothing."""
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

HARNESS = pathlib.Path(__file__).resolve().parents[1] / "harness"
LINE = "{stamp}.000 Df aegis-ne-provider[10:20] aegis-ne {event}\n"


def provider_log(*events):
    """`events` one second apart; the first is at local epoch 1_800_000_000."""
    return "".join(LINE.format(stamp=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(1_800_000_000 + i)), event=e)
                   for i, e in enumerate(events))


class SessionHeldHarnessTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="aegis-session-held-")
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)

    def settle(self, *events):
        log = self.root / "settle.log"
        log.write_text(provider_log(*events))
        ms = str(1_800_000_000_000)
        run = subprocess.run([sys.executable, "-I", str(HARNESS / "settle_judge.py"), str(log), ms, ms, "1000"],
                             capture_output=True, text=True, timeout=30, check=True)
        return dict(pair.split("=", 1) for pair in run.stdout.split())

    def test_the_settle_judge_fails_on_a_held_epoch(self):
        tail = ["reack_valid_ms ms:2000"] * 4
        held = self.settle("path_change name:en0", "session_held leak_guard_filter_stopped", *tail)
        self.assertEqual((held["settled"], held["failed"], held["failed_after"]),
                         ("0", "leak_guard_filter_stopped", "1.000"))
        for other in ("session_held released", "reack_valid_ms ms:1"):
            got = self.settle("path_change name:en0", other, *tail)
            self.assertEqual((got["settled"], got["failed"]), ("1", "none"), other)

    def test_the_endurance_review_fails_on_a_held_epoch(self):
        spec = importlib.util.spec_from_file_location("endurance_review", HARNESS / "endurance_review.py")
        review = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(review)
        log = self.root / "provider.log"
        for events, verdict, said in (
                (["session_held session_identity_refused"], "fail", "session_failed=session_identity_refused:1"),
                (["session_held released"], "info", "session_failed=0"),
                (["session_failed identity_tampered"], "fail", "session_failed=identity_tampered:1")):
            log.write_text(provider_log(*events))
            got, detail = review.rebuilds_row([], str(log), ["capture_lease_expired"], "ok")
            self.assertEqual(got, verdict, detail)
            self.assertIn(said, detail)

    def test_a_cycle_counts_a_held_epoch_as_failed(self):
        (self.root / "endurance-log.cycle").write_text(provider_log(
            "session_lost session_identity_refused", "session_held session_identity_refused", "session_held released"))
        script = f". '{HARNESS / 'endurance-load.sh'}'\nOUT='{self.root}' EL_PENDING=0\nel_log_count\n"
        run = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(run.stdout.split()[:4], ["1", "session_identity_refused:1", "0", "1"], run.stderr)


if __name__ == "__main__":
    unittest.main()
