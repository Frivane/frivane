"""The opt-in UDP pool can be packaged without bypassing native VP8 admission."""
import importlib.util
from pathlib import Path
import tempfile
import shlex
import unittest

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "packaging_fixture", HERE / "test_assemble_observe_staging.py")
FIXTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FIXTURE)


class UdpIsolationBuildTests(unittest.TestCase):
    def run_build(self, features=None):
        with tempfile.TemporaryDirectory(prefix="voice-udp-build-") as temp:
            args = ["--stages", "build", "--dry-run"]
            if features is not None:
                args += ["--features", features]
            return FIXTURE.run_script(Path(temp), *args)

    def test_isolation_is_explicit_and_reaches_the_cargo_command(self):
        default = self.run_build()
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertNotIn("udp-flow-isolation", default.stdout)
        commands = [shlex.split(line[2:]) for line in default.stdout.splitlines()
                    if line.startswith("+ ") and "--bin aegis-ne-provider" in line]
        self.assertEqual([c[c.index("--features") + 1] for c in commands],
                         ["apple,udp-quic-datagram"],
                         "the default build is the published one and carries QUIC")
        enabled = self.run_build("apple,udp-flow-isolation")
        self.assertEqual(enabled.returncode, 0, enabled.stderr)
        commands = [shlex.split(line[2:]) for line in enabled.stdout.splitlines()
                    if line.startswith("+ ") and "--bin aegis-ne-provider" in line]
        self.assertEqual(len(commands), 1)
        command = commands[0]
        self.assertEqual(command[command.index("--features") + 1],
                         "apple,udp-flow-isolation")

    def test_datagram_flag_reaches_cargo(self):
        enabled = self.run_build("apple,udp-quic-datagram")
        self.assertEqual(enabled.returncode, 0, enabled.stderr)
        commands = [shlex.split(line[2:]) for line in enabled.stdout.splitlines()
                    if line.startswith("+ ") and "--bin aegis-ne-provider" in line]
        self.assertEqual(len(commands), 1)
        command = commands[0]
        self.assertEqual(command[command.index("--features") + 1],
                         "apple,udp-quic-datagram")

    def test_isolation_does_not_skip_native_vp8_inputs(self):
        for features in ("apple,sfu-media-vp8,udp-flow-isolation",
                         "apple,sfu-media-vp8,enrolled-quic,udp-flow-isolation",
                         "apple,sfu-media-vp8,enrolled-quic,udp-quic-datagram"):
            with self.subTest(features=features):
                refused = self.run_build(features)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("native VP8", refused.stderr)
                self.assertNotIn("unsupported build feature set", refused.stderr)

    def test_unrecognized_features_still_fail(self):
        refused = self.run_build("apple,udp-flow-isolation,other")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("unsupported build feature set", refused.stderr)


if __name__ == "__main__":
    unittest.main()
