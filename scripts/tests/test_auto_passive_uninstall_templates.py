"""Template units in typed removal: systemd cannot `show` a template name.

r23 (Ubuntu 24.04, systemd 255): a never-activated passive DEB could not be
removed. `systemctl show aegis-auto-terminal-a@.service` exits 1 ("neither a
valid invocation ID nor unit name") whether or not the file exists, so every
passive removal, the final package-purge proof and the fresh-passive abort
barrier refused. The fake below reproduces that PID 1 behaviour; the
template proof must still refuse foreign fragments, enabled/masked files,
lingering lookups and live instances.
"""

import contextlib
import importlib.util
import io
from pathlib import Path, PurePosixPath
import re
import subprocess
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "scripts/lib/aegis_installer_auto_v2.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


coordinator = load("template_uninstall_coordinator_test", SOURCE)
TEMPLATES = ("aegis-auto-terminal-a@.service", "aegis-auto-terminal-b@.service")
INSTANCE = "aegis-auto-terminal-a@" + "c" * 64 + ".service"
DISABLED = {"aegis-auto-guardian.service", "aegis-auto-witness-topology.service",
            "aegis-auto-config.service", "aegis-auto-terminal-observer.service",
            "aegis-foreign-policy-monitor.service", "aegis-auto-clean-shutdown.service",
            "aegis-device-dhcp-refresh.timer"}
TRIGGERS = {"aegis-auto-trace-rollback.timer": "aegis-auto-trace-rollback.service",
            "aegis-device-dhcp-refresh.timer": "aegis-device-dhcp-refresh.service"}


class FakePath(PurePosixPath):
    """Literal paths; only names in `present` exist (never a symlink)."""
    present = set()

    def exists(self):
        return str(self) in self.present

    def is_symlink(self):
        return False


class FakeSystemd:
    def __init__(self, *, removed=False):
        self.removed = removed
        self.units = set() if removed else {
            *(name for name in coordinator.FRESH_CLIENT_UNITS if name not in TEMPLATES),
            "aegis-client.service"}
        self.templates = set() if removed else set(TEMPLATES)
        self.unit_file_state = {name: "static" for name in TEMPLATES}
        self.fragment_header = {}
        self.dropins = {}
        self.instances = {}
        self.list_files_stderr = b""
        FakePath.present = {"/etc/systemd/system/" + name for name in self.templates}

    def fragment(self, unit):
        return ("[Unit]\nDescription=fixture %s\n" % unit).encode()

    def facts(self, unit):
        rows = {"Id": unit, "LoadState": "not-found", "ActiveState": "inactive",
                "SubState": "dead", "NeedDaemonReload": "no", "UnitFileState": "",
                "FragmentPath": "", "DropInPaths": "", "Triggers": "", "TriggeredBy": "",
                "WantedBy": "", "RequiredBy": "", "BoundBy": "", "UpheldBy": "",
                "MainPID": "0", "ControlPID": "0", "ControlGroup": "",
                "InvocationID": "", "NFileDescriptorStore": "0"}
        if unit in self.instances:
            rows.update(LoadState="loaded", FragmentPath="/etc/systemd/system/" +
                        re.sub(r"@[0-9a-f]+\.", "@.", unit))
            rows.update(self.instances[unit])
        elif unit in self.units:
            rows.update(LoadState="loaded", FragmentPath=(
                "/usr/lib/systemd/system/" if unit == "aegis-client.service"
                else "/etc/systemd/system/") + unit,
                UnitFileState="disabled" if unit in DISABLED | {"aegis-client.service"}
                else "static", Triggers=TRIGGERS.get(unit, ""))
        return rows

    def call_output(self, argv, maximum=8192, timeout=10.0, **_kwargs):
        assert argv[0] == "/usr/bin/systemctl", argv
        verb = argv[1]
        if verb == "show":
            unit = argv[2]
            if unit.endswith("@.service"):
                # systemd 255: "Unit name ... is neither a valid invocation ID
                # nor unit name." on stderr, exit 1 -> call_output refuses.
                raise coordinator.Refused()
            fields = [argv[index + 1] for index, word in enumerate(argv) if word == "-p"]
            facts = self.facts(unit)
            return "".join("%s=%s\n" % (field, facts[field]) for field in fields).encode()
        if verb == "cat":
            unit = argv[-1]
            if unit not in self.templates:
                raise coordinator.Refused()
            header = self.fragment_header.get(unit, "/etc/systemd/system/" + unit)
            return (b"# " + header.encode() + b"\n" + self.fragment(unit) +
                    self.dropins.get(unit, b""))
        if verb == "list-units":
            patterns = [word for word in argv[2:] if not word.startswith("-")]
            rows = []
            for name, overrides in sorted(self.instances.items()):
                if any(re.fullmatch(pattern.replace(".", r"\.").replace("*", ".*"), name)
                       for pattern in patterns):
                    rows.append("%s loaded %s %s fixture\n" % (
                        name, overrides.get("ActiveState", "inactive"),
                        overrides.get("SubState", "dead")))
            return "".join(rows).encode()
        if verb == "list-jobs":
            return b""
        raise AssertionError(argv)

    def run(self, argv, **_kwargs):
        assert argv[:2] == ["/usr/bin/systemctl", "list-unit-files"], argv
        unit = argv[-1]
        if unit in self.templates:
            return subprocess.CompletedProcess(
                argv, 0, ("%s %s -\n" % (unit, self.unit_file_state[unit])).encode(),
                self.list_files_stderr)
        return subprocess.CompletedProcess(argv, 1, b"", self.list_files_stderr)

    def read(self, path, maximum, modes=None):
        name = str(path)
        assert name in FakePath.present, name
        return self.fragment(name.rsplit("/", 1)[1])

    @contextlib.contextmanager
    def active(self):
        with mock.patch.object(coordinator, "call_output", side_effect=self.call_output), \
             mock.patch.object(coordinator.subprocess, "run", side_effect=self.run), \
             mock.patch.object(coordinator, "bounded_root_bytes", side_effect=self.read), \
             mock.patch.object(coordinator, "Path", FakePath), \
             mock.patch.object(coordinator, "_uninstall_dpkg_status", return_value=(
                 subprocess.CompletedProcess(
                     [], 1, b"", b"dpkg-query: no packages found matching frivane-client\n"))):
            yield self


class TemplateUnitRemoval(unittest.TestCase):
    def test_never_activated_passive_package_actors_are_admitted(self):
        # The exact r23 refusal: _passive_removal_actors -> show template.
        with FakeSystemd().active():
            coordinator._passive_removal_actors()

    def test_removed_passive_package_and_final_purge_proof_are_admitted(self):
        with FakeSystemd(removed=True).active():
            coordinator._passive_removal_actors(removed=True)
            self.assertEqual(coordinator._uninstall_package_purge_proof(),
                             __import__("hashlib").sha256(
                                 b"aegis-client-package-purged-v1").hexdigest())

    def test_quiescent_instance_is_admitted_but_live_instance_refuses(self):
        fake = FakeSystemd()
        fake.instances[INSTANCE] = {}
        with fake.active():
            coordinator._passive_removal_actors()
        for change in ({"ActiveState": "active", "SubState": "exited"},
                       {"MainPID": "42"}, {"ControlGroup": "/system.slice/x"}):
            fake = FakeSystemd()
            fake.instances[INSTANCE] = change
            with self.subTest(change=change), fake.active(), \
                 self.assertRaises(coordinator.Refused):
                coordinator._passive_removal_actors()
        fake = FakeSystemd(removed=True)
        fake.instances[INSTANCE] = {"ActiveState": "active", "SubState": "exited"}
        with fake.active(), self.assertRaises(coordinator.Refused):
            coordinator._uninstall_package_purge_proof()

    def test_template_lookup_refuses_foreign_or_changed_state(self):
        cases = {
            "foreign first fragment": lambda fake: fake.fragment_header.update(
                {TEMPLATES[0]: "/run/systemd/system/" + TEMPLATES[0]}),
            "enabled": lambda fake: fake.unit_file_state.update({TEMPLATES[1]: "enabled"}),
            "masked": lambda fake: fake.unit_file_state.update({TEMPLATES[0]: "masked"}),
            "absent from PID 1": lambda fake: fake.templates.discard(TEMPLATES[1]),
            "lookup stderr": lambda fake: setattr(fake, "list_files_stderr", b"Failed\n"),
        }
        for label, change in cases.items():
            fake = FakeSystemd()
            change(fake)
            with self.subTest(case=label), fake.active(), \
                 self.assertRaises(coordinator.Refused):
                coordinator._passive_removal_actors()

    def test_removed_template_must_be_gone_from_every_lookup_path(self):
        fake = FakeSystemd(removed=True)
        fake.templates.add(TEMPLATES[0])  # e.g. a copy under /run/systemd/system
        with fake.active(), self.assertRaises(coordinator.Refused):
            coordinator._passive_removal_actors(removed=True)
        fake = FakeSystemd(removed=True)
        FakePath.present.add("/etc/systemd/system/" + TEMPLATES[1])
        with fake.active(), self.assertRaises(coordinator.Refused):
            coordinator._uninstall_package_purge_proof()

    def test_drop_in_is_tolerated_like_fragment_path_but_not_by_abort_barrier(self):
        dropin = b"\n# /run/systemd/system/%s.d/x.conf\n[Unit]\n" % TEMPLATES[0].encode()
        fake = FakeSystemd()
        fake.dropins[TEMPLATES[0]] = dropin
        with fake.active():
            self.assertEqual(coordinator._template_unit_state(TEMPLATES[0], removed=False),
                             "loaded")
            with self.assertRaises(coordinator.Refused):
                coordinator._template_unit_state(TEMPLATES[0], removed=False, exact=True)

    def test_unit_state_helpers_never_pass_a_template_to_systemctl_show(self):
        with FakeSystemd().active() as fake, \
             mock.patch.object(coordinator, "call_output", side_effect=fake.call_output) as live:
            for helper in (coordinator._uninstall_unit_stopped,
                           coordinator._abort_unit_quiescent):
                with self.subTest(helper=helper.__name__), self.assertRaises(coordinator.Refused):
                    helper(TEMPLATES[0])
            live.assert_not_called()

    def abort_barrier(self, fake):
        real = coordinator._abort_unit_quiescent

        def quiescent(unit, **kwargs):
            # Non-template units keep their existing, separately tested facts.
            return real(unit, **kwargs) if unit.endswith("@.service") else {}
        with fake.active(), \
             mock.patch.object(coordinator, "_abort_unit_quiescent", side_effect=quiescent), \
             mock.patch.object(coordinator, "_abort_actor_states", return_value="actors"):
            return coordinator._abort_unit_barrier(allow_active=False)

    def test_fresh_passive_abort_barrier_admits_exact_templates(self):
        self.assertEqual(self.abort_barrier(FakeSystemd()), "actors")
        self.assertEqual(self.abort_barrier(FakeSystemd(removed=True)), "actors")
        fake = FakeSystemd()
        fake.dropins[TEMPLATES[1]] = b"\n# /etc/systemd/system/%s.d/x.conf\n" % TEMPLATES[1].encode()
        with self.assertRaises(coordinator.Refused):
            self.abort_barrier(fake)
        fake = FakeSystemd()
        fake.instances[INSTANCE] = {"ActiveState": "active", "SubState": "exited"}
        with self.assertRaises(coordinator.Refused):
            self.abort_barrier(fake)

    def test_uninstall_refusal_names_the_real_phase_and_source_line(self):
        fake = FakeSystemd()
        fake.fragment_header[TEMPLATES[0]] = "/run/systemd/system/" + TEMPLATES[0]
        stdout, stderr = io.StringIO(), io.StringIO()
        # The B-14 gateway preflight has its own labelled phase (below); this
        # case targets the passive actor proof that follows it.
        with fake.active(), \
             mock.patch.object(coordinator, "_uninstall_preflight"), \
             mock.patch.object(coordinator, "_uninstall_gateway_preflight"), \
             mock.patch.object(coordinator, "uninstall_all",
                               side_effect=lambda: coordinator._passive_removal_actors()), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(coordinator.main(["uninstall"]), 1)
        self.assertEqual(stdout.getvalue(), '{"status":"refused"}\n')
        match = re.fullmatch(r"AUTO_V2_HELPER_REFUSED operation=uninstall "
                             r"phase=passive_actors class=refused line=([0-9]+)\n",
                             stderr.getvalue())
        self.assertIsNotNone(match, stderr.getvalue())
        lines = SOURCE.read_text().splitlines()
        self.assertGreater(int(match[1]), 10000)
        self.assertIn("need(shown == expected", lines[int(match[1]) - 1])

    def test_gateway_preflight_refusal_names_its_own_phase(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(coordinator, "_uninstall_gateway_preflight",
                                side_effect=coordinator.Refused()), \
             mock.patch.object(coordinator, "_uninstall_preflight"), \
             mock.patch.object(coordinator, "uninstall_all") as everything, \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(coordinator.main(["uninstall"]), 1)
        everything.assert_not_called()
        self.assertEqual(stdout.getvalue(), '{"status":"refused"}\n')
        self.assertRegex(stderr.getvalue(),
                         r"^AUTO_V2_HELPER_REFUSED operation=uninstall "
                         r"phase=uninstall_gateway class=refused line=[0-9]+\n$")


if __name__ == "__main__":
    unittest.main()
