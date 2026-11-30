#!/usr/bin/env python3
"""Inert source controls for opt-out PID1 ownership and fixed arguments."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SOURCE = Path(__file__).parent / "lib/aegis_gateway_control.py"
spec = importlib.util.spec_from_file_location("b14_optout_admission", SOURCE)
gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway)


def shown(**values):
    return "".join(f"{key}={value}\n" for key, value in values.items())


class OptoutActorAdmission(unittest.TestCase):
    def setUp(self):
        self.source = b"source-owned-unit"
        self.cfg = {"source_hashes": {str(gateway.BROKER_UNIT):
                    __import__("hashlib").sha256(self.source).hexdigest()}}
        self.inactive = dict(LoadState="loaded", ActiveState="inactive",
                             SubState="dead", MainPID="0", ControlPID="0",
                             ControlGroup="", FragmentPath=str(gateway.BROKER_UNIT),
                             DropInPaths="", NeedDaemonReload="no",
                             UnitFileState="enabled", Job="0", InvocationID="")

    def actor(self, values):
        with mock.patch.object(gateway, "run", return_value=shown(**values)), \
             mock.patch.object(gateway, "read_root_file", return_value=self.source), \
             mock.patch.object(gateway.time, "sleep"):
            return gateway.optout_actor_projection(
                "aegis-auto-gateway-sockets.service", self.cfg)

    def test_inactive_loaded_source_is_admitted_without_pid(self):
        self.assertEqual(self.actor(self.inactive)["ActiveState"], "inactive")

    def test_foreign_fragment_or_dropin_or_stale_reload_refuses(self):
        for changes in ({"FragmentPath": "/etc/systemd/system/foreign.service"},
                        {"DropInPaths": "/etc/systemd/system/foreign.conf"},
                        {"NeedDaemonReload": "yes"}):
            with self.subTest(changes=changes), self.assertRaises(gateway.Refused):
                self.actor(dict(self.inactive, **changes))

    def test_active_actor_requires_exact_pid1_cgroup(self):
        active = dict(self.inactive, ActiveState="active", SubState="running",
                      MainPID="123", ControlGroup="/foreign.slice/sockets.service",
                      InvocationID="a" * 32)
        with self.assertRaises(gateway.Refused):
            self.actor(active)

    def test_crashed_or_restart_pending_actor_without_process_is_admitted(self):
        # KVM r1: a crash-looping data client (failed / auto-restart, no
        # process) made the authorized opt-out refuse and kept the gateway
        # tables. A process-less actor is retirable; any process refuses.
        events = {"text": "populated 0\nfrozen 0\n", "unified": True}
        original_read, original_is_file = Path.read_text, Path.is_file
        def read_text(path, *args, **kwargs):
            if str(path).endswith("/cgroup.events"):
                return events["text"]
            return original_read(path, *args, **kwargs)
        def is_file(path):
            if str(path) == "/sys/fs/cgroup/cgroup.controllers":
                return events["unified"]
            return original_is_file(path)
        for active, sub in (("failed", "failed"), ("activating", "auto-restart"),
                            ("activating", "auto-restart-queued")):
            row = dict(self.inactive, ActiveState=active, SubState=sub)
            with self.subTest(state=active), \
                 mock.patch.object(gateway.Path, "read_text", read_text), \
                 mock.patch.object(gateway.Path, "is_file", is_file):
                events.update(text="populated 0\nfrozen 0\n", unified=True)
                self.assertEqual(self.actor(row)["ActiveState"], active)
                for changes in ({"MainPID": "4242"}, {"ControlPID": "4243"}):
                    with self.assertRaises(gateway.Refused):
                        self.actor(dict(row, **changes))
                # A descendant process anywhere in the subtree keeps it populated.
                events["text"] = "populated 1\nfrozen 0\n"
                with self.assertRaises(gateway.Refused):
                    self.actor(row)
                events.update(text="populated 0\n", unified=False)
                with self.assertRaises(gateway.Refused):
                    self.actor(row)
        with self.assertRaises(gateway.Refused):
            self.actor(dict(self.inactive, ActiveState="deactivating", SubState="stop-sigterm"))

    def test_settle_stops_and_resets_a_crashed_actor_before_disable(self):
        states = {
            "aegis-auto-gateway-sockets.service": ["failed", "enabled"],
            "aegis-auto-gateway-authority.service": ["inactive", "disabled"],
        }
        commands = []
        def projection(name, _admitted):
            return {"ActiveState": states[name][0], "UnitFileState": states[name][1]}
        def run(*args, **_kwargs):
            commands.append(args)
            if args[1] == "reset-failed":
                states[args[2]][0] = "inactive"
            elif args[1] == "disable":
                states[args[2]][1] = "disabled"
        with mock.patch.object(gateway, "optout_pid1_self"), \
             mock.patch.object(gateway, "optout_client_stop_preflight", return_value=False), \
             mock.patch.object(gateway, "optout_actor_projection", side_effect=projection), \
             mock.patch.object(gateway, "run", side_effect=run):
            gateway.settle_optout_actors(gateway.STATE, {}, False)
        self.assertEqual(commands, [
            ("systemctl", "stop", "aegis-auto-gateway-sockets.service"),
            ("systemctl", "reset-failed", "aegis-auto-gateway-sockets.service"),
            ("systemctl", "disable", "aegis-auto-gateway-sockets.service")])

    def test_an_actor_that_fails_while_being_stopped_is_reset_not_refused(self):
        # KVM r2k A08 upgrade-close: opt-out took the lock, the authority
        # closed the lease, and the data client exited 1 (EOF) while opt-out's
        # `systemctl stop` ran, so it ended "failed": "opt-out client stop did
        # not settle" and the gateway stayed closed with a failed client.
        states = {"aegis-client.service": ["active", "disabled"],
                  "aegis-auto-gateway-sockets.service": ["active", "enabled"],
                  "aegis-auto-gateway-authority.service": ["active", "enabled"]}
        commands = []
        def projection(name, _admitted):
            return {"ActiveState": states[name][0], "UnitFileState": states[name][1]}
        def run(*args, **_kwargs):
            commands.append(args)
            if args[1] == "stop":
                states[args[2]][0] = "failed"
            elif args[1] == "reset-failed":
                states[args[2]][0] = "inactive"
            elif args[1] == "disable":
                states[args[2]][1] = "disabled"
        with mock.patch.object(gateway, "optout_pid1_self"), \
             mock.patch.object(gateway, "optout_client_stop_preflight", return_value=True), \
             mock.patch.object(gateway, "optout_actor_projection", side_effect=projection), \
             mock.patch.object(gateway, "run", side_effect=run):
            gateway.settle_optout_actors(gateway.STATE, {}, True)
        self.assertEqual(commands[:2], [("systemctl", "stop", "aegis-client.service"),
                                        ("systemctl", "reset-failed", "aegis-client.service")])
        self.assertTrue(all(state[0] == "inactive" for state in states.values()))
        self.assertIn(("systemctl", "reset-failed", "aegis-auto-gateway-authority.service"),
                      commands)

    def test_active_actor_that_exits_mid_projection_is_re_projected(self):
        # KVM r2: a crash-looping client's MainPID vanished between PID1's
        # answer and /proc/<pid>/cgroup, and opt-out failed outright.
        active = dict(self.inactive, ActiveState="active", SubState="running",
                      MainPID="4242", ControlGroup="/aegisgateway.slice/aegis-auto-gateway-sockets.service",
                      InvocationID="a" * 32)
        answers = [shown(**active), shown(**self.inactive)]
        original = Path.read_text
        def read_text(path, *args, **kwargs):
            if str(path) == "/proc/4242/cgroup":
                raise FileNotFoundError(str(path))
            return original(path, *args, **kwargs)
        with mock.patch.object(gateway, "run", side_effect=lambda *a, **k: answers.pop(0)), \
             mock.patch.object(gateway, "read_root_file", return_value=self.source), \
             mock.patch.object(gateway.Path, "read_text", read_text), \
             mock.patch.object(gateway.time, "sleep"):
            row = gateway.optout_actor_projection("aegis-auto-gateway-sockets.service", self.cfg)
        self.assertEqual(row["ActiveState"], "inactive")
        with mock.patch.object(gateway, "run", return_value=shown(**active)), \
             mock.patch.object(gateway, "read_root_file", return_value=self.source), \
             mock.patch.object(gateway.Path, "read_text", read_text), \
             mock.patch.object(gateway.time, "sleep"), \
             self.assertRaises(gateway.Refused):
            gateway.optout_actor_projection("aegis-auto-gateway-sockets.service", self.cfg)

    def test_actor_in_stop_post_or_with_a_transient_job_is_re_projected(self):
        # KVM r2f A09: opt-out with a live lease took the transaction lock; the
        # authority's next proof got EAGAIN, closed the lease and exited, and
        # 40 ms later opt-out projected it in (deactivating, stop-post) with
        # its ExecStopPost close running. That refused outright ("transient or
        # failed") and the gateway stayed applied. A changing actor is
        # re-projected until it settles; an exact settled state is admitted.
        stopping = dict(self.inactive, ActiveState="deactivating", SubState="stop-post",
                        MainPID="0", ControlPID="4343",
                        ControlGroup="/aegisgateway.slice/aegis-auto-gateway-sockets.service",
                        InvocationID="a" * 32)
        restarting = dict(self.inactive, ActiveState="activating", SubState="start-pre",
                          MainPID="0", ControlPID="4444", InvocationID="b" * 32)
        queued = dict(self.inactive, Job="77")
        for transient in (stopping, restarting, queued):
            answers = [shown(**transient), shown(**transient), shown(**self.inactive)]
            with self.subTest(state=(transient["ActiveState"], transient["SubState"],
                                     transient["Job"])), \
                 mock.patch.object(gateway, "run", side_effect=lambda *a, **k: answers.pop(0)), \
                 mock.patch.object(gateway, "read_root_file", return_value=self.source), \
                 mock.patch.object(gateway.time, "sleep"):
                row = gateway.optout_actor_projection(
                    "aegis-auto-gateway-sockets.service", self.cfg)
                self.assertEqual(row["ActiveState"], "inactive")

    def test_actor_that_never_settles_still_refuses_within_its_bound(self):
        stopping = dict(self.inactive, ActiveState="deactivating", SubState="stop-sigterm",
                        MainPID="4242", ControlPID="0", InvocationID="a" * 32)
        sleeps = []
        with mock.patch.object(gateway, "run", return_value=shown(**stopping)), \
             mock.patch.object(gateway, "read_root_file", return_value=self.source), \
             mock.patch.object(gateway.time, "sleep", side_effect=sleeps.append), \
             self.assertRaises(gateway.Refused):
            gateway.optout_actor_projection("aegis-auto-gateway-sockets.service", self.cfg)
        self.assertLessEqual(sum(sleeps), 10.0)
        self.assertGreaterEqual(sum(sleeps), 5.0)
        # A persistent queued job is a transition that never settles.
        with mock.patch.object(gateway, "run", return_value=shown(**dict(self.inactive, Job="42"))), \
             mock.patch.object(gateway, "read_root_file", return_value=self.source), \
             mock.patch.object(gateway.time, "sleep"), \
             self.assertRaisesRegex(gateway.Refused, "changing state"):
            gateway.optout_actor_projection("aegis-auto-gateway-sockets.service", self.cfg)
        # A foreign source is never waited for: it refuses on the first read.
        with mock.patch.object(gateway, "run", return_value=shown(
                **dict(stopping, FragmentPath="/etc/systemd/system/foreign.service"))), \
             mock.patch.object(gateway, "read_root_file", return_value=self.source), \
             mock.patch.object(gateway.time, "sleep", side_effect=AssertionError("waited")), \
             self.assertRaisesRegex(gateway.Refused, "differs from signed source"):
            gateway.optout_actor_projection("aegis-auto-gateway-sockets.service", self.cfg)

    def test_admission_re_reads_a_changing_actor_with_the_lock_released(self):
        # Review of fb5a4c4f: the authority's ExecStopPost close needs the
        # transaction lock, so opt-out must not wait for it while holding it.
        held, events, calls = [False], [], []

        @__import__("contextlib").contextmanager
        def transaction(_state):
            held[0] = True
            events.append("lock")
            try:
                yield
            finally:
                held[0] = False
                events.append("unlock")

        def projection(name, _cfg, *, attempts):
            calls.append((name, attempts, held[0]))
            if name.endswith("authority.service") and len(calls) < 6:
                raise gateway.ActorTransition("opt-out actor is changing state")
            return {"ActiveState": "inactive"}

        def sleep(_seconds):
            self.assertFalse(held[0], "slept while holding the transaction lock")
            events.append("sleep")
        with mock.patch.object(gateway, "authority_transaction", transaction), \
             mock.patch.object(gateway, "optout_client_stop_preflight", return_value=True), \
             mock.patch.object(gateway, "read_root_file", return_value=b"{}"), \
             mock.patch.object(gateway, "optout_actor_projection", side_effect=projection), \
             mock.patch.object(gateway, "optout_actor_intent", return_value={"sealed": 1}), \
             mock.patch.object(gateway.time, "sleep", side_effect=sleep):
            self.assertEqual(gateway.admit_optout_actors(gateway.STATE), (True, {"sealed": 1}))
        self.assertEqual(events, ["lock", "unlock", "sleep", "lock", "unlock"])
        self.assertTrue(all(attempts == 1 and locked for _name, attempts, locked in calls))
        with mock.patch.object(gateway, "authority_transaction", transaction), \
             mock.patch.object(gateway, "optout_client_stop_preflight", return_value=True), \
             mock.patch.object(gateway, "read_root_file", return_value=b"{}"), \
             mock.patch.object(gateway, "optout_actor_projection",
                               side_effect=gateway.ActorTransition("changing")), \
             mock.patch.object(gateway, "optout_actor_intent",
                               side_effect=AssertionError("intent sealed")), \
             mock.patch.object(gateway.time, "sleep"), \
             self.assertRaises(gateway.ActorTransition):
            gateway.admit_optout_actors(gateway.STATE)

    def test_admission_waits_out_a_transaction_held_by_the_authority_close(self):
        # KVM r2i A09: with the lock released between reads, the authority's
        # ExecStopPost close took the transaction; opt-out's next entry refused
        # "prior gateway transaction process remains live" and did not retry.
        entries = []

        @__import__("contextlib").contextmanager
        def transaction(_state):
            entries.append("enter")
            if len(entries) < 3:
                raise gateway.TransactionBusy("prior gateway transaction process remains live")
            yield
        with mock.patch.object(gateway, "authority_transaction", transaction), \
             mock.patch.object(gateway, "optout_client_stop_preflight", return_value=False), \
             mock.patch.object(gateway, "read_root_file", return_value=b"{}"), \
             mock.patch.object(gateway, "optout_actor_projection",
                               return_value={"ActiveState": "inactive"}), \
             mock.patch.object(gateway, "optout_actor_intent", return_value={"sealed": 2}), \
             mock.patch.object(gateway.time, "sleep"):
            self.assertEqual(gateway.admit_optout_actors(gateway.STATE), (False, {"sealed": 2}))
        self.assertEqual(len(entries), 3)
        self.assertTrue(issubclass(gateway.TransactionBusy, gateway.Refused))

    def test_a_live_prior_transaction_is_reported_as_busy(self):
        import json as _json
        with tempfile.TemporaryDirectory() as raw:
            journal = Path(raw) / "gateway-b14.transaction.json"
            journal.write_text(_json.dumps({"schema": "aegis_b14_transaction_v1",
                                            "boot_id": "this-boot", "pid": 4242, "start": 7}))
            original = Path.read_text
            def read_text(path, *args, **kwargs):
                if str(path) == "/proc/sys/kernel/random/boot_id":
                    return "this-boot\n"
                if str(path) == "/proc/4242/stat":
                    return "4242 (python3) S " + " ".join(["0"] * 18) + " 7 0\n"
                return original(path, *args, **kwargs)
            with mock.patch.object(gateway, "read_root_file",
                                   side_effect=lambda path, _limit: path.read_bytes()), \
                 mock.patch.object(gateway.Path, "read_text", read_text), \
                 self.assertRaises(gateway.TransactionBusy):
                gateway.retire_stale_transaction(journal)
            self.assertTrue(journal.exists())

    def test_boot_unit_retirement_waits_out_a_pulled_in_run(self):
        # A restarting authority pulls boot-recover in through Requires=; an
        # owned run or queued start is waited out, an active unit refuses.
        import hashlib
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            recover, fence = root / "recover.service", root / "fence.service"
            recover.write_bytes(b"recover")
            fence.write_bytes(b"fence")
            admitted = {"source_hashes": {str(recover): hashlib.sha256(b"recover").hexdigest(),
                                          str(fence): hashlib.sha256(b"fence").hexdigest()}}
            def row(unit, **changes):
                return shown(**dict(dict(LoadState="loaded", ActiveState="inactive",
                                         FragmentPath=str(unit), UnitFileState="disabled",
                                         NeedDaemonReload="no", Job=""), **changes))
            base = dict(BOOT_RECOVER_UNIT=recover, BOOT_FENCE_UNIT=fence,
                        BOOT_RECOVER_LINK=root / "links/recover.service",
                        BOOT_FENCE_LINK=root / "links/fence.service")
            answers = [row(recover, ActiveState="activating", Job="91"),
                       row(recover, ActiveState="deactivating"),
                       row(recover), row(recover), row(fence), row(fence)]
            with mock.patch.multiple(gateway, **base), \
                 mock.patch.object(gateway, "read_root_file",
                                   side_effect=lambda path, _limit: Path(path).read_bytes()), \
                 mock.patch.object(gateway, "run", side_effect=lambda *a, **k: answers.pop(0)), \
                 mock.patch.object(gateway.time, "sleep"):
                gateway.retire_boot_unit_links(admitted)
            self.assertEqual(answers, [])
            for changes in ({"ActiveState": "active"}, {"ActiveState": "activating"}):
                with self.subTest(changes=changes), mock.patch.multiple(gateway, **base), \
                     mock.patch.object(gateway, "read_root_file",
                                       side_effect=lambda path, _limit: Path(path).read_bytes()), \
                     mock.patch.object(gateway, "run", return_value=row(recover, **changes)), \
                     mock.patch.object(gateway.time, "sleep"), \
                     self.assertRaisesRegex(gateway.Refused, "not an inactive owned actor"):
                    gateway.retire_boot_unit_links(admitted)

    def test_optout_alternate_state_refuses_before_pid1_or_mutation(self):
        with mock.patch.object(sys, "argv", ["gateway", "opt-out", "--state",
                                             "/private/tmp/foreign-state.json"]), \
             mock.patch.object(gateway.os, "geteuid", return_value=0), \
             mock.patch.object(gateway, "run") as run, \
             mock.patch.object(gateway, "optout_pid1_self") as own:
            with self.assertRaises(gateway.Refused):
                gateway.main()
            run.assert_not_called()
            own.assert_not_called()

    def test_invocation_text_alone_never_proves_pid1(self):
        with mock.patch.dict(gateway.os.environ, {"INVOCATION_ID": "a" * 32}), \
             mock.patch.object(gateway, "run", return_value=shown(
                 ActiveState="activating", MainPID=str(gateway.os.getpid()), ControlPID="0",
                 ControlGroup="/foreign.slice/optout.service",
                 FragmentPath=str(gateway.OPTOUT_UNIT), InvocationID="a" * 32,
                 DropInPaths="", NeedDaemonReload="no")), \
             self.assertRaises(gateway.Refused):
            gateway.optout_pid1_self()

    def test_pre_stop_intent_is_durable_and_replay_requires_exact_source(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp) / "gateway-b14.json"
            intent = state.with_suffix(".optout-actors.json")
            cfg = {"config_path": str(state.parent / "gateway.json"),
                   "client_config": str(state.parent / "client.toml"),
                   "source_hashes": {"source": "a" * 64}}
            original = Path.read_text
            def read_text(path, *args, **kwargs):
                if str(path) == "/proc/sys/kernel/random/boot_id":
                    return "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n"
                return original(path, *args, **kwargs)
            with mock.patch.object(gateway, "STATE", state), \
                 mock.patch.object(gateway, "OPTOUT_ACTORS", intent), \
                 mock.patch.object(gateway.Path, "read_text", read_text), \
                 mock.patch.object(gateway, "safe_baseline_client", return_value={"safe": True}), \
                 mock.patch.object(gateway, "read_root_file", side_effect=lambda path, _limit: path.read_bytes()):
                first = gateway.optout_actor_intent(state, cfg)
                self.assertEqual(first, gateway.optout_actor_intent(state, cfg))
                self.assertEqual(__import__("json").loads(intent.read_text()), first)
                with self.assertRaises(gateway.Refused):
                    gateway.optout_actor_intent(state, dict(cfg, source_hashes={"source": "b" * 64}))

    def test_partial_actor_cut_replays_only_remaining_owned_transition(self):
        states = {
            "aegis-auto-gateway-sockets.service": ["inactive", "disabled"],
            "aegis-auto-gateway-authority.service": ["active", "enabled"],
        }
        commands = []
        def projection(name, _admitted):
            return {"ActiveState": states[name][0], "UnitFileState": states[name][1]}
        def run(*args, **_kwargs):
            commands.append(args)
            if args[1] == "stop":
                states[args[2]][0] = "inactive"
            elif args[1] == "disable":
                states[args[2]][1] = "disabled"
        with mock.patch.object(gateway, "optout_pid1_self"), \
             mock.patch.object(gateway, "optout_client_stop_preflight", return_value=False), \
             mock.patch.object(gateway, "optout_actor_projection", side_effect=projection), \
             mock.patch.object(gateway, "run", side_effect=run):
            gateway.settle_optout_actors(gateway.STATE, {}, False)
        self.assertEqual(commands, [
            ("systemctl", "stop", "aegis-auto-gateway-authority.service"),
            ("systemctl", "disable", "aegis-auto-gateway-authority.service")])

    def test_foreign_actor_refuses_before_any_stop_or_disable(self):
        def projection(name, _admitted):
            if name == "aegis-auto-gateway-sockets.service":
                raise gateway.Refused("foreign PID1 actor")
            return {"ActiveState": "inactive", "UnitFileState": "disabled"}
        with mock.patch.object(gateway, "optout_pid1_self"), \
             mock.patch.object(gateway, "optout_client_stop_preflight", return_value=False), \
             mock.patch.object(gateway, "optout_actor_projection", side_effect=projection), \
             mock.patch.object(gateway, "run") as run:
            with self.assertRaises(gateway.Refused):
                gateway.settle_optout_actors(gateway.STATE, {}, False)
            run.assert_not_called()

    def test_client_closing_after_unlink_accepts_only_sealed_pid1_projection(self):
        import hashlib
        import json
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp) / "gateway-b14.json"
            stage = Path(temp) / "gateway-b14.client-stage.json"
            state.write_text(json.dumps({"status": "closing_units", "closing": {
                "phase": "client_41",
                "before": [gateway.CLIENT_DROPIN.name, gateway.CLIENT_CONFIG_DROPIN.name],
                "after": [gateway.CLIENT_DROPIN.name]}}))
            stage.write_text("owned")
            cfg = {"source_hashes": {str(gateway.CLIENT_UNIT):
                   hashlib.sha256(self.source).hexdigest()}}
            row = dict(self.inactive, FragmentPath=str(gateway.CLIENT_UNIT),
                       DropInPaths=str(gateway.CLIENT_DROPIN), NeedDaemonReload="yes")
            with mock.patch.object(gateway, "STATE", state), \
                 mock.patch.object(gateway, "CLIENT_STAGE", stage), \
                 mock.patch.object(gateway, "closing_transition_snapshot", return_value="client_41"), \
                 mock.patch.object(gateway, "run", return_value=shown(**row)), \
                 mock.patch.object(gateway, "read_root_file", side_effect=lambda path, _limit:
                                   state.read_bytes() if path == state else self.source):
                self.assertEqual(gateway.optout_actor_projection(
                    "aegis-client.service", cfg)["NeedDaemonReload"], "yes")
                row["DropInPaths"] = "/etc/systemd/system/foreign.conf"
                with mock.patch.object(gateway, "run", return_value=shown(**row)):
                    with self.assertRaises(gateway.Refused):
                        gateway.optout_actor_projection("aegis-client.service", cfg)

    def test_final_no_table_retry_uses_post_table_proof_without_stage_receipts(self):
        import hashlib
        import json
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp) / "gateway-b14.json"
            state.write_text(json.dumps({"status": "closing_units", "closing": {"phase": "final"}}))
            absent_stage = Path(temp) / "absent-client-stage.json"
            cfg = {"source_hashes": {str(gateway.CLIENT_UNIT):
                   hashlib.sha256(self.source).hexdigest()}}
            row = dict(self.inactive, FragmentPath=str(gateway.CLIENT_UNIT))
            with mock.patch.object(gateway, "STATE", state), \
                 mock.patch.object(gateway, "CLIENT_STAGE", absent_stage), \
                 mock.patch.object(gateway, "table_exists", return_value=False), \
                 mock.patch.object(gateway, "closing_post_table_snapshot") as post, \
                 mock.patch.object(gateway, "closing_transition_snapshot") as transition, \
                 mock.patch.object(gateway, "run", return_value=shown(**row)), \
                 mock.patch.object(gateway, "read_root_file", side_effect=lambda path, _limit:
                                   state.read_bytes() if path == state else self.source):
                gateway.optout_actor_projection("aegis-client.service", cfg)
                post.assert_called_once()
                transition.assert_not_called()


if __name__ == "__main__":
    unittest.main()
