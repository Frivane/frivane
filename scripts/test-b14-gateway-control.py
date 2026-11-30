#!/usr/bin/env python3
"""Inert B-14 admission and closed-policy source checks (no host mutation)."""
import importlib.util
from contextlib import ExitStack
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

SOURCE = Path(__file__).parent / "lib/aegis_gateway_control.py"
SPEC = importlib.util.spec_from_file_location("aegis_gateway_control", SOURCE)
gw = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gw)
SIGNED_ADMISSION = gw.admit_signed_gateway


class GatewayAdmission(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.client = self.root / "client.toml"
        self.client.write_text('''[ingress]
primary = "wide"
[ingress.wide]
enabled = true
platform_backend = "linux_tproxy"
rollout_profile = "transparent_privileged"
capture_dns = true
udp_capture_contract = "generic_capture_unstable"
listen = "0.0.0.0:15080"
''')
        self.data = {"schema": 1, "opt_in": True, "ip_families": ["ipv4"],
                     "lan": [{"interface": "lan0", "client_cidrs": ["10.20.30.0/24"]}],
                     "client_config": str(self.client), "listen_port": 15080}
        self.path = self.root / "gateway.json"
        self.source = self.root / "controller.py"
        self.source.write_text("source bytes")
        self.source.with_name("aegis_gateway_policy_verify.py").write_text("verifier bytes")
        self.source.with_name("aegis_gateway_egress.py").write_text("egress bytes")
        self.source.with_name("aegis_gateway_client_sandbox.py").write_text("sandbox bytes")
        self.source.with_name("aegis_gateway_socket_broker.py").write_text("broker bytes")
        self.source.with_name("aegis_gateway_enroll.py").write_text("enrollment bytes")
        shutil.copyfile(SOURCE.with_name("aegis_toml_loader.py"),
                        self.source.with_name("aegis_toml_loader.py"))
        shutil.copytree(SOURCE.with_name("aegis_gateway_tomli"),
                        self.source.with_name("aegis_gateway_tomli"))
        self.sysusers = self.root / 'aegis-gateway.sysusers.conf'
        self.sysusers.write_text('u aegis-gateway -:aegis-gateway - /nonexistent /usr/sbin/nologin\n')
        self.unit = self.root / "authority.service"
        self.unit.write_text("unit bytes")
        self.apply_unit = self.root / "apply.service"
        self.apply_unit.write_text("apply unit bytes")
        self.optout_unit = self.root / "optout.service"
        self.optout_unit.write_text("optout unit bytes")
        self.recover_unit = self.root / "recover.service"
        self.recover_unit.write_text("recover unit bytes")
        self.boot_recover_unit = self.root / "boot-recover.service"
        self.boot_recover_unit.write_text("boot recover unit bytes")
        self.boot_fence_unit = self.root / "boot-fence.service"
        self.boot_fence_unit.write_text("boot fence unit bytes")
        self.broker_unit = self.root / "sockets.service"
        self.broker_unit.write_text("broker unit bytes")
        self.identity_unit = self.root / "identity.service"
        self.identity_unit.write_text("identity unit bytes")
        self.identity_unit.with_suffix('.timer').write_text("identity timer bytes")
        self.client_unit = self.root / "client.service"
        self.client_unit.write_text("client unit bytes")
        self.slice_unit = self.root / "aegisgateway.slice"
        self.slice_unit.write_text("slice unit bytes")
        self.dropin_source = self.root / "aegis-client-gateway-slice.conf"
        self.dropin_source.write_text("client dropin source bytes")
        self.bin = self.root / "aegis-client"
        self.bin.write_text("binary bytes")
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        for name in ("bundle.json", "outer-ca.pem", "inner-ca.pem", "device-ca.pem"):
            (self.bundle / name).write_text("public fixture")
        (self.root / 'ca.pem').write_text('public fixture')
        (self.root / 'inner-ca.pem').write_text('public fixture')
        self.identity = self.root / "identity"
        self.identity.mkdir()
        (self.identity / "bundle-profile.sha256").write_text("a" * 64)
        self.signed = self.root / "signed.json"
        self.signed.write_text(json.dumps({
            "schema": "aegis_b14_signed_gateway_v1",
            "bundle_dir": str(self.bundle), "identity_dir": str(self.identity),
            "device_id": "fixture", "profile_sha256": "a" * 64}))
        for name, value in (("CONTROLLER_SOURCE", self.source),
                            ("AUTHORITY_UNIT", self.unit),
                            ("APPLY_UNIT", self.apply_unit),
                            ("OPTOUT_UNIT", self.optout_unit),
                            ("RECOVER_UNIT", self.recover_unit),
                            ("BOOT_RECOVER_UNIT", self.boot_recover_unit),
                            ("BOOT_FENCE_UNIT", self.boot_fence_unit),
                            ("BROKER_UNIT", self.broker_unit),
                            ("IDENTITY_UNIT", self.identity_unit),
                            ("CLIENT_UNIT", self.client_unit),
                            ("SLICE_UNIT", self.slice_unit),
                            ("CLIENT_DROPIN_SOURCE", self.dropin_source),
                            ("CLIENT_SANDBOX", self.source.with_name("aegis_gateway_client_sandbox.py")),
                            ("SYSUSERS_SOURCE", self.sysusers),
                            ("CLIENT_EXE", self.bin),
                            ("SIGNED_GATEWAY_PATH", self.signed),
                            ("RENDER_SCRATCH", self.root)):
            patch = mock.patch.object(gw, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        trust = mock.patch.object(gw, "read_root_file", side_effect=lambda path, _limit: path.read_bytes())
        trust.start()
        self.addCleanup(trust.stop)
        admission = mock.patch.object(gw, "admit_signed_gateway")
        admission.start()
        self.addCleanup(admission.stop)
        pins = mock.patch.object(gw, "egress_pins", return_value=(("198.51.100.10", 443),))
        pins.start()
        self.addCleanup(pins.stop)

    def load(self):
        self.path.write_text(json.dumps(self.data))
        return gw.config(self.path)

    def test_v2_bridge_scope_binds_declared_cidr_to_one_port_generation(self):
        self.data["schema"] = 2
        self.data["lan"][0]["port_scopes"] = [{
            "port": "approved0", "client_cidrs": ["10.20.30.0/24"],
            "source_macs": ["02:14:00:00:00:02"]}]
        cfg = self.load()
        cfg["generations"] = {"lan0": {"ifindex": 27, "members": {
            "approved0": {"ifindex": 4}, "denied0": {"ifindex": 6}}}}
        cfg["physical_anchors"] = {"lan0": {"kind": "bridge", "members": {
            "approved0": {}, "denied0": {}}}}
        rules = gw.port_guard_admitted_rules(cfg)
        self.assertIn('meta iif 4 ether saddr 02:14:00:00:00:02 ether type arp',
                      rules)
        self.assertIn('meta iif 4 ether saddr 02:14:00:00:00:02 '
                      'ip saddr 10.20.30.0/24', rules)
        self.assertIn('meta ibrname "lan0" counter drop', rules)
        self.assertNotIn('meta iif 6', rules)
        bad = copy.deepcopy(cfg)
        bad["lan"][0]["port_scopes"][0]["port"] = "foreign0"
        with self.assertRaisesRegex(gw.Refused, "approved bridge member"):
            gw.port_guard_admitted_rules(bad)
        for mutation in (lambda row: row["lan"][0]["port_scopes"][0].update(
                             {"client_cidrs": ["10.20.31.0/24"]}),
                         lambda row: row["lan"][0]["port_scopes"][0].update(
                             {"source_macs": ["01:14:00:00:00:02"]}),
                         lambda row: row.update({"schema": 1})):
            changed = copy.deepcopy(self.data)
            mutation(changed)
            self.path.write_text(json.dumps(changed))
            with self.assertRaises(gw.Refused):
                gw.parse_gateway_config(self.path)

    def test_bridge_guard_matches_retained_kernel_json_and_text(self):
        # Exact isolated Alma nft 1.0.9 readbacks from failed r6 guest:
        # the child packet proof succeeded, while host raw nft SHA changed.
        # Only its diagnostic table name is rebound to the production name.
        import aegis_gateway_policy_verify as verifier
        fixture_dir = Path(__file__).parent / "tests/fixtures/b14-gateway"
        raw_text = (fixture_dir / "bridge-port-scope-r6-after.txt").read_text()
        rule_text = raw_text.replace("aegis_b14_port_probe", gw.PORT_TABLE)
        cfg = {"schema": 2, "status": "active", "lan": [{"interface": "b14br",
               "client_cidrs": ["10.253.14.2/32"], "port_scopes": [{
                   "port": "b14port", "client_cidrs": ["10.253.14.2/32"],
                   "source_macs": ["02:14:00:00:00:02"]}]}],
               "physical_anchors": {"b14br": {"kind": "bridge", "members": {
                   "b14port": {}, "b14deny": {}}}},
               "generations": {"b14br": {"members": {
                   "b14port": {"ifindex": 4}, "b14deny": {"ifindex": 6}}}}}
        snapshots = []
        for name in ("before", "denied", "after"):
            raw_json = (fixture_dir / f"bridge-port-scope-r6-{name}.json").read_text()
            nft = json.loads(raw_json.replace("aegis_b14_port_probe", gw.PORT_TABLE))
            snapshots.append(nft)
        digests = [verifier.bridge_guard_snapshot(nft, rule_text.encode(), cfg)
                   for nft in snapshots]
        self.assertEqual(len(set(digests)), 1)
        self.assertRegex(digests[0], r"^[0-9a-f]{64}$")
        changed_count = copy.deepcopy(snapshots[-1])
        changed_count["nftables"][3]["rule"]["expr"][-2]["counter"]["packets"] += 1
        self.assertEqual(verifier.bridge_guard_snapshot(changed_count,
                         rule_text.encode(), cfg), digests[0])
        for mutation in (dict(cfg, generations={"b14br": {"members": {
                             "b14port": {"ifindex": 8},
                             "b14deny": {"ifindex": 6}}}}),
                         dict(cfg, status="closed")):
            with self.assertRaises(verifier.GatewayPolicyRefused):
                verifier.bridge_guard_snapshot(snapshots[-1], rule_text.encode(), mutation)
        with self.assertRaises(verifier.GatewayPolicyRefused):
            verifier.bridge_guard_snapshot(snapshots[-1],
                                           rule_text.replace("iif 4", "iif 8").encode(), cfg)
        legacy = json.loads((fixture_dir / "bridge-port-r5-kernel.json").read_text()
                            .replace("aegis_b14_port_probe", gw.PORT_TABLE))
        with self.assertRaises(verifier.GatewayPolicyRefused):
            verifier.bridge_guard_snapshot(legacy, (fixture_dir /
                "bridge-port-r5-kernel.txt").read_bytes().replace(
                    b"aegis_b14_port_probe", gw.PORT_TABLE.encode()),
                dict(cfg, schema=1))

    def test_interrupted_activation_closes_only_exact_source_nft_phase(self):
        import aegis_gateway_policy_verify as verifier
        import aegis_gateway_egress as egress
        cfg = dict(self.load(), status="preparing_active",
                   owner_boot_id="a" * 36, source_hashes={"source": "b" * 64},
                   sysctl_baseline={}, policy_sha256="c" * 64,
                   port_guard_sha256="d" * 64)
        original_read_text = Path.read_text
        def boot_text(path, *args, **kwargs):
            if str(path) == "/proc/sys/kernel/random/boot_id":
                return "a" * 36 + "\n"
            return original_read_text(path, *args, **kwargs)
        calls = []
        def kernel(*args, **kwargs):
            calls.append((args, kwargs))
            if args[:2] == ("nft", "-j"):
                return '{"nftables": []}'
            return ""
        def exact_structure(_nft, view):
            if view["status"] != "active":
                raise verifier.GatewayPolicyRefused("not the committed CLOSED phase")
            return []
        patches = (mock.patch.object(gw.Path, "read_text", boot_text),
                   mock.patch.object(gw, "live_source_hashes", return_value=cfg["source_hashes"]),
                   mock.patch.object(gw, "sysctl_paths", return_value={}),
                   mock.patch.object(gw, "route_readback", return_value=("", "")),
                   mock.patch.object(gw, "egress_pins", return_value=()),
                   mock.patch.object(gw, "port_guard_projection", return_value="d" * 64),
                   mock.patch.object(gw, "run", side_effect=kernel),
                   mock.patch.object(verifier, "exact_text_members", return_value=[]),
                   mock.patch.object(egress, "verify_egress_readback"),
                   mock.patch.object(verifier, "structure", side_effect=exact_structure))
        with ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            gw.verify_preparing_active_policy(cfg)
            self.assertEqual(len(calls), 6)  # Two complete nft JSON/set/table triples.
            self.assertFalse(any(args[:2] == ("nft", "-f") for args, _ in calls))
        calls.clear()
        with ExitStack() as stack:
            for patch in patches[:-1]:
                stack.enter_context(patch)
            stack.enter_context(mock.patch.object(verifier, "structure",
                side_effect=verifier.GatewayPolicyRefused("foreign rule")))
            stack.enter_context(mock.patch.object(gw, "emergency_rules", return_value="deny"))
            with self.assertRaisesRegex(gw.Refused, "emergency deny requested"):
                gw.verify_preparing_active_policy(cfg)
            self.assertEqual([kwargs.get("input_text") for args, kwargs in calls
                              if args[:2] == ("nft", "-f")], ["deny"])

    def test_gateway_marked_route_classifier_refuses_foreign_same_priority(self):
        exact = "14514: from all fwmark 0xb14 lookup 45014\n"
        self.assertTrue(gw.owned_route_rule(exact))
        self.assertTrue(gw.owned_route_rule(exact.replace("0xb14", "2836")))
        self.assertFalse(gw.owned_route_rule("0: from all lookup local\n"))
        for changed in (exact.replace("45014", "254"),
                        exact.replace("14514:", "14515:"),
                        exact + exact):
            with self.subTest(changed=changed), self.assertRaises(gw.Refused):
                gw.owned_route_rule(changed)

    def test_unqualified_apply_refuses_before_intent_journal_or_kernel_mutation(self):
        self.load()
        state = self.root / "gateway-state.json"
        with mock.patch.object(sys, "argv", ["gateway-control", "apply", "--config", str(self.path),
                                            "--state", str(state)]), \
             mock.patch.object(gw.os, "geteuid", return_value=0), \
             mock.patch.object(gw, "CONFIG_PATH", self.path), \
             mock.patch.dict(gw.os.environ, {"INVOCATION_ID": "a" * 32}), \
             mock.patch.object(gw, "apply_pid1_self", side_effect=gw.Refused("PID1 source changed")), \
             mock.patch.object(gw, "authority_transaction") as transaction, \
             mock.patch.object(gw, "run") as run:
            with self.assertRaisesRegex(gw.Refused, "PID1 source changed"):
                gw.main()
            transaction.assert_not_called()
            run.assert_not_called()
        self.assertFalse(state.exists())
        self.assertFalse(state.with_suffix(".transaction.json").exists())

    def test_nonroot_gate_precedes_signed_render_and_unit_staging(self):
        with mock.patch.object(sys, "argv", ["gateway-control", "apply", "--config", str(self.path)]), \
             mock.patch.object(gw.os, "geteuid", return_value=0), \
             mock.patch.object(gw, "CONFIG_PATH", self.path), \
             mock.patch.dict(gw.os.environ, {"INVOCATION_ID": "a" * 32}), \
             mock.patch.object(gw, "apply_pid1_self"), \
             mock.patch.object(gw, "require_nonroot_source",
                               side_effect=gw.Refused("dedicated non-root identity missing")), \
             mock.patch.object(gw, "config") as rendered, \
             mock.patch.object(gw, "stage_identity_writer") as staged:
            with self.assertRaisesRegex(gw.Refused, "dedicated non-root"):
                gw.main()
            rendered.assert_not_called()
            staged.assert_not_called()

    def test_pid1_main_privilege_projection_refuses_root_or_pending_reload(self):
        valid = ('User=aegis-gateway\nGroup=aegis-gateway\n'
                 'CapabilityBoundingSet=\nNoNewPrivileges=yes\nPrivateDevices=yes\n'
                 'ProtectSystem=strict\nProtectProc=invisible\nNeedDaemonReload=no\n')
        with mock.patch.object(gw, 'run', return_value=valid):
            gw.require_loaded_nonroot_client()
        for changed in (valid.replace('User=aegis-gateway', 'User=root'),
                        valid.replace('CapabilityBoundingSet=\n', 'CapabilityBoundingSet=CAP_NET_ADMIN\n'),
                        valid.replace('NeedDaemonReload=no', 'NeedDaemonReload=yes')):
            with mock.patch.object(gw, 'run', return_value=changed), \
                 self.assertRaisesRegex(gw.Refused, 'privilege projection'):
                gw.require_loaded_nonroot_client()

    def test_nonroot_admission_requires_locked_nologin_account(self):
        import aegis_gateway_client_sandbox as sandbox
        source = Path(__file__).parent.parent / 'packaging/systemd/aegis-client-gateway-slice.conf'
        self.dropin_source.write_bytes(source.read_bytes())
        account = types.SimpleNamespace(pw_uid=997, pw_gid=997,
                                        pw_dir='/nonexistent', pw_shell='/usr/sbin/nologin')
        with mock.patch.object(sandbox, 'available_abi', return_value=3), \
             mock.patch.object(gw.pwd, 'getpwnam', return_value=account), \
             mock.patch.object(gw.grp, 'getgrnam', return_value=types.SimpleNamespace(gr_gid=997)), \
             mock.patch.object(gw.subprocess, 'run', return_value=types.SimpleNamespace(
                 returncode=0, stdout='aegis-gateway:!:1:0:99999:7:::\n')):
            gw.require_nonroot_source()
        with mock.patch.object(sandbox, 'available_abi', return_value=3), \
             mock.patch.object(gw.pwd, 'getpwnam', return_value=account), \
             mock.patch.object(gw.grp, 'getgrnam', return_value=types.SimpleNamespace(gr_gid=997)), \
             mock.patch.object(gw.subprocess, 'run', return_value=types.SimpleNamespace(
                 returncode=0, stdout='aegis-gateway:$6$hash:1:0:99999:7:::\n')), \
             self.assertRaisesRegex(gw.Refused, 'not locked'):
            gw.require_nonroot_source()

    def test_early_boot_fence_rejects_unowned_pid1_before_nft(self):
        with mock.patch.object(gw, 'run', return_value='ActiveState=inactive\n') as command, \
             mock.patch.dict(gw.os.environ, {'INVOCATION_ID': 'a' * 32}):
            with self.assertRaises(ValueError):
                gw.boot_fence()
            self.assertEqual(command.call_count, 1)
            self.assertEqual(command.call_args.args[0], 'systemctl')

    def test_early_boot_fence_requires_real_slice_before_nft(self):
        # Type=oneshot ExecStart: PID1 reports MainPID, not ControlPID.
        actor = ('ActiveState=activating\nMainPID=123\nControlPID=0\n'
                 'ControlGroup=/system.slice/aegis-auto-gateway-boot-fence.service\n'
                 f'FragmentPath={gw.BOOT_FENCE_UNIT}\n'
                 f'InvocationID={"a" * 32}\nNeedDaemonReload=no\n')
        absent = ('ActiveState=inactive\nControlGroup=\n'
                  f'FragmentPath={gw.SLICE_UNIT}\nNeedDaemonReload=no\n')
        with mock.patch.object(gw.os, 'getpid', return_value=123), \
             mock.patch.dict(gw.os.environ, {'INVOCATION_ID': 'a' * 32}), \
             mock.patch.object(gw, 'run', side_effect=(actor, absent)) as command, \
             mock.patch.object(gw, 'table_exists') as nft_read:
            with self.assertRaisesRegex(gw.Refused, 'early boot slice'):
                gw.boot_fence()
            self.assertEqual(command.call_count, 2)
            nft_read.assert_not_called()

    def test_boot_fence_source_requires_early_slice_dependency(self):
        source = (Path(__file__).parent.parent / 'packaging/systemd/'
                  'aegis-auto-gateway-boot-fence.service').read_text()
        for line in ('DefaultDependencies=no', 'Requires=aegisgateway.slice',
                     'After=local-fs.target aegisgateway.slice',
                     'Before=sysinit.target network-pre.target network.target',
                     'WantedBy=sysinit.target'):
            self.assertEqual(source.splitlines().count(line), 1)

    def test_early_boot_render_uses_volatile_scratch(self):
        self.path.write_text(json.dumps(self.data))
        with mock.patch.object(gw, 'admit_signed_gateway') as admission:
            gw.config(self.path, render_parent=Path('/run'))
            admission.assert_called_once()
            self.assertEqual(admission.call_args.kwargs, {'render_parent': Path('/run')})

    def test_explicit_scope_and_generic_udp_required(self):
        self.assertEqual(self.load()["lan"][0]["client_cidrs"], ["10.20.30.0/24"])
        for key, value in (("opt_in", False), ("lan", []),
                           ("ip_families", ["ipv4", "ipv6"])):
            original = self.data[key]
            self.data[key] = value
            with self.assertRaises(gw.Refused):
                self.load()
            self.data[key] = original
        self.client.write_text(self.client.read_text().replace(
            'generic_capture_unstable', 'preview_allowlist_only'))
        with self.assertRaises(gw.Refused):
            self.load()

    def test_enrolled_gateway_scope_and_render_are_exact(self):
        cfg = self.load()
        scope = gw.scope_sha256(cfg)
        def device(*args, **_kwargs):
            if args[2] == "bundle-inspect":
                return json.dumps({"schema": "aegis_device_bundle_v5",
                    "product_mode": "gateway-lan", "udp": True,
                    "profile_sha256": "a" * 64,
                    "gateway_capability": {"scope_sha256": scope,
                                           "listen_port": cfg["listen_port"],
                                           "ip_families": ["ipv4"]}})
            if args[2] == "bundle-ready":
                return json.dumps({"schema": "aegis_device_bundle_ready_v1",
                    "device_id": "fixture", "profile_sha256": "a" * 64,
                    "local_only": True})
            if args[2] == "bundle-render":
                Path(args[args.index("--output") + 1]).write_bytes(self.client.read_bytes())
                return "rendered"
            self.fail(f"unexpected device command {args}")
        with mock.patch.object(gw, "run", side_effect=device):
            SIGNED_ADMISSION(cfg)
            changed = dict(cfg, lan=[{"interface": "lan0",
                                      "client_cidrs": ["10.20.31.0/24"]}])
            with self.assertRaisesRegex(gw.Refused, "ADMIN scope"):
                SIGNED_ADMISSION(changed)
        def bad_render(*args, **kwargs):
            if args[2] == "bundle-render":
                Path(args[args.index("--output") + 1]).write_text("different")
                return "rendered"
            return device(*args, **kwargs)
        with mock.patch.object(gw, "run", side_effect=bad_render):
            with self.assertRaisesRegex(gw.Refused, "source render"):
                SIGNED_ADMISSION(cfg)

    def test_loopback_link_local_and_public_scopes_refuse(self):
        for cidr in ("127.0.0.0/8", "169.254.0.0/16", "203.0.113.60/24"):
            self.data["lan"][0]["client_cidrs"] = [cidr]
            with self.subTest(cidr=cidr), self.assertRaises(gw.Refused):
                self.load()

    def test_default_uplink_cannot_be_admitted_as_lan(self):
        cfg = self.load()
        with mock.patch.object(gw, "run", return_value='[{"dev":"lan0"}]') as run:
            with self.assertRaises(gw.Refused):
                gw.admit_lan_interfaces(cfg)
            run.assert_called_once()

    def test_installed_source_or_unit_churn_changes_authority_identity(self):
        cfg = self.load()
        cfg["config_path"] = str(self.path)
        initial = gw.source_hashes(cfg)
        self.unit.write_text("changed unit bytes")
        self.assertNotEqual(gw.source_hashes(cfg), initial)
        self.assertIn(str(self.bin), initial)

    def test_live_source_pin_refuses_changed_metadata_without_rehashing_elf(self):
        cfg = self.load()
        cfg["config_path"] = str(self.path)
        with mock.patch.object(gw, "source_stamps", side_effect=[{"inode": 1},
                 {"inode": 1}, {"inode": 1}, {"inode": 2}]), \
             mock.patch.object(gw, "source_hashes", return_value={"source": "sealed"}) as full, \
             mock.patch.object(gw, "_SOURCE_STAMPS", None):
            self.assertEqual(gw.live_source_hashes(cfg), {"source": "sealed"})
            self.assertEqual(gw.live_source_hashes(cfg), {"source": "sealed"})
            full.assert_called_once()
            with self.assertRaises(gw.Refused):
                gw.live_source_hashes(cfg)

    def test_refusal_precedes_mutation(self):
        self.data["lan"] = []
        self.path.write_text(json.dumps(self.data))
        with mock.patch.object(gw, "run") as run:
            with self.assertRaises(gw.Refused):
                gw.apply(self.path, self.root / "state.json")
            run.assert_not_called()

    def test_metadata_failure_does_not_install_policy(self):
        self.path.write_text(json.dumps(self.data))
        original_read_text = Path.read_text
        def boot_text(path, *args, **kwargs):
            if str(path) == "/proc/sys/kernel/random/boot_id":
                return "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n"
            return original_read_text(path, *args, **kwargs)
        def read_only_ip(*args, **_kwargs):
            if args == ("ip", "-j", "-4", "route", "show", "default"):
                return '[{"dev":"wan0"}]'
            if args == ("ip", "-j", "-4", "addr", "show", "dev", "lan0"):
                return '[{"addr_info":[{"family":"inet","local":"10.20.30.1"}]}]'
            self.fail(f"unexpected network command: {args}")
        with mock.patch.object(Path, "is_file", return_value=True), \
             mock.patch.object(gw.Path, "read_text", boot_text), \
             mock.patch.object(gw, "admit_dedicated_host"), \
             mock.patch.object(gw, "require_client_egress_guard"), \
             mock.patch.object(gw, "table_exists", return_value=False), \
             mock.patch.object(gw, "generation", return_value={"ifindex": 27}), \
             mock.patch.object(gw, "stable_lan_topology", return_value={"physical_leaves": ["pci"]}), \
             mock.patch.object(gw, "write_state", side_effect=gw.Refused("disk write failed")), \
             mock.patch.object(gw, "run", side_effect=read_only_ip) as run:
            with self.assertRaises(gw.Refused):
                gw.apply(self.path, self.root / "state.json")
            self.assertEqual(run.call_count, 2)

    def test_signed_scope_cannot_activate_without_independent_egress_guard(self):
        self.path.write_text(json.dumps(self.data))
        with mock.patch.object(gw, "admit_dedicated_host"), \
             mock.patch.object(gw, "require_client_egress_guard",
                               side_effect=gw.Refused("client egress guard unavailable")), \
             mock.patch.object(gw, "run") as run, \
             mock.patch.object(gw, "write_state") as state:
            with self.assertRaisesRegex(gw.Refused, "client egress guard"):
                gw.apply(self.path, self.root / "state.json")
            run.assert_not_called()
            state.assert_not_called()

    def test_incomplete_main_sandbox_refuses_before_pid1_or_kernel_readback(self):
        import aegis_gateway_client_sandbox as sandbox
        self.dropin_source.write_text('[Service]\nCapabilityBoundingSet=\n')
        with mock.patch.object(sandbox, 'available_abi', return_value=3), \
             mock.patch.object(gw.pwd, 'getpwnam', return_value=types.SimpleNamespace(pw_uid=997, pw_gid=997, pw_dir='/nonexistent', pw_shell='/usr/sbin/nologin')), \
             mock.patch.object(gw.grp, 'getgrnam', return_value=types.SimpleNamespace(gr_gid=997)), \
             mock.patch.object(gw, 'boot_fence_enabled'), \
             mock.patch.object(gw, 'run') as run:
            with self.assertRaisesRegex(gw.Refused, 'sandbox source is incomplete'):
                gw.require_client_egress_guard(self.load())
            run.assert_not_called()

    def test_dedicated_host_refuses_partial_auto_and_prior_capture(self):
        auto = self.root / "auto"
        auto.mkdir()
        marker = self.root / "guardian.json"
        client = ("LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                  "MainPID=0\nJob=0\nUnitFileState=enabled\n")
        clean = lambda *args, **_kwargs: (client if "aegis-client.service" in args else
                               "inactive" if args[0] == "systemctl" else '{"nftables":[]}')
        with mock.patch.object(gw, "AUTO_ROOTS", (auto,)), \
             mock.patch.object(gw, "AUTO_MARKERS", (marker,)), \
             mock.patch.object(gw, "run", side_effect=clean) as run:
            gw.admit_dedicated_host()
            (auto / "prepare-current.json").write_text("partial")
            with self.assertRaisesRegex(gw.Refused, "AUTO state"):
                gw.admit_dedicated_host()
            run.assert_called()
            (auto / "prepare-current.json").unlink()
            marker.write_text("failed prior install")
            with self.assertRaisesRegex(gw.Refused, "existing AUTO protection"):
                gw.admit_dedicated_host()
            marker.unlink()
            with mock.patch.object(gw, "run", side_effect=lambda *args, **_kwargs: (
                client.replace("ActiveState=inactive", "ActiveState=active")
                if "aegis-client.service" in args else
                "inactive" if args[0] == "systemctl" else '{"nftables":[]}')) as active:
                with self.assertRaisesRegex(gw.Refused, "inactive, unqueued"):
                    gw.admit_dedicated_host()
                self.assertFalse(any(call.args[:2] == ("systemctl", "stop")
                                     for call in active.call_args_list))
            with mock.patch.object(gw, "run", side_effect=lambda *args: (
                "inactive" if args[0] == "systemctl" else
                '{"nftables":[{"table":{"family":"inet","name":"aegis_device_guard"}}]}')):
                with self.assertRaisesRegex(gw.Refused, "capture or egress guard"):
                    gw.admit_dedicated_host()
            with mock.patch.object(gw, "run", side_effect=lambda *args: (
                "inactive" if args[0] == "systemctl" else
                '{"nftables":[{"table":{"family":"inet","name":"aegis_unknown_capture"}}]}')):
                with self.assertRaisesRegex(gw.Refused, "capture or egress guard"):
                    gw.admit_dedicated_host()

    def test_dedicated_host_refuses_failed_actor_and_symlinked_auto_state(self):
        auto = self.root / "auto"
        auto.mkdir()
        marker = self.root / "marker"
        with mock.patch.object(gw, "AUTO_ROOTS", (auto,)), \
             mock.patch.object(gw, "AUTO_MARKERS", (marker,)), \
             mock.patch.object(gw, "run", side_effect=lambda *args: (
                 "failed" if args[0] == "systemctl" else '{"nftables":[]}')):
            with self.assertRaisesRegex(gw.Refused, "PID1 state"):
                gw.admit_dedicated_host()
        auto.rmdir()
        auto.symlink_to(self.root)
        with mock.patch.object(gw, "AUTO_ROOTS", (auto,)), \
             mock.patch.object(gw, "AUTO_MARKERS", (marker,)), \
             mock.patch.object(gw, "run") as run:
            with self.assertRaisesRegex(gw.Refused, "ancestry"):
                gw.admit_dedicated_host()
            run.assert_not_called()

    def test_dedicated_gateway_never_stops_an_active_or_queued_local_client(self):
        baseline = ("LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                    "MainPID=0\nJob=0\nUnitFileState=disabled\n")
        self.assertEqual(gw.dedicated_client_baseline.__name__, 'dedicated_client_baseline')
        with mock.patch.object(gw, 'run', return_value=baseline) as run:
            self.assertEqual(gw.dedicated_client_baseline()['UnitFileState'], 'disabled')
            for changed in (baseline.replace('ActiveState=inactive', 'ActiveState=active'),
                            baseline.replace('SubState=dead', 'SubState=running'),
                            baseline.replace('MainPID=0', 'MainPID=121'),
                            baseline.replace('Job=0', 'Job=547'),
                            baseline.replace('UnitFileState=disabled', 'UnitFileState=masked'),
                            baseline.replace('LoadState=loaded', 'LoadState=not-found')):
                run.return_value = changed
                with self.subTest(changed=changed), self.assertRaises(gw.Refused):
                    gw.dedicated_client_baseline()
            self.assertEqual([call.args[0] for call in run.call_args_list],
                             ['systemctl'] * run.call_count)

    def test_optout_keeps_kernel_guard_when_data_client_has_not_stopped(self):
        state = self.root / 'gateway-state.json'
        state.write_text(json.dumps({'status': 'closed'}))
        with mock.patch.object(gw, 'table_exists', return_value=False), \
             mock.patch.object(gw, 'close'), \
             mock.patch.object(gw, 'dedicated_client_baseline',
                               side_effect=gw.Refused('client still active')), \
             mock.patch.object(gw, 'verify_owned_policy') as verify, \
             mock.patch.object(gw, 'run') as run:
            with self.assertRaisesRegex(gw.Refused, 'client still active'):
                gw.opt_out(state)
            verify.assert_not_called()
            run.assert_not_called()
            self.assertTrue(state.exists())

    def test_optout_refuses_staged_units_before_any_policy_change(self):
        state = self.root / 'gateway-state.json'
        state.write_text(json.dumps({'status': 'closed'}))
        stage = self.root / 'client-stage.json'
        stage.write_text('owned stage')
        with mock.patch.object(gw, 'CLIENT_STAGE', stage), \
             mock.patch.object(gw, 'IDENTITY_STAGE', self.root / 'absent-identity.json'), \
             mock.patch.object(gw, 'close') as close, \
             mock.patch.object(gw, 'table_exists') as table:
            with self.assertRaisesRegex(gw.Refused, 'guarded inverse'):
                gw.opt_out(state)
            close.assert_not_called()
            table.assert_not_called()
            self.assertTrue(state.exists())

    def test_identity_writer_path_is_narrow_and_systemd_quoted(self):
        path = '/var/lib/alice identity/keys"%\\2026'
        self.assertEqual(gw.identity_write_path(path), Path(path))
        self.assertEqual(gw.render_identity_write_dropin(path),
                         b'[Service]\nReadWritePaths="/var/lib/alice identity/keys\\"%%\\\\2026"\n')
        for rejected in ('/var/lib', '/var/lib/aegis-install/client',
                         '/var/lib/aegis-client/identity', '/etc/aegis/identity',
                         '/run/aegis-auto-gateway', '/var/lib/../etc',
                         '/var/lib//identity', '/var/lib/identity\n[Service]'):
            with self.subTest(path=rejected), self.assertRaises(gw.Refused):
                gw.render_identity_write_dropin(rejected)
        with mock.patch.object(Path, 'read_bytes', return_value=(
                b'36 25 0:30 / / rw - overlay overlay rw\n')):
            self.assertEqual(len(gw.identity_mount_generation(Path(path))), 64)
        with mock.patch.object(Path, 'read_bytes', return_value=(
                b'36 25 0:30 / / rw - overlay overlay rw\n'
                b'45 36 0:30 /other /tmp/unrelated\\134name rw - none none rw\n')):
            self.assertEqual(len(gw.identity_mount_generation(Path(path))), 64)
        with mock.patch.object(Path, 'read_bytes', return_value=(
                b'36 25 0:30 / / rw - overlay overlay rw\n'
                b'45 36 0:30 /other /var/lib/alice\\040identity rw - none none rw\n')):
            with self.assertRaisesRegex(gw.Refused, 'aliases a mounted tree'):
                gw.identity_mount_generation(Path(path))

    def test_gateway_client_exec_dropin_is_signed_and_shell_free(self):
        cfg = self.load()
        cfg['client_config'] = '/etc/aegis/client/gateway "A" %\\.toml'
        rendered = gw.render_gateway_client_exec_dropin(cfg).decode()
        self.assertIn('ExecStart=\nWorkingDirectory=', rendered)
        self.assertIn('ExecStart=/usr/bin/python3 -I -B ', rendered)
        self.assertIn(' "' + str(gw.VIEW_BUNDLE) + '"', rendered)
        self.assertIn(' "' + str(gw.VIEW_CONFIG) + '"', rendered)
        self.assertIn('BindReadOnlyPaths=', rendered)
        self.assertIn('EnvironmentFile=\n', rendered)
        self.assertNotIn('/bin/sh', rendered)
        for malformed in ('/etc/aegis/../foreign', '/etc/aegis\nExecStart=/bin/sh',
                          '/etc//aegis', 'relative/gateway.toml'):
            with self.subTest(path=malformed), self.assertRaises(gw.Refused):
                gw.render_gateway_client_exec_dropin(dict(cfg, client_config=malformed))

    def test_private_view_derives_only_enrolled_paths_and_preserves_sources(self):
        cfg = self.load()
        original = self.client.read_text() + ('\n[relay]\nca_cert = "' +
                str(self.root / 'ca.pem') + '"\n[relay.inner_tls]\nkey = "' +
                str(self.identity / 'device.key') + '"\nserver_ca = "' +
                str(self.root / 'inner-ca.pem') + '"\n')
        self.client.write_text(original)
        (self.identity / 'device.key').write_bytes(b'fixture-key')
        (self.identity / '.lock').write_bytes(b'')
        state = self.root / 'state.json'
        state.write_text(json.dumps({'status': 'closed', 'source_hashes': {'source': 'pin'},
                                     'client_config': str(self.client)}))
        with mock.patch.object(gw, 'identity_directory_custody',
                               return_value=(1, 2, 3, ['.lock', 'device.key'])), \
             mock.patch.object(gw, 'source_hashes', return_value={'source': 'pin'}):
            payloads, sources = gw.private_view_payloads(cfg, state)
        self.assertEqual(sources['identity/device.key'], self.identity / 'device.key')
        self.assertIn(str(gw.VIEW_IDENTITY / 'device.key'), payloads['client.toml'].decode())
        self.assertIn(str(gw.VIEW_BUNDLE / 'outer-ca.pem'),
                      payloads['client.toml'].decode())
        self.assertIn(str(gw.VIEW_BUNDLE / 'inner-ca.pem'),
                      payloads['client.toml'].decode())
        self.assertEqual(json.loads(payloads['gateway-b14.json'])['client_config'],
                         str(gw.VIEW_CONFIG))
        self.assertEqual(json.loads(payloads['gateway-capability.json'])['bundle_dir'],
                         str(gw.VIEW_BUNDLE))
        self.assertEqual(self.client.read_text(), original)
        (self.root / 'inner-ca.pem').write_text('foreign CA')
        with mock.patch.object(gw, 'identity_directory_custody',
                               return_value=(1, 2, 3, ['.lock', 'device.key'])), \
             self.assertRaisesRegex(gw.Refused, 'CA differs'):
            gw.private_view_payloads(cfg, state)
        (self.root / 'inner-ca.pem').write_text('public fixture')
        self.client.write_text(original.replace(str(self.identity), '/foreign/identity'))
        with mock.patch.object(gw, 'identity_directory_custody',
                               return_value=(1, 2, 3, ['.lock', 'device.key'])), \
             mock.patch.object(gw, 'source_hashes', return_value={'source': 'pin'}), \
             self.assertRaisesRegex(gw.Refused, 'lacks enrolled identity'):
            gw.private_view_payloads(cfg, state)

    def test_private_view_reader_rejects_alias_and_group_writable_copy(self):
        import aegis_gateway_client_sandbox as sandbox
        source = self.root / 'private-view.json'
        source.write_bytes(b'{"scope":"fixture"}')
        source.chmod(0o600)
        self.assertEqual(sandbox.read_view(source, 4096), b'{"scope":"fixture"}')
        alias = self.root / 'alias.json'
        alias.symlink_to(source)
        with self.assertRaises(OSError):
            sandbox.read_view(alias, 4096)
        alias.unlink()
        os.link(source, alias)
        with self.assertRaises(sandbox.Refused):
            sandbox.read_view(source, 4096)
        alias.unlink()
        source.chmod(0o620)
        with self.assertRaises(sandbox.Refused):
            sandbox.read_view(source, 4096)

    def test_gateway_requires_distinct_safe_local_baseline_before_stage(self):
        unit = (b'[Service]\nExecStart=/usr/local/bin/aegis-client --config '
                b'/etc/aegis/local.toml --runtime-events-jsonl '
                b'/var/log/aegis-client/events.jsonl\n')
        local = b'[ingress]\nprimary = "socks5"\n'
        values = {str(self.client_unit): unit,
                  '/etc/aegis/local.toml': local,
                  '/etc/default/aegis-client': b'# inert\n'}
        def source(path, _limit):
            return values[str(path)]
        with mock.patch.object(gw, 'read_root_file', side_effect=source):
            self.assertEqual(gw.safe_baseline_client({
                'client_config': '/etc/aegis/gateway.toml'})['config_path'],
                '/etc/aegis/local.toml')
            with self.assertRaisesRegex(gw.Refused, 'distinct simple local'):
                gw.safe_baseline_client({'client_config': '/etc/aegis/local.toml'})
            values['/etc/default/aegis-client'] = b'AEGIS_FORCED_MODE=wide\n'
            with self.assertRaisesRegex(gw.Refused, 'environment'):
                gw.safe_baseline_client({'client_config': '/etc/aegis/gateway.toml'})
            values['/etc/default/aegis-client'] = b'# inert\n'
            values['/etc/aegis/local.toml'] = b'[ingress]\nprimary = "wide"\n'
            with self.assertRaisesRegex(gw.Refused, 'local SOCKS'):
                gw.safe_baseline_client({'client_config': '/etc/aegis/gateway.toml'})

    def test_client_unit_stage_refuses_foreign_dropin_before_journal(self):
        parent = self.root / 'client.service.d'
        parent.mkdir()
        (parent / '10-foreign.conf').write_text('[Service]\nExecStart=/bin/false\n')
        with mock.patch.object(gw, 'CONFIG_PATH', self.path), \
             mock.patch.object(gw, 'CLIENT_STAGE', self.root / 'absent-stage.json'), \
             mock.patch.object(gw, 'CLIENT_DROPIN', parent / '40-gateway-slice.conf'), \
             mock.patch.object(gw, 'CLIENT_CONFIG_DROPIN', parent / '41-gateway-config.conf'), \
             mock.patch.object(gw, 'table_exists', return_value=False), \
             mock.patch.object(gw, 'write_state') as write:
            with self.assertRaises(gw.Refused):
                gw.stage_gateway_client_units({'config_path': str(self.path)},
                                              self.root / 'absent-state.json')
            write.assert_not_called()

    def test_client_unit_inverse_refuses_changed_source_before_unlink(self):
        stage = self.root / 'client-stage.json'
        baseline = {'LoadState': 'loaded', 'ActiveState': 'inactive',
                    'SubState': 'dead', 'MainPID': '0', 'Job': '0',
                    'UnitFileState': 'disabled'}
        stage.write_text(json.dumps({
            'schema': 'aegis_b14_client_stage_v1', 'status': 'ready',
            'boot_id': 'fixture-boot', 'parent_dev': 1, 'parent_ino': 2,
            'sandbox_temp': gw.CLIENT_SANDBOX_TEMP,
            'command_temp': gw.CLIENT_COMMAND_TEMP,
            'baseline': baseline, 'baseline_proof': {}, 'unit_sha256': 'a' * 64,
            'sandbox_sha256': 'b' * 64, 'command_sha256': 'c' * 64,
            'config_sha256': 'd' * 64, 'sidecar_sha256': 'e' * 64}))
        with mock.patch.object(gw, 'STATE', self.root / 'absent-state.json'), \
             mock.patch.object(gw, 'CLIENT_STAGE', stage), \
             mock.patch.object(gw, 'table_exists', return_value=False), \
             mock.patch.object(gw, 'dedicated_client_baseline', return_value=baseline), \
             mock.patch.object(Path, 'read_text', return_value='fixture-boot'), \
             mock.patch.object(gw, 'run', return_value='inactive') as run:
            with self.assertRaisesRegex(gw.Refused, 'source changed'):
                gw.rollback_gateway_client_units_without_gateway()
            self.assertEqual(run.call_count, 4)  # authority/socket/writer/timer
            self.assertTrue(stage.exists())

    def test_client_stage_writes_only_exact_dropins_after_identity_stage(self):
        self.path.write_text(json.dumps(self.data))
        parent = self.root / 'client.service.d'
        parent.mkdir()
        sandbox = parent / '40-gateway-slice.conf'
        command = parent / '41-gateway-config.conf'
        identity_stage = self.root / 'identity-stage.json'
        identity_stage.write_text(json.dumps({
            'schema': 'aegis_b14_identity_stage_v1', 'status': 'ready',
            'sidecar_sha256': hashlib.sha256(self.signed.read_bytes()).hexdigest(),
            'config_sha256': hashlib.sha256(self.path.read_bytes()).hexdigest()}))
        baseline = {'LoadState': 'loaded', 'ActiveState': 'inactive',
                    'SubState': 'dead', 'MainPID': '0', 'Job': '0',
                    'UnitFileState': 'disabled'}
        real_lstat = Path.lstat
        def root_parent(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            return (types.SimpleNamespace(st_mode=info.st_mode, st_uid=0,
                    st_dev=info.st_dev, st_ino=info.st_ino) if path == parent else info)
        def pid1(*args, **_kwargs):
            if args[:2] == ('systemctl', 'daemon-reload'):
                return ''
            self.assertEqual(args[:3], ('systemctl', 'show', 'aegis-client.service'))
            return ('DropInPaths=' + str(sandbox) + ' ' + str(command) +
                    '\nNeedDaemonReload=no\n')
        with mock.patch.object(gw, 'CONFIG_PATH', self.path), \
             mock.patch.object(gw, 'IDENTITY_STAGE', identity_stage), \
             mock.patch.object(gw, 'CLIENT_STAGE', self.root / 'client-stage.json'), \
             mock.patch.object(gw, 'CLIENT_DROPIN', sandbox), \
             mock.patch.object(gw, 'CLIENT_CONFIG_DROPIN', command), \
             mock.patch.object(gw, 'CLIENT_UNIT', self.client_unit), \
             mock.patch.object(gw, 'table_exists', return_value=False), \
             mock.patch.object(gw, 'dedicated_client_baseline', return_value=baseline), \
             mock.patch.object(gw, 'safe_baseline_client', return_value={}), \
             mock.patch.object(Path, 'lstat', root_parent), \
             mock.patch.object(Path, 'read_text', return_value='fixture-boot'), \
             mock.patch.object(gw, 'run', side_effect=pid1):
            gw.stage_gateway_client_units({'config_path': str(self.path),
                                           'client_config': str(self.client)},
                                          self.root / 'absent-state.json')
            self.assertEqual(sandbox.read_bytes(), self.dropin_source.read_bytes())
            self.assertEqual(command.read_bytes(), gw.render_gateway_client_exec_dropin({
                'client_config': str(self.client)}))
            self.assertEqual({p.name for p in parent.iterdir()},
                             {sandbox.name, command.name})
            staged = json.loads((self.root / 'client-stage.json').read_bytes())
            self.assertEqual(staged['status'], 'ready')
            self.assertEqual(staged['sandbox_temp'], gw.CLIENT_SANDBOX_TEMP)
            self.assertEqual(staged['command_temp'], gw.CLIENT_COMMAND_TEMP)

    def test_staged_leaf_inverse_handles_partial_and_hardlink_crashes_only(self):
        parent = self.root / 'crash-stage'
        parent.mkdir()
        final = parent / '40-gateway-slice.conf'
        temp = '.b14-client-' + 'a' * 24
        payload = b'[Service]\nNoNewPrivileges=yes\n'
        actual_fstat = os.fstat
        def root_fstat(fd):
            info = actual_fstat(fd)
            return types.SimpleNamespace(st_mode=info.st_mode, st_uid=0,
                    st_dev=info.st_dev, st_ino=info.st_ino, st_nlink=info.st_nlink,
                    st_size=info.st_size, st_mtime_ns=info.st_mtime_ns)
        dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, dir_fd)
        (parent / temp).write_bytes(payload[:12])
        (parent / temp).chmod(0o600)
        foreign = parent / 'foreign.conf'
        foreign.write_text('foreign evidence')
        with mock.patch.object(gw.os, 'fstat', side_effect=root_fstat):
            with self.assertRaisesRegex(gw.Refused, 'foreign staged unit'):
                gw.staged_leaf_inverse(dir_fd, parent.stat().st_dev,
                                       {temp, foreign.name},
                                       ((final, payload, temp),), 'preparing')
            self.assertTrue((parent / temp).exists())
            self.assertTrue(foreign.exists())
            foreign.unlink()
            gw.staged_leaf_inverse(dir_fd, parent.stat().st_dev, {temp},
                                   ((final, payload, temp),), 'preparing')
            self.assertFalse((parent / temp).exists())
            (parent / temp).write_bytes(b'foreign prefix')
            (parent / temp).chmod(0o600)
            with self.assertRaisesRegex(gw.Refused, 'not an owned partial'):
                gw.staged_leaf_inverse(dir_fd, parent.stat().st_dev, {temp},
                                       ((final, payload, temp),), 'preparing')
            self.assertTrue((parent / temp).exists())
            (parent / temp).write_bytes(payload)
            os.link(parent / temp, final)
            gw.staged_leaf_inverse(dir_fd, parent.stat().st_dev,
                                   {temp, final.name},
                                   ((final, payload, temp),), 'preparing')
            self.assertFalse((parent / temp).exists())
            self.assertFalse(final.exists())

    def test_closing_source_projection_admits_only_exact_step_leaf_sets(self):
        dynamic = (str(gw.IDENTITY_DROPIN), str(gw.CLIENT_DROPIN),
                   str(gw.CLIENT_CONFIG_DROPIN))
        original = {'/source/controller.py': 'd' * 64,
                    **{path: chr(97 + index) * 64
                       for index, path in enumerate(dynamic)}}
        cfg = {'source_hashes': original}
        phases = (('client_41', set(dynamic)),
                  ('client_41', set(dynamic[:2])),
                  ('client_40', set(dynamic[:2])),
                  ('client_40', {dynamic[0]}),
                  ('identity', {dynamic[0]}), ('identity', set()),
                  ('final', set()))
        for phase, present in phases:
            current = {'/source/controller.py': original['/source/controller.py'],
                       **{path: original[path] for path in present}}
            with self.subTest(phase=phase, present=present), \
                 mock.patch.object(gw, 'source_hashes', return_value=current):
                self.assertEqual(gw.closing_source_projection(cfg, phase), current)
        with mock.patch.object(gw, 'source_hashes', return_value={
                '/source/controller.py': 'f' * 64, dynamic[0]: original[dynamic[0]]}):
            with self.assertRaisesRegex(gw.Refused, 'source bytes changed'):
                gw.closing_source_projection(cfg, 'identity')
        with mock.patch.object(gw, 'source_hashes', return_value={
                '/source/controller.py': original['/source/controller.py'],
                dynamic[2]: original[dynamic[2]]}):
            with self.assertRaisesRegex(gw.Refused, 'leaf set differs'):
                gw.closing_source_projection(cfg, 'final')

    def test_closing_leaf_reconciles_unlink_crash_and_preserves_foreign_entry(self):
        parent = self.root / 'closing-client.service.d'
        parent.mkdir()
        sandbox = parent / '40-gateway-slice.conf'
        command = parent / '41-gateway-config.conf'
        sandbox.write_bytes(self.dropin_source.read_bytes())
        command.write_bytes(b'signed command\n')
        sandbox.chmod(0o600)
        command.chmod(0o600)
        stage = self.root / 'client-stage.json'
        stage.write_text('protected stage source')
        stat_before = parent.stat()
        intent = {'schema': 'aegis_b14_closing_step_v1', 'phase': 'client_41',
                  'boot_id': 'fixture-boot', 'parent_dev': stat_before.st_dev,
                  'parent_ino': stat_before.st_ino,
                  'before': [sandbox.name, command.name], 'after': [sandbox.name],
                  'pid1_before': [str(sandbox), str(command)],
                  'pid1_after': [str(sandbox)],
                  'payload_sha256': hashlib.sha256(command.read_bytes()).hexdigest(),
                  'stage_sha256': hashlib.sha256(stage.read_bytes()).hexdigest()}
        actual_fstat = os.fstat
        def root_fstat(fd):
            info = actual_fstat(fd)
            return types.SimpleNamespace(st_mode=info.st_mode, st_uid=0,
                    st_dev=info.st_dev, st_ino=info.st_ino, st_nlink=info.st_nlink,
                    st_size=info.st_size, st_mtime_ns=info.st_mtime_ns)
        projections = ({'DropInPaths': str(sandbox) + ' ' + str(command),
                        'NeedDaemonReload': 'no'},
                       {'DropInPaths': str(sandbox), 'NeedDaemonReload': 'no'})
        with mock.patch.object(gw, 'CLIENT_DROPIN', sandbox), \
             mock.patch.object(gw, 'CLIENT_CONFIG_DROPIN', command), \
             mock.patch.object(gw, 'CLIENT_STAGE', stage), \
             mock.patch.object(gw, 'render_gateway_client_exec_dropin',
                               return_value=b'signed command\n'), \
             mock.patch.object(gw, 'closing_source_projection'), \
             mock.patch.object(gw, 'closed_policy_pair'), \
             mock.patch.object(gw, 'dedicated_client_baseline'), \
             mock.patch.object(gw, 'closing_pid1_projection',
                               side_effect=projections), \
             mock.patch.object(Path, 'read_text', return_value='fixture-boot'), \
             mock.patch.object(gw.os, 'fstat', side_effect=root_fstat), \
             mock.patch.object(gw, 'run', return_value='inactive'):
            gw.inverse_one_closed_leaf({}, intent)
            self.assertTrue(sandbox.exists())
            self.assertFalse(command.exists())

            foreign = parent / 'foreign.conf'
            foreign.write_text('foreign')
            with self.assertRaisesRegex(gw.Refused, 'foreign or ambiguous'):
                gw.inverse_one_closed_leaf({}, intent)
            self.assertTrue(foreign.exists())
            foreign.unlink()
        with mock.patch.object(gw, 'CLIENT_DROPIN', sandbox), \
             mock.patch.object(gw, 'CLIENT_CONFIG_DROPIN', command), \
             mock.patch.object(gw, 'CLIENT_STAGE', stage), \
             mock.patch.object(gw, 'render_gateway_client_exec_dropin',
                               return_value=b'signed command\n'), \
             mock.patch.object(gw, 'closing_source_projection'), \
             mock.patch.object(gw, 'closed_policy_pair'), \
             mock.patch.object(gw, 'dedicated_client_baseline'), \
             mock.patch.object(gw, 'closing_pid1_projection',
                               side_effect=[projections[1], projections[1]]), \
             mock.patch.object(Path, 'read_text', return_value='fixture-boot'), \
             mock.patch.object(gw.os, 'fstat', side_effect=root_fstat), \
             mock.patch.object(gw, 'run', return_value='inactive'):
            gw.inverse_one_closed_leaf({}, intent)
            self.assertTrue(sandbox.exists())
            self.assertFalse(command.exists())

    def test_closing_intent_write_preserves_previous_bytes_on_failed_replace(self):
        state = self.root / 'state.json'
        original = {'schema': 1, 'status': 'closed', 'sentinel': 'prior durable intent'}
        gw.write_state(state, original)
        prior = state.read_bytes()
        with mock.patch.object(gw.os, 'replace', side_effect=OSError('injected before rename')):
            with self.assertRaisesRegex(OSError, 'injected before rename'):
                gw.write_state(state, {'status': 'closing_units', 'closing': {'phase': 'client_41'}})
        self.assertEqual(state.read_bytes(), prior)
        self.assertEqual(list(state.parent.glob('.gateway-*')), [])

    def test_optout_refuses_foreign_client_source_before_stop(self):
        cfg = {'status': 'active', 'config_path': str(self.path),
               'source_hashes': {'/source/client': 'known'}}
        with mock.patch.object(gw, 'read_root_file', return_value=json.dumps(cfg).encode()), \
             mock.patch.object(gw, 'config', return_value={}), \
             mock.patch.object(gw, 'source_hashes', return_value={'/source/client': 'foreign'}), \
             mock.patch.object(gw, 'run') as run:
            with self.assertRaisesRegex(gw.Refused, 'source changed before client stop'):
                gw.optout_client_stop_preflight(self.root / 'state.json')
            run.assert_not_called()

    def test_optout_resumes_final_intent_after_both_stage_receipts_retired(self):
        state = self.root / 'state.json'
        state.write_text(json.dumps({'status': 'closing_units',
                                     'closing': {'phase': 'final'}}))
        with mock.patch.object(gw, 'CLIENT_STAGE', self.root / 'missing-client-stage'), \
             mock.patch.object(gw, 'IDENTITY_STAGE', self.root / 'missing-identity-stage'), \
             mock.patch.object(gw, 'table_exists', return_value=False), \
             mock.patch.object(gw, 'close_staged_units') as finish, \
             mock.patch.object(gw, 'close') as close, \
             mock.patch.object(gw, 'run') as run:
            gw.opt_out(state)
            finish.assert_called_once_with(state)
            close.assert_not_called()
            run.assert_not_called()

    def test_identity_stage_requires_fixed_admin_source_before_any_write(self):
        with mock.patch.object(gw, 'write_state') as write, \
             mock.patch.object(gw, 'table_exists') as table:
            with self.assertRaisesRegex(gw.Refused, 'fixed ADMIN configuration'):
                gw.stage_identity_writer({'config_path': '/tmp/untrusted-gateway.json'},
                                         self.root / 'state.json')
            write.assert_not_called()
            table.assert_not_called()

    def test_identity_stage_refuses_missing_package_owned_mount_before_write(self):
        self.path.write_text(json.dumps(self.data))
        dropin = self.root / 'missing-unit-dir' / '40-writepath.conf'
        with mock.patch.object(gw, 'CONFIG_PATH', self.path), \
             mock.patch.object(gw, 'IDENTITY_DROPIN', dropin), \
             mock.patch.object(gw, 'IDENTITY_STAGE', self.root / 'absent-stage.json'), \
             mock.patch.object(gw, 'table_exists', return_value=False), \
             mock.patch.object(gw, 'dedicated_client_baseline'), \
             mock.patch.object(gw, 'identity_directory_custody',
                               return_value=(1, 2, 3, ['identity.json'])), \
             mock.patch.object(gw, 'render_identity_write_dropin', return_value=b'fixed'), \
             mock.patch.object(gw, 'write_state') as write:
            with self.assertRaisesRegex(gw.Refused, 'package-owned'):
                gw.stage_identity_writer({'config_path': str(self.path)},
                                         self.root / 'absent-state.json')
            write.assert_not_called()
        unit = (Path(__file__).parent.parent / 'packaging/systemd/'
                'aegis-auto-gateway-apply.service').read_text()
        self.assertIn('ReadWritePaths=/etc/systemd/system/'
                      'aegis-auto-gateway-identity.service.d\n', unit)

    def test_identity_stage_inverse_rejects_changed_sidecar_before_mutation(self):
        self.path.write_text(json.dumps(self.data))
        stage = self.root / 'identity-stage.json'
        stage.write_text(json.dumps({
            'schema': 'aegis_b14_identity_stage_v1', 'status': 'ready',
            'boot_id': 'fixture-boot', 'identity_dir': '/var/lib/operator/identity',
            'identity_dev': 1, 'identity_ino': 2, 'identity_ctime_ns': 3,
            'identity_roster': ['identity.json'], 'parent_created': False,
            'parent_dev': 1, 'parent_ino': 2,
            'temp_name': gw.IDENTITY_DROPIN_TEMP,
            'unit_sha256': 'a' * 64, 'dropin_sha256': 'b' * 64,
            'sidecar_sha256': 'c' * 64, 'config_sha256': 'd' * 64}))
        with mock.patch.object(gw, 'STATE', self.root / 'absent-state.json'), \
             mock.patch.object(gw, 'IDENTITY_STAGE', stage), \
             mock.patch.object(gw, 'CONFIG_PATH', self.path), \
             mock.patch.object(gw, 'table_exists', return_value=False), \
             mock.patch.object(Path, 'read_text', return_value='fixture-boot'), \
             mock.patch.object(gw, 'run') as actor:
            with self.assertRaisesRegex(gw.Refused, 'source changed'):
                gw.rollback_identity_writer_without_gateway()
            actor.assert_not_called()
            self.assertTrue(stage.exists())

    def test_identity_inverse_requires_client_unit_inverse_first(self):
        client_stage = self.root / 'client-stage.json'
        client_stage.write_text('incomplete client stage')
        with mock.patch.object(gw, 'STATE', self.root / 'absent-state.json'), \
             mock.patch.object(gw, 'CLIENT_STAGE', client_stage), \
             mock.patch.object(gw, 'table_exists', return_value=False), \
             mock.patch.object(gw, 'run') as run:
            with self.assertRaisesRegex(gw.Refused, 'reversed before identity'):
                gw.rollback_identity_writer_without_gateway()
            run.assert_not_called()
            self.assertTrue(client_stage.exists())

    def test_identity_writer_never_renews_until_closed_source_and_unit_match(self):
        cfg = self.load()
        cfg.update(status='closed', config_path=str(self.path))
        state = self.root / 'gateway-state.json'
        state.write_text(json.dumps(cfg))
        dropin = self.root / '40-writepath.conf'
        dropin.write_bytes(b'owned exact write path')
        capability = {'schema': 'aegis_device_bundle_v5',
                      'product_mode': 'gateway-lan',
                      'profile_sha256': 'a' * 64,
                      'gateway_capability': {'scope_sha256': gw.scope_sha256(cfg)}}
        ready = {'schema': 'aegis_device_bundle_ready_v1',
                 'profile_sha256': 'a' * 64, 'device_id': 'fixture',
                 'local_only': True}
        def actor_read(*args, **_kwargs):
            if args[0] == 'systemctl':
                return 'inactive'
            return json.dumps(capability if args[2] == 'bundle-inspect' else ready)
        with mock.patch.object(gw, 'IDENTITY_DROPIN', dropin), \
             mock.patch.object(gw, 'own_pid1_identity_writer'), \
             mock.patch.object(gw, 'verify_owned_policy'), \
             mock.patch.object(gw, 'dedicated_client_baseline'), \
             mock.patch.object(gw, 'identity_directory_custody',
                               return_value=(1, 2, 3, ['device.key'])), \
             mock.patch.object(gw, 'render_identity_write_dropin',
                               return_value=b'owned exact write path'), \
             mock.patch.object(gw, 'run', side_effect=actor_read), \
             mock.patch.object(gw.subprocess, 'run', return_value=mock.Mock(returncode=0)) as renewal:
            wrong = dict(cfg, status='active')
            state.write_text(json.dumps(wrong))
            with self.assertRaisesRegex(gw.Refused, 'closed policy'):
                gw.renew_identity_closed(state)
            renewal.assert_not_called()
            state.write_text(json.dumps(cfg))
            dropin.write_bytes(b'foreign path')
            with self.assertRaisesRegex(gw.Refused, 'protected sidecar'):
                gw.renew_identity_closed(state)
            renewal.assert_not_called()
            dropin.write_bytes(b'owned exact write path')
            gw.renew_identity_closed(state)
            argv = renewal.call_args.args[0]
            self.assertEqual(argv[:3], (str(self.bin), 'device', 'renew'))
            self.assertEqual(argv[-1], '--if-due')
            self.assertEqual(renewal.call_args.kwargs['timeout'], 120)

    def test_oneshot_pid1_actors_are_main_process_not_control_process(self):
        pid = str(gw.os.getpid())
        cases = (
            (gw.apply_pid1_self, gw.APPLY_UNIT, '/system.slice/aegis-auto-gateway-apply.service',
             {'DropInPaths': ''}),
            (gw.optout_pid1_self, gw.OPTOUT_UNIT, '/system.slice/aegis-auto-gateway-optout.service',
             {'DropInPaths': ''}),
            (gw.boot_recover_pid1_self, gw.BOOT_RECOVER_UNIT,
             '/system.slice/aegis-auto-gateway-boot-recover.service', {}))
        for function, unit, cgroup, extra in cases:
            def shown(main, control):
                rows = {'ActiveState': 'activating', 'MainPID': main, 'ControlPID': control,
                        'ControlGroup': cgroup, 'FragmentPath': str(unit),
                        'InvocationID': 'a' * 32, 'NeedDaemonReload': 'no', **extra}
                return ''.join(f'{key}={value}\n' for key, value in rows.items())
            for main, control, admitted in ((pid, '0', True), ('0', pid, False),
                                            ('4321', '0', False)):
                with self.subTest(function=function.__name__, main=main, control=control), \
                     mock.patch.dict(gw.os.environ, {'INVOCATION_ID': 'a' * 32}), \
                     mock.patch.object(gw, 'run', return_value=shown(main, control)), \
                     mock.patch.object(gw, 'boot_recover_enabled'), \
                     mock.patch.object(gw, 'read_root_file'), \
                     mock.patch.object(gw.Path, 'read_text', return_value='0::' + cgroup + '\n'):
                    if admitted:
                        function()
                    else:
                        with self.assertRaises(gw.Refused):
                            function()

    def test_identity_writer_refuses_pid1_without_exact_loaded_write_path(self):
        properties = ('ActiveState=activating\nMainPID=' + str(gw.os.getpid()) +
                      '\nControlPID=0' +
                      '\nControlGroup=/aegisgateway.slice/'
                      'aegis-auto-gateway-identity.service\nFragmentPath=' +
                      str(self.identity_unit) + '\nInvocationID=' + 'a' * 32 +
                      '\nDropInPaths=\nNeedDaemonReload=yes\n')
        with mock.patch.dict(gw.os.environ, {'INVOCATION_ID': 'a' * 32}), \
             mock.patch.object(gw, 'run', return_value=properties):
            with self.assertRaisesRegex(gw.Refused, 'PID1 generation'):
                gw.own_pid1_identity_writer()

    def test_dedicated_transaction_uses_own_lock_without_b02_sidecar(self):
        state = self.root / "gateway-state.json"
        missing_sidecar = self.root / "absent-assessment.lock"
        source = {"source": "a" * 64}
        self.path.write_text(json.dumps(self.data))
        original_read_text = Path.read_text
        original_fstat = gw.os.fstat
        def root_fstat(fd):
            values = list(original_fstat(fd))
            values[4] = 0  # Root-owned Linux lock fixture; macOS test user is unprivileged.
            return gw.os.stat_result(values)
        def proc_text(path, *args, **kwargs):
            if str(path).endswith("/stat"):
                return "1 (gateway) S " + " ".join(["0"] * 18 + ["123"])
            if str(path).endswith("/boot_id"):
                return "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n"
            return original_read_text(path, *args, **kwargs)
        with mock.patch.object(gw, "ASSESSMENT_LOCK", missing_sidecar), \
             mock.patch.object(gw, "CONFIG_PATH", self.path), \
             mock.patch.object(gw, "source_hashes", return_value=source), \
             mock.patch.object(gw, "generation", return_value={"ifindex": 27}), \
             mock.patch.object(gw, "table_exists", return_value=False), \
             mock.patch.object(gw, "admit_dedicated_host") as dedicated, \
             mock.patch.object(gw.Path, "read_text", proc_text), \
             mock.patch.object(gw.os, "fstat", root_fstat), \
             mock.patch.object(gw.sys, "argv", ["gateway", "apply"]), \
             mock.patch.dict(gw.os.environ, {"INVOCATION_ID": "a" * 32}):
            with gw.authority_transaction(state, config_path=self.path):
                self.assertTrue(state.with_suffix(".transaction.json").exists())
            self.assertFalse(state.with_suffix(".transaction.json").exists())
            self.assertFalse(missing_sidecar.exists())
            dedicated.assert_called_once()

    def test_interrupted_closed_apply_recovers_only_closed_policy(self):
        self.data["lan"] = [{"interface": "eth0", "client_cidrs": ["10.254.114.2/32"]}]
        cfg = self.load()
        cfg.update({"status": "preparing_closed", "config_path": str(self.path),
                    "source_hashes": {"source": "a" * 64},
                    "generations": {"eth0": {"ifindex": 27}}})
        state = self.root / "gateway-state.json"
        state.write_text(json.dumps(cfg))
        fixture_dir = Path(__file__).parent / "tests/fixtures/b14-gateway"
        fixture_obj = json.loads((fixture_dir / "closed-nft.json").read_bytes())
        observed = json.loads((fixture_dir / "egress-r4-nft.json").read_bytes())
        for row in observed["nftables"]:
            if ("chain" in row and row["chain"].get("name") == "egress") or \
               ("rule" in row and row["rule"].get("chain") == "egress"):
                added = copy.deepcopy(row)
                if "rule" in added:
                    for expr in added["rule"]["expr"]:
                        match = expr.get("match", {})
                        if match.get("right") == "b14host":
                            match["right"] = "eth0"
                        elif match.get("right") == {"prefix": {"addr": "10.253.14.0", "len": 30}}:
                            match["right"] = "10.254.114.2"
                fixture_obj["nftables"].append(added)
        fixture = json.dumps(fixture_obj)
        table_text = ((fixture_dir / "egress-r4-nft.txt").read_text()
                      .replace("b14host", "eth0")
                      .replace("10.253.14.0/30", "10.254.114.2"))
        set_text = ('table inet aegis_b14_gateway {\n'
                    '\tset live_ifindex { # handle 1\n'
                    '\t\ttype iface_index\n\t\ttimeout 500ms\n\t}\n}\n')
        def kernel(*args, **_kwargs):
            if args[:2] == ("nft", "-f"):
                return ""
            if args[:2] == ("nft", "-j"):
                return fixture
            if args[:3] == ("nft", "-a", "list") and "table" in args:
                return table_text
            if args[:2] == ("nft", "-a"):
                return set_text
            self.fail(f"unexpected kernel request: {args}")
        with mock.patch.object(gw, "source_hashes", return_value=cfg["source_hashes"]), \
             mock.patch.object(gw, "CONFIG_PATH", self.path), \
             mock.patch.object(gw, "generation", return_value={"ifindex": 27}), \
             mock.patch.object(gw, "route_readback", return_value=("", "")), \
             mock.patch.object(gw, "table_exists", return_value=False), \
             mock.patch.object(gw, "require_client_egress_guard"), \
             mock.patch.object(gw, "reconcile_preparing_emergency"), \
             mock.patch.object(gw, "closed_policy_pair"), \
             mock.patch.object(gw, "port_guard_projection", return_value="c" * 64), \
             mock.patch.object(gw, "retire_emergency"), \
             mock.patch.object(gw, "egress_pins",
                               return_value=(("198.51.100.10", 443), ("203.0.113.11", 9447))), \
             mock.patch('aegis_gateway_policy_verify.gateway.egress_pins',
                        return_value=(("198.51.100.10", 443), ("203.0.113.11", 9447))), \
             mock.patch.object(gw, "run", side_effect=kernel) as run:
            gw.recover_closed_apply(state)
            self.assertEqual(run.call_count, 7)
            self.assertIn('forward iifname "eth0" drop', run.call_args_list[0].kwargs["input_text"])
            self.assertNotIn('tproxy', run.call_args_list[0].kwargs["input_text"])
            after = json.loads(state.read_text())
            self.assertEqual(after["status"], "closed")
            self.assertRegex(after["policy_sha256"], r"^[0-9a-f]{64}$")

    def test_same_boot_emergency_phase_refuses_missing_ready_or_changed_owner(self):
        self.assertEqual(gw.preparing_emergency_decision("preparing", False, True), "install")
        self.assertEqual(gw.preparing_emergency_decision("preparing", True, True), "verify")
        self.assertEqual(gw.preparing_emergency_decision("ready", True, True), "verify")
        for status, present, matches in (("ready", False, True),
                                         ("retiring", True, True),
                                         ("preparing", True, False)):
            with self.subTest(status=status, present=present, matches=matches):
                with self.assertRaises(gw.Refused):
                    gw.preparing_emergency_decision(status, present, matches)

    def test_same_boot_emergency_owner_nonce_is_exact_and_unforgeable(self):
        cfg = self.load()
        original_read_text = Path.read_text
        def boot_text(path, *args, **kwargs):
            if str(path) == "/proc/sys/kernel/random/boot_id":
                return "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n"
            return original_read_text(path, *args, **kwargs)
        with mock.patch.object(gw, "emergency_rules", return_value="closed emergency"), \
             mock.patch.object(gw, "read_root_file", return_value=b"owned source"), \
             mock.patch.object(gw.Path, "read_text", boot_text), \
             mock.patch.object(gw.secrets, "token_hex", return_value="a" * 32):
            row = gw.emergency_intent(cfg, "preparing", state_digest="b" * 64)
            self.assertEqual(row["nonce"], "a" * 32)
            with self.assertRaisesRegex(gw.Refused, "nonce malformed"):
                gw.emergency_intent(cfg, "preparing", nonce="foreign")
            with mock.patch.object(gw, "EMERGENCY_INTENT", self.root / "emergency.json"):
                (self.root / "emergency.json").write_text(json.dumps(row))
                def read(path, _limit):
                    if path == gw.EMERGENCY_INTENT:
                        return json.dumps(row).encode()
                    return b"owned source"
                with mock.patch.object(gw, "read_root_file", side_effect=read):
                    self.assertEqual(gw.read_emergency_intent(cfg), row)
                    row["nonce"] = "foreign"
                    with self.assertRaises(gw.Refused):
                        gw.read_emergency_intent(cfg)

    def test_same_boot_emergency_recovery_journals_before_load_and_proves_twice(self):
        cfg = self.load()
        intent = self.root / "emergency.json"
        events = []
        raw = b'{"status":"preparing_closed"}'
        def journal(_path, row):
            events.append(("journal", row["status"]))
            intent.write_text(json.dumps(row))
        def kernel(*args, **kwargs):
            events.append(("kernel", args, kwargs.get("input_text")))
        with mock.patch.object(gw, "EMERGENCY_INTENT", intent), \
             mock.patch.object(gw, "table_exists", return_value=False), \
             mock.patch.object(gw, "emergency_intent", return_value={
                 "status": "preparing", "state_sha256": hashlib.sha256(raw).hexdigest()}), \
             mock.patch.object(gw, "emergency_rules", return_value="closed emergency"), \
             mock.patch.object(gw, "write_state", side_effect=journal), \
             mock.patch.object(gw, "emergency_policy_pair", side_effect=lambda _cfg: events.append(("proof",))), \
             mock.patch.object(gw, "run", side_effect=kernel):
            gw.reconcile_preparing_emergency(cfg, raw)
        self.assertEqual(events, [("journal", "preparing"),
                                  ("kernel", ("nft", "-f", "-"), "closed emergency"),
                                  ("proof",), ("journal", "ready"), ("proof",)])

    def test_same_boot_emergency_recovery_never_adopts_unowned_or_drifted_table(self):
        cfg = self.load()
        intent = self.root / "emergency.json"
        raw = b'{"status":"preparing_closed"}'
        with mock.patch.object(gw, "EMERGENCY_INTENT", intent), \
             mock.patch.object(gw, "table_exists", return_value=True), \
             mock.patch.object(gw, "run") as kernel:
            with self.assertRaisesRegex(gw.Refused, "lacks an owned"):
                gw.reconcile_preparing_emergency(cfg, raw)
            kernel.assert_not_called()
        intent.write_text("{}")
        with mock.patch.object(gw, "EMERGENCY_INTENT", intent), \
             mock.patch.object(gw, "table_exists", return_value=True), \
             mock.patch.object(gw, "read_emergency_intent", return_value={
                 "status": "ready", "state_sha256": "0" * 64}), \
             mock.patch.object(gw, "emergency_policy_pair") as proof, \
             mock.patch.object(gw, "run") as kernel:
            with self.assertRaisesRegex(gw.Refused, "does not match"):
                gw.reconcile_preparing_emergency(cfg, raw)
            proof.assert_not_called()
            kernel.assert_not_called()

    def test_same_boot_closed_transition_requires_exact_policy_at_each_crash_phase(self):
        cfg = dict(self.load(), status="closed", policy_sha256="a" * 64)
        raw = b'{"status":"closed"}'
        old_digest = "b" * 64
        cases = (("ready", True, True), ("retiring", True, True),
                 ("retiring", False, True), ("ready", False, False),
                 ("preparing", True, False), ("preparing", False, False))
        for phase, present, allowed in cases:
            with self.subTest(phase=phase, present=present):
                events = []
                with mock.patch.object(gw, "read_emergency_intent", return_value={
                         "status": phase, "state_sha256": old_digest}), \
                     mock.patch.object(gw, "table_exists", return_value=present), \
                     mock.patch.object(gw, "emergency_policy_pair",
                                       side_effect=lambda _cfg: events.append("emergency")), \
                     mock.patch.object(gw, "closed_policy_pair",
                                       side_effect=lambda _cfg, **_kw: events.append("closed")):
                    if allowed:
                        gw.reconcile_closed_emergency(cfg, raw)
                        self.assertEqual(events, (["emergency"] if present else []) + ["closed"])
                    else:
                        with self.assertRaises(gw.Refused):
                            gw.reconcile_closed_emergency(cfg, raw)
                        self.assertEqual(events, [])

    def test_same_boot_retirement_after_delete_proves_closed_before_archiving(self):
        cfg = dict(self.load(), status="closed", policy_sha256="a" * 64)
        intent = self.root / "emergency.json"
        intent.write_text("owned")
        events = []
        with mock.patch.object(gw, "EMERGENCY_INTENT", intent), \
             mock.patch.object(gw, "table_exists", return_value=False), \
             mock.patch.object(gw, "read_emergency_intent", return_value={"status": "retiring"}), \
             mock.patch.object(gw, "closed_policy_pair",
                               side_effect=lambda _cfg: events.append("closed")), \
             mock.patch.object(gw, "archive_emergency_intent",
                               side_effect=lambda _tag: events.append("archive")):
            gw.retire_emergency(cfg)
        self.assertEqual(events, ["closed", "archive"])

    def test_cold_boot_rebuild_archives_old_grant_before_new_closed_state(self):
        cfg = dict(self.load(), status="active", owner_boot_id="a" * 36,
                   lease_boot_id="a" * 36, lease_until_monotonic_ns=123,
                   sysctl_baseline={"lan0.rp_filter": "1"},
                   source_hashes={"source": "a" * 64},
                   physical_anchors={"lan0": {"physical_leaves": ["pci"]}})
        state = self.root / "gateway-state.json"
        gw.write_state(state, cfg)
        old_raw = state.read_bytes()
        nonce = "b" * 32
        intent_path = self.root / "boot-recovery.json"
        events = []
        original_read_text = Path.read_text
        def boot_text(path, *args, **kwargs):
            if str(path) == "/proc/sys/kernel/random/boot_id":
                return "cccccccc-cccc-cccc-cccc-cccccccccccc\n"
            return original_read_text(path, *args, **kwargs)
        def kernel(*args, **kwargs):
            events.append(("nft", args, kwargs.get("input_text", "")))
            return ""
        with mock.patch.object(gw, "STATE", state), \
             mock.patch.object(gw, "BOOT_RECOVERY_INTENT", intent_path), \
             mock.patch.object(gw.Path, "read_text", boot_text), \
             mock.patch.object(gw, "require_client_egress_guard"), \
             mock.patch.object(gw, "cold_boot_state_admission", return_value=({
                 "nonce": nonce, "state_sha256": hashlib.sha256(old_raw).hexdigest()},
                 {"lan0": {"ifindex": 27}})), \
             mock.patch.object(gw, "generation", return_value={"ifindex": 27}), \
             mock.patch.object(gw, "table_exists", return_value=False), \
             mock.patch.object(gw, "policy_projection", return_value="d" * 64), \
             mock.patch.object(gw, "port_guard_projection", return_value="c" * 64), \
             mock.patch.object(gw, "closed_policy_pair",
                               side_effect=lambda _cfg, **_kw: events.append(("closed",))), \
             mock.patch.object(gw, "rebind_cold_stage_journals",
                               side_effect=lambda _cfg: events.append(("stages",))), \
             mock.patch.object(gw, "refresh_cold_private_view",
                               side_effect=lambda _cfg: events.append(("view",))), \
             mock.patch.object(gw, "cold_boot_retirement_admission"), \
             mock.patch.object(gw, "retire_emergency",
                               side_effect=lambda _cfg: events.append(("retire",))), \
             mock.patch.object(gw, "run", side_effect=kernel):
            gw.recover_cold_boot(state)
        archive = gw.boot_archive_path(nonce) if gw.STATE == state else state.with_name(
            state.name + ".prior-boot." + nonce)
        self.assertEqual(archive.read_bytes(), old_raw)
        after = json.loads(state.read_text())
        self.assertEqual(after["status"], "closed")
        self.assertEqual(after["owner_boot_id"], "cccccccc-cccc-cccc-cccc-cccccccccccc")
        self.assertEqual(after["policy_sha256"], "d" * 64)
        self.assertEqual(after["boot_recovered_from_sha256"], hashlib.sha256(old_raw).hexdigest())
        for key in ("lease_boot_id", "lease_until_monotonic_ns", "sysctl_baseline"):
            self.assertNotIn(key, after)
        self.assertEqual([event[0] for event in events], ["nft", "closed", "closed", "stages", "view", "retire"])
        # A crash after the atomic nft batch but before the state replace
        # resumes through exact readback and must not add a second table.
        state.write_bytes(old_raw)
        with mock.patch.object(gw, "STATE", state), \
             mock.patch.object(gw, "BOOT_RECOVERY_INTENT", intent_path), \
             mock.patch.object(gw.Path, "read_text", boot_text), \
             mock.patch.object(gw, "require_client_egress_guard"), \
             mock.patch.object(gw, "cold_boot_state_admission", return_value=({
                 "nonce": nonce, "state_sha256": hashlib.sha256(old_raw).hexdigest()},
                 {"lan0": {"ifindex": 27}})), \
             mock.patch.object(gw, "generation", return_value={"ifindex": 27}), \
             mock.patch.object(gw, "table_exists", return_value=True), \
             mock.patch.object(gw, "policy_projection", return_value="d" * 64), \
             mock.patch.object(gw, "port_guard_projection", return_value="c" * 64), \
             mock.patch.object(gw, "closed_policy_pair"), \
             mock.patch.object(gw, "rebind_cold_stage_journals"), \
             mock.patch.object(gw, "refresh_cold_private_view"), \
             mock.patch.object(gw, "cold_boot_retirement_admission"), \
             mock.patch.object(gw, "retire_emergency"), \
             mock.patch.object(gw, "retire_boot_recovery_record"), \
             mock.patch.object(gw, "run") as kernel:
            gw.write_state(intent_path, gw.boot_recovery_record(cfg, old_raw, nonce,
                                                                  "preparing"))
            gw.recover_cold_boot(state)
            kernel.assert_not_called()
        self.assertEqual(json.loads(state.read_text())["status"], "closed")

    def test_cold_boot_refuses_old_marked_route_and_changed_sysctl(self):
        anchor = {"name": "lan0", "origin": "physical", "physical_leaves": ["pci"]}
        cfg = dict(self.load(), status="active", config_path=str(self.path),
                   owner_boot_id="a" * 36, source_hashes={"s": "a" * 64},
                   generations={"lan0": {"ifindex": 27}},
                   physical_anchors={"lan0": anchor},
                   sysctl_baseline={"lan0.rp_filter": "1"})
        raw = json.dumps(cfg).encode()
        sysctl = self.root / "rp_filter"
        sysctl.write_text("1\n")
        expected = {key: cfg[key] for key in
                    ("schema", "lan", "listen_port", "client_config", "ip_families")}
        with mock.patch.object(gw, "CONFIG_PATH", self.path), \
             mock.patch.object(gw, "source_hashes", return_value=cfg["source_hashes"]), \
             mock.patch.object(gw, "config", return_value=expected), \
             mock.patch.object(gw, "generation", return_value={"ifindex": 27}), \
             mock.patch.object(gw, "stable_lan_topology", return_value=anchor), \
             mock.patch.object(gw, "read_emergency_intent", return_value={
                 "status": "ready", "state_sha256": hashlib.sha256(raw).hexdigest()}), \
             mock.patch.object(gw, "table_exists", return_value=True), \
             mock.patch.object(gw, "emergency_policy_pair"), \
             mock.patch.object(gw, "admit_lan_interfaces"), \
             mock.patch.object(gw, "sysctl_paths", return_value={"lan0.rp_filter": sysctl}), \
             mock.patch.object(gw, "route_readback", return_value=("", "")) as route:
            self.assertEqual(gw.cold_boot_state_admission(
                cfg, raw, "cccccccc-cccc-cccc-cccc-cccccccccccc")[0]["status"], "ready")
            route.return_value = ("14514: from all fwmark 0xb14 lookup 45014", "")
            with self.assertRaisesRegex(gw.Refused, "marked routing"):
                gw.cold_boot_state_admission(cfg, raw, "cccccccc-cccc-cccc-cccc-cccccccccccc")
            route.return_value = ("", "")
            sysctl.write_text("2\n")
            with self.assertRaisesRegex(gw.Refused, "sysctl baseline"):
                gw.cold_boot_state_admission(cfg, raw, "cccccccc-cccc-cccc-cccc-cccccccccccc")

    def test_cold_boot_rebinds_new_kernel_generation_only_for_same_physical_anchor(self):
        loaded = self.load()
        sysroot = self.root.resolve() / "sys"
        physical = sysroot / "devices/pci0000:00/0000:00:01.0"
        net = physical / "net/lan0"
        net.mkdir(parents=True)
        klass = sysroot / "class/net"
        klass.mkdir(parents=True)
        (klass / "lan0").symlink_to(net, target_is_directory=True)
        (net / "device").symlink_to(physical, target_is_directory=True)
        address = "02:11:22:33:44:55"
        def observed(*args, **_kwargs):
            if args[:4] == ("ip", "-j", "-d", "link"):
                return json.dumps([{"ifname": "lan0", "address": address,
                                    "link_type": "ether", "linkinfo": {}}])
            if args[:3] == ("ip", "-j", "addr"):
                return json.dumps([{"ifname": "lan0", "addr_info": [{
                    "family": "inet", "local": "10.20.30.1", "prefixlen": 24,
                    "scope": "global"}]}])
            self.fail(f"unexpected topology call: {args}")
        with mock.patch.object(gw, "SYS_CLASS_NET", klass), \
             mock.patch.object(gw, "SYS_DEVICES", sysroot / "devices"), \
             mock.patch.object(gw, "run", side_effect=observed):
            anchor = gw.stable_lan_topology("lan0")
            self.assertEqual(anchor["physical_leaves"], [str(physical)])
            cfg = dict(loaded, status="closed", config_path=str(self.path),
                       owner_boot_id="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                       source_hashes={"s": "a" * 64},
                       physical_anchors={"lan0": anchor},
                       generations={"lan0": {"ifindex": 17, "sysfs_inode": 100}})
            raw = json.dumps(cfg).encode()
            cfg = json.loads(raw)  # The protected controller reads durable JSON.
            expected = {key: cfg[key] for key in
                        ("schema", "lan", "listen_port", "client_config", "ip_families")}
            new_generation = {"ifindex": 42, "sysfs_inode": 300}
            with mock.patch.object(gw, "CONFIG_PATH", self.path), \
                 mock.patch.object(gw, "source_hashes", return_value=cfg["source_hashes"]), \
                 mock.patch.object(gw, "config", return_value=expected), \
                 mock.patch.object(gw, "generation", return_value=new_generation), \
                 mock.patch.object(gw, "read_emergency_intent", return_value={
                     "status": "ready", "state_sha256": hashlib.sha256(raw).hexdigest()}), \
                 mock.patch.object(gw, "table_exists", return_value=True), \
                 mock.patch.object(gw, "emergency_policy_pair"), \
                 mock.patch.object(gw, "admit_lan_interfaces"), \
                 mock.patch.object(gw, "route_readback", return_value=("", "")):
                self.assertEqual(gw.cold_boot_state_admission(
                    cfg, raw, "cccccccc-cccc-cccc-cccc-cccccccccccc")[1],
                    {"lan0": new_generation})
                address = "02:11:22:33:44:66"
                with self.assertRaisesRegex(gw.Refused, "topology changed"):
                    gw.cold_boot_state_admission(cfg, raw, "cccccccc-cccc-cccc-cccc-cccccccccccc")
            address = "02:11:22:33:44:55"
            (net / "device").unlink()
            self.assertEqual(gw.stable_lan_topology("lan0")["physical_leaves"], [])

    def test_cold_boot_rebinds_source_owned_virtual_bridge_and_veth(self):
        loaded = self.load()
        sysroot = self.root.resolve() / "sys"
        virtual = sysroot / "devices/virtual/net"
        bridge = virtual / "lan0"
        port = virtual / "lanport"
        bridge.mkdir(parents=True)
        port.mkdir()
        (bridge / "brif").mkdir()
        (bridge / "brif/lanport").touch()
        klass = sysroot / "class/net"
        klass.mkdir(parents=True)
        (klass / "lan0").symlink_to(bridge, target_is_directory=True)
        (klass / "lanport").symlink_to(port, target_is_directory=True)
        observed_links = {
            "lan0": {"ifname": "lan0", "address": "02:11:22:33:44:55",
                     "link_type": "ether", "linkinfo": {"info_kind": "bridge"}},
            "lanport": {"ifname": "lanport", "address": "02:aa:bb:cc:dd:ee",
                        "link_type": "ether", "linkinfo": {"info_kind": "veth"}},
        }
        observed_addrs = {
            "lan0": [{"family": "inet", "local": "10.20.30.1",
                      "prefixlen": 24, "scope": "global"}],
            "lanport": [],
        }
        def observed(*args, **_kwargs):
            if args[:4] == ("ip", "-j", "-d", "link"):
                return json.dumps([observed_links[args[-1]]])
            if args[:3] == ("ip", "-j", "addr"):
                name = args[-1]
                return json.dumps([{"ifname": name, "addr_info": observed_addrs[name]}])
            self.fail(f"unexpected topology call: {args}")
        with mock.patch.object(gw, "SYS_CLASS_NET", klass), \
             mock.patch.object(gw, "SYS_DEVICES", sysroot / "devices"), \
             mock.patch.object(gw, "run", side_effect=observed):
            anchor = gw.stable_lan_topology("lan0")
            self.assertEqual(anchor["origin"], "virtual")
            self.assertEqual(anchor["physical_leaves"], [])
            self.assertEqual(anchor["members"]["lanport"]["kind"], "veth")
            cfg = dict(loaded, status="closed", config_path=str(self.path),
                       owner_boot_id="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                       source_hashes={"s": "a" * 64},
                       physical_anchors={"lan0": anchor},
                       generations={"lan0": {"ifindex": 17, "sysfs_inode": 100}})
            raw = json.dumps(cfg).encode()
            cfg = json.loads(raw)  # Exercise the exact persisted address shape.
            self.assertEqual(cfg["physical_anchors"]["lan0"]["addresses"],
                             [["inet", "10.20.30.1", 24, "global"]])
            expected = {key: cfg[key] for key in
                        ("schema", "lan", "listen_port", "client_config", "ip_families")}
            generation = {"ifindex": 42, "sysfs_inode": 300}
            with mock.patch.object(gw, "CONFIG_PATH", self.path), \
                 mock.patch.object(gw, "source_hashes", return_value=cfg["source_hashes"]), \
                 mock.patch.object(gw, "config", return_value=expected), \
                 mock.patch.object(gw, "generation", return_value=generation), \
                 mock.patch.object(gw, "read_emergency_intent", return_value={
                     "status": "ready", "state_sha256": hashlib.sha256(raw).hexdigest()}), \
                 mock.patch.object(gw, "table_exists", return_value=True), \
                 mock.patch.object(gw, "emergency_policy_pair"), \
                 mock.patch.object(gw, "admit_lan_interfaces"), \
                 mock.patch.object(gw, "route_readback", return_value=("", "")):
                self.assertEqual(gw.cold_boot_state_admission(
                    cfg, raw, "cccccccc-cccc-cccc-cccc-cccccccccccc")[1],
                    {"lan0": generation})
                for name, field, changed in (
                    ("lan0", "address", "02:11:22:33:44:66"),
                    ("lan0", "link_type", "none"),
                    ("lan0", "linkinfo", {"info_kind": "veth"}),
                    ("lanport", "address", "02:aa:bb:cc:dd:ef"),
                ):
                    before = observed_links[name][field]
                    observed_links[name][field] = changed
                    with self.assertRaisesRegex(gw.Refused, "source topology changed"):
                        gw.cold_boot_state_admission(
                            cfg, raw, "cccccccc-cccc-cccc-cccc-cccccccccccc")
                    observed_links[name][field] = before
                (bridge / "brif/lanport").unlink()
                with self.assertRaisesRegex(gw.Refused, "source topology changed"):
                    gw.cold_boot_state_admission(
                        cfg, raw, "cccccccc-cccc-cccc-cccc-cccccccccccc")
                (bridge / "brif/lanport").touch()
                observed_addrs["lan0"][0]["local"] = "10.20.30.2"
                with self.assertRaisesRegex(gw.Refused, "source topology changed"):
                    gw.cold_boot_state_admission(
                        cfg, raw, "cccccccc-cccc-cccc-cccc-cccccccccccc")
                observed_addrs["lan0"][0]["local"] = "10.20.30.1"
                cfg["source_hashes"] = {"s": "b" * 64}
                with self.assertRaisesRegex(gw.Refused, "owner, source or topology changed"):
                    gw.cold_boot_state_admission(
                        cfg, raw, "cccccccc-cccc-cccc-cccc-cccccccccccc")

    def test_virtual_non_ethernet_hardware_address_scope_is_not_six_octets(self):
        sysroot = self.root.resolve() / "sys"
        virtual = sysroot / "devices/virtual/net/tun0"
        virtual.mkdir(parents=True)
        klass = sysroot / "class/net"
        klass.mkdir(parents=True)
        (klass / "tun0").symlink_to(virtual, target_is_directory=True)
        address = ""
        def observed(*args, **_kwargs):
            if args[:4] == ("ip", "-j", "-d", "link"):
                return json.dumps([{"ifname": "tun0", "address": address,
                                    "link_type": "none", "linkinfo": {"info_kind": "tun"}}])
            if args[:3] == ("ip", "-j", "addr"):
                return json.dumps([{"ifname": "tun0", "addr_info": [{
                    "family": "inet", "local": "10.20.30.1", "prefixlen": 24,
                    "scope": "global"}]}])
            self.fail(f"unexpected topology call: {args}")
        with mock.patch.object(gw, "SYS_CLASS_NET", klass), \
             mock.patch.object(gw, "SYS_DEVICES", sysroot / "devices"), \
             mock.patch.object(gw, "run", side_effect=observed):
            self.assertEqual(gw.stable_lan_topology("tun0")["mac"], "")
            address = ":".join(["02"] * 20)
            self.assertEqual(gw.stable_lan_topology("tun0")["mac"], address)
            address = ":".join(["02"] * 33)
            with self.assertRaisesRegex(gw.Refused, "hardware address"):
                gw.stable_lan_topology("tun0")

    def test_apply_persists_virtual_only_anchor_before_closed_policy(self):
        self.path.write_text(json.dumps(self.data))
        state = self.root / "gateway-state.json"
        virtual = self.root.resolve() / "sys/devices/virtual/net/lan0"
        anchor = {"name": "lan0", "origin": "virtual",
                  "sysfs_path": str(virtual), "physical_leaves": [],
                  "mac": "02:11:22:33:44:55", "kind": "bridge",
                  "link_type": "ether", "addresses": [], "members": {}}
        original_read_text = Path.read_text
        def boot_text(path, *args, **kwargs):
            if str(path) == "/proc/sys/kernel/random/boot_id":
                return "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n"
            return original_read_text(path, *args, **kwargs)
        with mock.patch.object(gw, "SYS_DEVICES", self.root.resolve() / "sys/devices"), \
             mock.patch.object(gw.Path, "read_text", boot_text), \
             mock.patch.object(gw, "admit_dedicated_host"), \
             mock.patch.object(gw, "require_client_egress_guard"), \
             mock.patch.object(gw, "table_exists", return_value=False), \
             mock.patch.object(gw, "admit_lan_interfaces"), \
             mock.patch.object(gw, "generation", return_value={"ifindex": 27}), \
             mock.patch.object(gw, "stable_lan_topology", return_value=anchor), \
             mock.patch.object(gw, "source_hashes", return_value={"s": "a" * 64}), \
             mock.patch.object(gw, "BOOT_RECOVERY_INTENT", self.root / "no-boot-intent"), \
             mock.patch.object(gw, "policy_projection", return_value="b" * 64), \
             mock.patch.object(gw, "port_guard_projection", return_value="c" * 64), \
             mock.patch.object(gw, "run", return_value="") as run:
            gw.apply(self.path, state)
            self.assertEqual(json.loads(state.read_text())["physical_anchors"],
                             {"lan0": anchor})
            self.assertEqual(json.loads(state.read_text())["status"], "closed")
            self.assertEqual(run.call_args.args[:3], ("nft", "-f", "-"))

    def test_cold_boot_retirement_refuses_post_admission_address_or_member_change(self):
        self.path.write_text(json.dumps(self.data))
        sysroot = self.root.resolve() / "sys"
        virtual = sysroot / "devices/virtual/net"
        bridge, port = virtual / "lan0", virtual / "lanport"
        bridge.mkdir(parents=True)
        port.mkdir()
        (bridge / "brif").mkdir()
        member = bridge / "brif/lanport"
        member.touch()
        klass = sysroot / "class/net"
        klass.mkdir(parents=True)
        (klass / "lan0").symlink_to(bridge, target_is_directory=True)
        (klass / "lanport").symlink_to(port, target_is_directory=True)
        current_ip = ["10.20.30.1"]
        def observed(*args, **_kwargs):
            if args[:4] == ("ip", "-j", "-d", "link"):
                name = args[-1]
                return json.dumps([{"ifname": name,
                                    "address": "02:11:22:33:44:55" if name == "lan0"
                                    else "02:aa:bb:cc:dd:ee", "link_type": "ether",
                                    "linkinfo": {"info_kind": "bridge" if name == "lan0"
                                                 else "veth"}}])
            if args[:3] == ("ip", "-j", "addr"):
                name = args[-1]
                rows = ([{"family": "inet", "local": current_ip[0],
                          "prefixlen": 24, "scope": "global"}]
                        if name == "lan0" else [])
                return json.dumps([{"ifname": name, "addr_info": rows}])
            if args == ("ip", "-j", "-4", "route", "show", "default"):
                return '[{"dev":"wan0"}]'
            if args == ("ip", "-j", "-4", "addr", "show", "dev", "lan0"):
                return json.dumps([{"addr_info": [{"family": "inet",
                                  "local": current_ip[0]}]}])
            if args[:3] == ("nft", "-f", "-"):
                return ""
            self.fail(f"unexpected cut command: {args}")
        boot = "cccccccc-cccc-cccc-cccc-cccccccccccc"
        old_boot = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        original_read_text = Path.read_text
        def boot_text(path, *args, **kwargs):
            if str(path) == "/proc/sys/kernel/random/boot_id":
                return boot + "\n"
            return original_read_text(path, *args, **kwargs)
        with mock.patch.object(gw, "SYS_CLASS_NET", klass), \
             mock.patch.object(gw, "SYS_DEVICES", sysroot / "devices"), \
             mock.patch.object(gw, "run", side_effect=observed), \
             mock.patch.object(gw.Path, "read_text", boot_text), \
             mock.patch.object(gw, "source_hashes", return_value={"s": "a" * 64}), \
             mock.patch.object(gw, "config", return_value={
                 "schema": 1, "lan": [{"interface": "lan0",
                                       "client_cidrs": ["10.20.30.0/24"]}],
                 "listen_port": 15080, "client_config": str(self.client),
                 "ip_families": ["ipv4"]}), \
             mock.patch.object(gw, "CONFIG_PATH", self.path), \
             mock.patch.object(gw, "generation", return_value={"ifindex": 42}):
            anchor = gw.stable_lan_topology("lan0")
            base = dict(self.load(), status="closed", config_path=str(self.path),
                        owner_boot_id=old_boot, source_hashes={"s": "a" * 64},
                        physical_anchors={"lan0": anchor},
                        generations={"lan0": {"ifindex": 17}})
            for changed in ("address", "member"):
                with self.subTest(changed=changed):
                    current_ip[0] = "10.20.30.1"
                    if not member.exists(): member.touch()
                    state = self.root / ("state-" + changed + ".json")
                    gw.write_state(state, base)
                    old_raw = state.read_bytes()
                    archive = self.root / ("archive-" + changed + ".json")
                    archive.write_bytes(old_raw)
                    intent = self.root / ("intent-" + changed + ".json")
                    nonce = "b" * 32
                    def first_admission(cfg, raw, _boot):
                        self.assertEqual(raw, old_raw)
                        gw.source_owned_lan_anchors(cfg)
                        gw.admit_lan_interfaces(cfg)
                        return ({"nonce": nonce,
                                 "state_sha256": hashlib.sha256(raw).hexdigest()},
                                {"lan0": {"ifindex": 42}})
                    def mutate(_cfg):
                        if changed == "address":
                            current_ip[0] = "10.20.30.2"
                        else:
                            member.unlink()
                    with ExitStack() as stack:
                        stack.enter_context(mock.patch.object(gw, "BOOT_RECOVERY_INTENT", intent))
                        stack.enter_context(mock.patch.object(gw, "require_client_egress_guard"))
                        stack.enter_context(mock.patch.object(
                            gw, "cold_boot_state_admission", side_effect=first_admission))
                        stack.enter_context(mock.patch.object(
                            gw, "preserve_prior_boot_state", return_value=archive))
                        stack.enter_context(mock.patch.object(gw, "table_exists", return_value=False))
                        stack.enter_context(mock.patch.object(
                            gw, "boot_recovery_record", return_value={"status": "preparing"}))
                        stack.enter_context(mock.patch.object(
                            gw, "read_boot_recovery_record", return_value={"status": "preparing"}))
                        stack.enter_context(mock.patch.object(gw, "closed_rules", return_value="closed"))
                        stack.enter_context(mock.patch.object(
                            gw, "policy_projection", return_value="d" * 64))
                        stack.enter_context(mock.patch.object(
                            gw, "port_guard_projection", return_value="e" * 64))
                        stack.enter_context(mock.patch.object(gw, "closed_policy_pair"))
                        stack.enter_context(mock.patch.object(gw, "rebind_cold_stage_journals"))
                        stack.enter_context(mock.patch.object(
                            gw, "refresh_cold_private_view", side_effect=mutate))
                        retire = stack.enter_context(mock.patch.object(gw, "retire_emergency"))
                        with self.assertRaisesRegex(gw.Refused, "source topology changed"):
                            gw.recover_cold_boot(state)
                        retire.assert_not_called()
                    self.assertEqual(json.loads(state.read_text())["status"], "closed")
            # A current-boot CLOSED retry has the same final topology gate.
            current_ip[0] = "10.20.30.1"
            member.touch()
            retry = dict(base, owner_boot_id=boot,
                         generations={"lan0": {"ifindex": 42}})
            state = self.root / "retry.json"
            gw.write_state(state, retry)
            with mock.patch.object(gw, "closed_policy_pair",
                                   side_effect=lambda *_a, **_kw: member.unlink()), \
                 mock.patch.object(gw, "table_exists", return_value=False), \
                 mock.patch.object(gw, "retire_emergency") as retire:
                with self.assertRaisesRegex(gw.Refused, "source topology changed"):
                    gw.recover_cold_boot(state)
                retire.assert_not_called()

    def test_cold_boot_existing_table_without_prior_load_intent_refuses(self):
        cfg = dict(self.load(), status="closed", owner_boot_id="a" * 36,
                   source_hashes={"source": "a" * 64})
        state = self.root / "gateway-state.json"
        gw.write_state(state, cfg)
        raw = state.read_bytes()
        nonce = "b" * 32
        intent = self.root / "boot-recovery.json"
        original_read_text = Path.read_text
        def boot_text(path, *args, **kwargs):
            if str(path) == "/proc/sys/kernel/random/boot_id":
                return "cccccccc-cccc-cccc-cccc-cccccccccccc\n"
            return original_read_text(path, *args, **kwargs)
        with mock.patch.object(gw, "STATE", state), \
             mock.patch.object(gw, "BOOT_RECOVERY_INTENT", intent), \
             mock.patch.object(gw.Path, "read_text", boot_text), \
             mock.patch.object(gw, "require_client_egress_guard"), \
             mock.patch.object(gw, "cold_boot_state_admission", return_value=({
                 "nonce": nonce, "state_sha256": hashlib.sha256(raw).hexdigest()},
                 {"lan0": {"ifindex": 27}})), \
             mock.patch.object(gw, "table_exists", return_value=True), \
             mock.patch.object(gw, "run") as kernel:
            with self.assertRaisesRegex(gw.Refused, "predates boot recovery intent"):
                gw.recover_cold_boot(state)
            kernel.assert_not_called()
            self.assertFalse(intent.exists())
            row = gw.boot_recovery_record(cfg, raw, nonce, "preparing")
            row["closed_rules_sha256"] = "0" * 64
            gw.write_state(intent, row)
            with self.assertRaisesRegex(gw.Refused, "intent source or phase changed"):
                gw.recover_cold_boot(state)
            kernel.assert_not_called()

    def test_cold_boot_refreshes_old_active_private_view_before_actor(self):
        cfg = dict(self.load(), status="closed",
                   owner_boot_id="cccccccc-cccc-cccc-cccc-cccccccccccc",
                   boot_recovery_nonce="b" * 32)
        journal = self.root / "private-view.json"
        view = self.root / "private-view"
        view.mkdir()
        journal.write_text(json.dumps({"status": "ready", "boot_id": "a" * 36}))
        payload = b'{"status":"closed"}'
        digest = hashlib.sha256(payload).hexdigest()
        events = []
        original_read_text = Path.read_text
        def boot_text(path, *args, **kwargs):
            if str(path) == "/proc/sys/kernel/random/boot_id":
                return "cccccccc-cccc-cccc-cccc-cccccccccccc\n"
            return original_read_text(path, *args, **kwargs)
        def archive():
            events.append("archive")
            view.rmdir()
            journal.write_text(json.dumps({"status": "retired", "boot_id": "a" * 36}))
        def stage(_cfg):
            events.append("stage")
            view.mkdir()
            journal.write_text(json.dumps({"status": "ready", "boot_id": cfg["owner_boot_id"]}))
        with mock.patch.object(gw, "VIEW_JOURNAL", journal), \
             mock.patch.object(gw, "VIEW_ROOT", view), \
             mock.patch.object(gw.Path, "read_text", boot_text), \
             mock.patch.object(gw, "archive_private_view", side_effect=archive), \
             mock.patch.object(gw, "stage_private_view", side_effect=stage), \
             mock.patch.object(gw, "verify_private_view", return_value={
                 "members": {"gateway-b14.json": {"view_sha256": digest}}}), \
             mock.patch.object(gw, "private_view_payloads", return_value=(
                 {"gateway-b14.json": payload}, {})):
            gw.refresh_cold_private_view(cfg)
        self.assertEqual(events, ["archive", "stage"])
        self.assertTrue(any(self.root.glob("private-view.json.prior-boot." + "b" * 32 + ".*")))

    def test_cold_boot_private_view_refuses_stale_copied_grant(self):
        cfg = dict(self.load(), status="closed",
                   owner_boot_id="cccccccc-cccc-cccc-cccc-cccccccccccc",
                   boot_recovery_nonce="b" * 32)
        journal = self.root / "private-view.json"
        journal.write_text(json.dumps({"status": "ready", "boot_id": cfg["owner_boot_id"]}))
        original_read_text = Path.read_text
        def boot_text(path, *args, **kwargs):
            if str(path) == "/proc/sys/kernel/random/boot_id":
                return cfg["owner_boot_id"] + "\n"
            return original_read_text(path, *args, **kwargs)
        with mock.patch.object(gw, "VIEW_JOURNAL", journal), \
             mock.patch.object(gw.Path, "read_text", boot_text), \
             mock.patch.object(gw, "verify_private_view", return_value={
                 "members": {"gateway-b14.json": {"view_sha256": "0" * 64}}}), \
             mock.patch.object(gw, "private_view_payloads", return_value=(
                 {"gateway-b14.json": b'{"status":"closed"}'}, {})):
            with self.assertRaisesRegex(gw.Refused, "stale grant state"):
                gw.refresh_cold_private_view(cfg)

    def test_cold_boot_unit_order_has_no_network_online_cycle(self):
        root = Path(__file__).parent.parent
        recovery = (root / "packaging/systemd/aegis-auto-gateway-boot-recover.service").read_text()
        authority = (root / "packaging/systemd/aegis-auto-gateway-authority.service").read_text()
        client = (root / "packaging/systemd/aegis-client-gateway-slice.conf").read_text()
        self.assertIn("Wants=network-online.target", recovery)
        self.assertIn("After=aegis-auto-gateway-boot-fence.service local-fs.target network-online.target", recovery)
        self.assertNotIn("Requires=aegis-auto-gateway-authority.service", recovery)
        self.assertIn("Requires=aegis-auto-gateway-boot-recover.service", authority)
        self.assertIn("After=network-online.target aegisgateway.slice aegis-auto-gateway-boot-recover.service", authority)
        self.assertIn("Requires=aegis-auto-gateway-authority.service", client)

    def test_cold_boot_no_state_refuses_orphan_copied_grant_view(self):
        state = self.root / "absent-state.json"
        view = self.root / "orphan-private-view"
        view.mkdir()
        journal = self.root / "view-journal.json"
        with mock.patch.object(gw, "STATE", state), \
             mock.patch.object(gw, "VIEW_ROOT", view), \
             mock.patch.object(gw, "VIEW_JOURNAL", journal), \
             mock.patch.object(gw, "VIEW_RUNTIME", self.root / "absent-runtime"), \
             mock.patch.object(gw, "CLIENT_STAGE", self.root / "absent-client-stage"), \
             mock.patch.object(gw, "IDENTITY_STAGE", self.root / "absent-identity-stage"), \
             mock.patch.object(gw, "EMERGENCY_INTENT", self.root / "absent-emergency"), \
             mock.patch.object(gw, "BOOT_RECOVERY_INTENT", self.root / "absent-recovery"), \
             mock.patch.object(gw, "table_exists", return_value=False), \
             mock.patch.object(gw, "boot_recover_pid1_self"), \
             mock.patch.object(gw.os, "geteuid", return_value=0), \
             mock.patch.object(gw.sys, "argv", ["gateway", "boot-recover"]):
            with self.assertRaisesRegex(gw.Refused, "ownerless stage or policy"):
                gw.main()
            view.rmdir()
            journal.write_text('{"status":"ready"}')
            with self.assertRaises(gw.Refused):
                gw.main()

    def test_cold_boot_rebinds_only_exact_staged_unit_journals(self):
        self.rebind_staged_journals((1, 2, 3, ["identity.json"]))

    def test_cold_boot_rebinds_after_identity_writer_moved_directory_ctime(self):
        # KVM r2e: the identity writer (bundle-render's idempotent profile pin,
        # renew --if-due) creates and removes temp entries, so the directory's
        # ctime and roster differ from the stage journal at the next boot.
        # The same physical directory (dev/inode) must still rebind fully.
        self.rebind_staged_journals((1, 2, 999, ["identity.json", "online-request.json"]))

    def rebind_staged_journals(self, live_custody):
        cfg = dict(self.load(), owner_boot_id="cccccccc-cccc-cccc-cccc-cccccccccccc",
                   boot_recovery_nonce="b" * 32)
        old = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        state = self.root / "gateway-state.json"
        archive = state.with_name(state.name + ".prior-boot." + "b" * 32)
        archive.write_text(json.dumps({"owner_boot_id": old}))
        identity_dir = self.root / "identity-units"
        client_dir = self.root / "client-units"
        identity_dir.mkdir(mode=0o755)
        client_dir.mkdir(mode=0o755)
        identity_leaf = identity_dir / "40-writepath.conf"
        client_leaf = client_dir / "40-gateway-slice.conf"
        command_leaf = client_dir / "41-gateway-config.conf"
        identity_payload = b"identity dropin"
        sandbox_payload = self.dropin_source.read_bytes()
        command_payload = b"client command"
        for path, data in ((identity_leaf, identity_payload), (client_leaf, sandbox_payload),
                           (command_leaf, command_payload)):
            path.write_bytes(data)
        identity_stage = self.root / "identity-stage.json"
        client_stage = self.root / "client-stage.json"
        baseline = {"ActiveState": "inactive"}
        baseline_proof = {"config_path": "baseline"}
        config_sha = hashlib.sha256(self.path.read_bytes()).hexdigest()
        sidecar_sha = hashlib.sha256(self.signed.read_bytes()).hexdigest()
        identity_info = identity_dir.lstat()
        client_info = client_dir.lstat()
        identity_row = {"schema": "aegis_b14_identity_stage_v1", "status": "ready",
            "boot_id": old, "identity_dir": str(self.identity), "identity_dev": 1,
            "identity_ino": 2, "identity_ctime_ns": 3, "identity_roster": ["identity.json"],
            "parent_created": False, "unit_sha256": hashlib.sha256(self.identity_unit.read_bytes()).hexdigest(),
            "dropin_sha256": hashlib.sha256(identity_payload).hexdigest(),
            "sidecar_sha256": sidecar_sha, "config_sha256": config_sha,
            "parent_dev": identity_info.st_dev, "parent_ino": identity_info.st_ino,
            "temp_name": ".b14-identity-" + "d" * 24}
        client_row = {"schema": "aegis_b14_client_stage_v1", "status": "ready",
            "boot_id": old, "parent_dev": client_info.st_dev, "parent_ino": client_info.st_ino,
            "baseline": baseline, "baseline_proof": baseline_proof,
            "unit_sha256": hashlib.sha256(self.client_unit.read_bytes()).hexdigest(),
            "sandbox_sha256": hashlib.sha256(sandbox_payload).hexdigest(),
            "command_sha256": hashlib.sha256(command_payload).hexdigest(),
            "config_sha256": config_sha, "sidecar_sha256": sidecar_sha,
            "sandbox_temp": ".b14-client-" + "e" * 24,
            "command_temp": ".b14-client-" + "f" * 24}
        gw.write_state(identity_stage, identity_row)
        gw.write_state(client_stage, client_row)
        original_lstat = Path.lstat
        def root_lstat(path, *args, **kwargs):
            found = original_lstat(path, *args, **kwargs)
            if path in (identity_dir, client_dir):
                values = list(found)
                values[4] = 0
                return os.stat_result(values)
            return found
        payloads = {identity_leaf.name: identity_payload,
                    client_leaf.name: sandbox_payload,
                    command_leaf.name: command_payload}
        def pid1(unit):
            parent = identity_dir if unit.endswith("identity.service") else client_dir
            names = [identity_leaf.name] if parent == identity_dir else sorted(
                (client_leaf.name, command_leaf.name))
            return {"DropInPaths": " ".join(str(parent / name) for name in names),
                    "NeedDaemonReload": "no"}
        with mock.patch.object(gw, "STATE", state), \
             mock.patch.object(gw, "IDENTITY_STAGE", identity_stage), \
             mock.patch.object(gw, "CLIENT_STAGE", client_stage), \
             mock.patch.object(gw, "IDENTITY_DROPIN", identity_leaf), \
             mock.patch.object(gw, "CLIENT_DROPIN", client_leaf), \
             mock.patch.object(gw, "CLIENT_CONFIG_DROPIN", command_leaf), \
             mock.patch.object(gw, "CONFIG_PATH", self.path), \
             mock.patch.object(gw, "signed_sidecar", return_value={"identity_dir": str(self.identity)}), \
             mock.patch.object(gw, "identity_directory_custody", return_value=live_custody), \
             mock.patch.object(gw, "render_identity_write_dropin", return_value=identity_payload), \
             mock.patch.object(gw, "render_gateway_client_exec_dropin", return_value=command_payload), \
             mock.patch.object(gw, "dedicated_client_baseline", return_value=baseline), \
             mock.patch.object(gw, "safe_baseline_client", return_value=baseline_proof), \
             mock.patch.object(gw, "closing_pid1_projection", side_effect=pid1), \
             mock.patch.object(gw, "staged_leaf_read", side_effect=lambda _fd, name, _dev, _lim:
                               (payloads[name], 1, 1)), \
             mock.patch.object(gw.Path, "lstat", root_lstat):
            gw.rebind_cold_stage_journals(cfg)
            self.assertEqual(json.loads(identity_stage.read_text())["boot_id"], cfg["owner_boot_id"])
            self.assertEqual(json.loads(client_stage.read_text())["boot_id"], cfg["owner_boot_id"])
            gw.rebind_cold_stage_journals(cfg)
            prior_identity = identity_stage.with_name(identity_stage.name + ".prior-boot." + "b" * 32)
            self.assertEqual(json.loads(prior_identity.read_text())["boot_id"], old)
            prior_identity.write_text("{}")
            with self.assertRaisesRegex(gw.Refused, "rebinding archive changed"):
                gw.rebind_cold_stage_journals(cfg)

    def test_interrupted_apply_refuses_unproved_route_or_changed_source(self):
        cfg = self.load()
        cfg.update({"status": "preparing_closed", "config_path": str(self.path),
                    "source_hashes": {"source": "a" * 64},
                    "generations": {"lan0": {"ifindex": 27}}})
        state = self.root / "gateway-state.json"
        state.write_text(json.dumps(cfg))
        with mock.patch.object(gw, "source_hashes", return_value={"source": "b" * 64}), \
             mock.patch.object(gw, "CONFIG_PATH", self.path), \
             mock.patch.object(gw, "run") as run:
            with self.assertRaisesRegex(gw.Refused, "source or configuration"):
                gw.recover_closed_apply(state)
            run.assert_not_called()
        with mock.patch.object(gw, "source_hashes", return_value=cfg["source_hashes"]), \
             mock.patch.object(gw, "CONFIG_PATH", self.path), \
             mock.patch.object(gw, "generation", return_value={"ifindex": 27}), \
             mock.patch.object(gw, "require_client_egress_guard"), \
             mock.patch.object(gw, "reconcile_preparing_emergency"), \
             mock.patch.object(gw, "route_readback", return_value=(
                 "14514: from all fwmark 0xb14 lookup 45014", "")), \
             mock.patch.object(gw, "run") as run:
            with self.assertRaisesRegex(gw.Refused, "marked route"):
                gw.recover_closed_apply(state)
            run.assert_not_called()

    def test_close_replaces_ingress_and_expires_reply_authority(self):
        cfg = self.load()
        closed = gw.closed_update(cfg)
        self.assertIn('flush set inet aegis_b14_gateway live_ifindex', closed)
        self.assertIn('flush chain inet aegis_b14_gateway ingress', closed)
        self.assertIn('ingress iifname "lan0" drop', closed)
        self.assertNotIn('flush chain inet aegis_b14_gateway forward', closed)

    def test_closed_policy_blocks_forward_and_dns_but_preserves_management(self):
        policy = gw.closed_rules(self.load())
        self.assertIn('iifname "lan0" udp dport 53 drop', policy)
        self.assertIn('iifname "lan0" tcp dport 53 drop', policy)
        self.assertIn('iifname "lan0" fib daddr type local return', policy)
        self.assertIn('forward iifname "lan0" drop', policy)
        self.assertNotIn('masquerade', policy)
        self.assertNotIn('accept', policy.split('forward iifname "lan0"')[-1].split('add chain')[0])

    def test_marked_local_route_precedes_linux_main(self):
        # The prior priority 45014 failed after the built-in main lookup
        # (32766): TPROXY SYNs took the ordinary route and never hit INPUT.
        self.assertLess(int(gw.RULE_PRIORITY), 32766)
        self.assertGreater(int(gw.RULE_PRIORITY), 0)
        with mock.patch.object(gw, "RULE_PRIORITY", "45014"), \
             mock.patch.object(gw, "route_readback", return_value=("", "")), \
             mock.patch.object(gw, "run") as run:
            with self.assertRaisesRegex(gw.Refused, "after main"):
                gw.prepare_route(self.load(), self.root / "state.json")
            run.assert_not_called()

    def test_admitted_policy_keeps_forward_drop_and_carries_tcp_udp_dns(self):
        cfg = self.load()
        cfg["schema"] = 2
        cfg["lan"][0]["port_scopes"] = []  # A physical LAN has no bridge members.
        cfg["generations"] = {"lan0": {"ifindex": 27}}
        cfg["physical_anchors"] = {"lan0": {"kind": "ether"}}
        closed = gw.closed_rules(cfg)
        open_transaction = gw.admitted_rules(cfg)
        self.assertIn('forward iifname "lan0" drop', closed)
        self.assertIn('flags timeout; timeout 500ms', closed)
        self.assertIn('type iface_index; flags timeout', closed)
        self.assertIn('reply ct mark 0xb14 drop', closed)
        self.assertIn('priority mangle', closed)
        self.assertIn('meta nfproto ipv6 drop', closed)
        self.assertIn('ip daddr 127.0.0.0/8 drop', closed)
        self.assertIn('ct original ip saddr { 10.20.30.0/24 }', closed)
        self.assertNotIn('flush chain inet aegis_b14_gateway forward', open_transaction)
        self.assertIn('iifname "lan0" iif 27', open_transaction)
        self.assertIn('iif @live_ifindex', open_transaction)
        self.assertIn('fib saddr . iif oif missing drop', open_transaction)
        self.assertIn('udp dport 53 ct mark set 0xb14 tproxy', open_transaction)
        self.assertIn('tcp dport 53 ct mark set 0xb14 tproxy', open_transaction)
        self.assertLess(open_transaction.index('udp dport 53 ct mark set 0xb14 tproxy'),
                        open_transaction.index('udp dport 53 drop'))
        self.assertLess(open_transaction.index('udp dport 53 drop'),
                        open_transaction.index('fib daddr type local return'))
        self.assertIn('meta l4proto tcp ct mark set 0xb14 tproxy', open_transaction)
        self.assertIn('meta l4proto udp ct mark set 0xb14 tproxy', open_transaction)
        self.assertLess(open_transaction.index('fib saddr . iif oif missing drop'),
                        open_transaction.index('udp dport 53 ct mark set'))
        self.assertIn('iifname "lan0" drop', open_transaction)
        self.assertNotIn('masquerade', open_transaction)
        self.assertIn('ip daddr 127.0.0.0/8 drop', open_transaction)
        self.assertNotIn('all.route_localnet', gw.sysctl_paths(cfg))
        self.assertIn('delete element inet aegis_b14_gateway live_ifindex { 27 }',
                      gw.renew_lease(cfg, 500))
        self.assertIn('flush set inet aegis_b14_gateway live_ifindex', gw.closed_update(cfg))

    def test_foreign_policy_drift_keeps_named_table_and_requests_emergency_deny(self):
        cfg = self.load()
        cfg["policy_sha256"] = "a" * 64
        with mock.patch.object(gw, "policy_projection", return_value="b" * 64), \
             mock.patch.object(gw, "run") as run:
            with self.assertRaises(gw.Refused):
                gw.verify_owned_policy(cfg)
            script = run.call_args.kwargs["input_text"]
            self.assertIn("add table inet aegis_b14_emergency", script)
            self.assertIn('forward iifname "lan0" drop', script)
            self.assertNotIn("flush table inet aegis_b14_gateway", script)
            self.assertNotIn("delete table inet aegis_b14_gateway", script)

    def test_emergency_fence_keeps_local_and_broadcast_before_lan_drop(self):
        script = gw.emergency_rules(self.load())
        self.assertLess(script.index('fib daddr type local return'),
                        script.index('fib daddr type broadcast return'))
        self.assertLess(script.index('fib daddr type broadcast return'),
                        script.index('ingress iifname "lan0" drop'))
        self.assertIn('forward iifname "lan0" drop', script)

    def test_policy_projection_keeps_lease_membership_and_timeout(self):
        base = {"nftables": [
            {"table": {"family": "inet", "name": gw.TABLE, "handle": 4}},
            {"element": {"family": "inet", "table": gw.TABLE,
                         "name": "live_ifindex", "elem": [
                             {"elem": {"val": 27, "timeout": 1000, "expires": 800}}]}}]}
        def digest(value):
            with mock.patch.object(gw, "run", return_value=json.dumps(value)):
                return gw.policy_projection()
        first = digest(base)
        base["nftables"][1]["element"]["elem"][0]["elem"]["expires"] = 200
        self.assertEqual(digest(base), first)
        base["nftables"][1]["element"]["elem"][0]["elem"]["timeout"] = 10000
        self.assertNotEqual(digest(base), first)
        base["nftables"][1]["element"]["elem"][0]["elem"]["val"] = 28
        self.assertNotEqual(digest(base), first)

    def test_ack_deadline_refuses_delayed_replay_boot_change_and_unbounded_value(self):
        boot = "12345678-1234-1234-1234-123456789abc"
        packet = {"boot_id": boot, "deadline_monotonic_ns": 11_000_000_000}
        with mock.patch.object(gw.Path, "read_text", return_value=boot), \
             mock.patch.object(gw.time, "monotonic_ns", return_value=9_000_000_000):
            self.assertEqual(gw.checked_ack_deadline(packet), 500)
        with mock.patch.object(gw.Path, "read_text", return_value=boot), \
             mock.patch.object(gw.time, "monotonic_ns", return_value=10_100_000_000):
            with self.assertRaises(gw.Refused):
                gw.checked_ack_deadline(packet)
        with mock.patch.object(gw.Path, "read_text", return_value="changed-boot"), \
             mock.patch.object(gw.time, "monotonic_ns", return_value=9_000_000_000):
            with self.assertRaises(gw.Refused):
                gw.checked_ack_deadline(packet)
        for bad in (True, -1, 1 << 65, 9_000_000_000 + 25 * 60 * 60 * 1_000_000_000):
            with self.subTest(bad=bad), mock.patch.object(gw.Path, "read_text", return_value=boot), \
                 mock.patch.object(gw.time, "monotonic_ns", return_value=9_000_000_000):
                with self.assertRaises(gw.Refused):
                    gw.checked_ack_deadline({**packet, "deadline_monotonic_ns": bad})


if __name__ == "__main__":
    unittest.main()
