#!/usr/bin/env python3
"""Inert B-14 uninstall admission controls; no host nft or systemd calls."""

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


SOURCE = Path(__file__).resolve().parent / "lib/aegis_installer_auto_v2.py"
spec = importlib.util.spec_from_file_location("b14_uninstall_source", SOURCE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class UninstallGate(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-b14-uninstall-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.real_path = Path
        self.owned = False
        self.emergency = False
        self.authority_active = False
        self.broker_active = False
        self.timer_active = False
        self.timer_reactivate_after_optout = False
        self.reactivate_after_optout = False
        self.started = 0
        self.view_verified = 0

        def mapped(value):
            value = str(value)
            if value.startswith(str(self.root)):
                return self.real_path(value)
            if value.startswith("/"):
                return self.root / value.lstrip("/")
            return self.real_path(value)

        def call(argv, **_kwargs):
            if argv[:3] == ["/usr/sbin/nft", "list", "tables"]:
                rows = []
                if self.owned:
                    # An owned gateway always pairs its inet table with the
                    # source-owned bridge-port table (bridge port scopes).
                    rows.append("table inet aegis_b14_gateway")
                    if not getattr(self, "unpaired", False):
                        rows.append("table bridge aegis_b14_ports")
                elif getattr(self, "orphan_ports", False):
                    rows.append("table bridge aegis_b14_ports")
                if self.emergency:
                    rows.append("table inet aegis_b14_emergency")
                return ("\n".join(rows) + "\n").encode()
            if argv[:2] == ["/usr/bin/systemctl", "start"]:
                self.started += 1
                self.state.unlink()
                view = mapped("/var/lib/aegis-install/client/gateway-b14-private-view")
                view_journal = mapped("/var/lib/aegis-install/client/gateway-b14.private-view.json")
                if view.is_dir():
                    view.rmdir()
                if view_journal.exists():
                    view_journal.unlink()
                self.owned = False
                self.authority_active = self.reactivate_after_optout
                self.broker_active = False
                self.timer_active = self.timer_reactivate_after_optout
                return b""
            raise AssertionError(argv)

        def unit(unit):
            if unit.endswith('.timer'):
                return {"LoadState": "loaded", "ActiveState": "active" if self.timer_active else "inactive"}
            active = ((unit.endswith("authority.service") and self.authority_active) or
                      (unit.endswith("sockets.service") and self.broker_active))
            return {"LoadState": "loaded", "ActiveState": "active" if active else "inactive",
                    "MainPID": "19" if active else "0", "ControlPID": "0"}

        def stopped(name):
            facts = unit(name)
            module.need(facts["ActiveState"] == "inactive")
            if not name.endswith('.timer'):
                module.need(facts["MainPID"] == "0" and facts["ControlPID"] == "0")
            return facts

        patches = (mock.patch.object(module, "Path", mapped),
                   mock.patch.object(module, "call_output", call),
                   mock.patch.object(module, "_uninstall_unit_state", unit),
                   mock.patch.object(module, "_uninstall_unit_stopped", stopped),
                   mock.patch.object(module, "_uninstall_verify_gateway_private_view",
                                     lambda _source: setattr(self, "view_verified", self.view_verified + 1)),
                   mock.patch.object(module, "bounded_root_bytes",
                                     lambda path, *_args, **_kwargs: path.read_bytes()))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.state = mapped("/var/lib/aegis-install/client/gateway-b14.json")

    schema = 1
    client_unit = "/etc/systemd/system/aegis-client.service"

    def armed(self):
        self.owned = True
        self.authority_active = True
        self.broker_active = True
        self.timer_active = True
        sidecar = "/etc/aegis/gateway-capability.json"
        bundle = "/etc/aegis/enrolled"
        identity = "/etc/aegis/identity"
        paths = [sidecar, *[bundle + "/" + name for name in
                 ("bundle.json", "outer-ca.pem", "inner-ca.pem", "device-ca.pem")],
                 identity + "/bundle-profile.sha256",
                 "/etc/aegis/gateway.json", "/etc/aegis/client.toml",
                 "/usr/local/lib/aegis/helpers/lib/aegis_gateway_control.py",
                 "/usr/local/lib/aegis/helpers/lib/aegis_gateway_enroll.py",
                 "/usr/local/lib/aegis/helpers/lib/aegis_gateway_policy_verify.py",
                 "/usr/local/lib/aegis/helpers/lib/aegis_gateway_egress.py",
                 "/usr/local/lib/aegis/helpers/lib/aegis_gateway_client_sandbox.py",
                 "/usr/local/lib/aegis/helpers/lib/aegis_gateway_socket_broker.py",
                 "/usr/local/lib/aegis/helpers/lib/aegis_toml_loader.py",
                 *["/usr/local/lib/aegis/helpers/lib/aegis_gateway_tomli/" + name
                   for name in ("__init__.py", "_parser.py", "_re.py", "_types.py", "LICENSE", "py.typed")],
                 "/usr/local/lib/aegis/helpers/lib/aegis-gateway.sysusers.conf",
                 *["/etc/systemd/system/aegis-auto-gateway-" + name + ".service"
                    for name in ("authority", "apply", "optout", "recover", "boot-recover", "sockets", "identity", "boot-fence")],
                 "/etc/systemd/system/aegis-auto-gateway-identity.timer",
                 "/etc/systemd/system/aegisgateway.slice",
                 self.client_unit,
                 "/usr/local/lib/aegis/helpers/lib/aegis-client-gateway-slice.conf",
                 "/usr/local/bin/aegis-client"]
        hashes = {}
        for index, value in enumerate(paths):
            path = module.Path(value)
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = (json.dumps({"schema": "aegis_b14_signed_gateway_v1",
                               "bundle_dir": bundle, "identity_dir": identity,
                               "device_id": "fixture", "profile_sha256": "a" * 64}).encode()
                   if value == sidecar else ("source-%d" % index).encode())
            path.write_bytes(raw)
            hashes[str(path)] = hashlib.sha256(raw).hexdigest()
        self.state.parent.mkdir(parents=True, exist_ok=True)
        self.state.write_text(json.dumps({"schema": self.schema, "status": "active",
            "config_path": str(module.Path("/etc/aegis/gateway.json")),
            "client_config": str(module.Path("/etc/aegis/client.toml")),
            "source_hashes": hashes}))
        module.Path("/var/lib/aegis-install/client/gateway-b14-private-view").mkdir(exist_ok=True)
        module.Path("/var/lib/aegis-install/client/gateway-b14.private-view.json").write_text("fixture")

    def test_packaged_schema2_owner_is_admitted_like_the_admin_unit(self):
        # Split DEB: /usr/lib client unit, bridge port scopes (state schema 2).
        self.schema = 2
        self.client_unit = "/usr/lib/systemd/system/aegis-client.service"
        self.armed()
        module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 1)

    def test_legacy_absent_has_no_effect(self):
        module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 0)

    def test_orphan_or_rearmed_identity_timer_blocks_generic_package_handoff(self):
        self.timer_active = True
        with self.assertRaises(module.Refused):
            module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 0)
        self.armed()
        self.timer_reactivate_after_optout = True
        with self.assertRaises(module.Refused):
            module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 1)  # only the owned opt-out; no package action

    def test_orphan_table_refuses_before_effect(self):
        self.owned = True
        with self.assertRaises(Exception):
            module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 0)

    def test_unpaired_gateway_or_orphan_bridge_table_refuses_before_effect(self):
        for flag in ("unpaired", "orphan_ports"):
            with self.subTest(flag=flag):
                self.owned = flag == "unpaired"
                setattr(self, flag, True)
                try:
                    with self.assertRaises(module.Refused):
                        module._uninstall_gateway_preflight()
                    self.assertEqual(self.started, 0)
                finally:
                    setattr(self, flag, False)

    def test_generic_uninstall_scripts_refuse_every_gateway_kernel_table(self):
        import re as regex
        for script in ("aegis-ubuntu-uninstall.sh", "purge-installed-aegis.sh"):
            source = (SOURCE.parents[1] / script).read_text()
            patterns = regex.findall(r"grep -Eq '(\^table [^']+\$)' <<< ", source)
            self.assertEqual(len(patterns), 1, script)
            for row in ("table inet aegis_b14_gateway", "table inet aegis_b14_emergency",
                        "table inet aegis_b14_failsafe", "table bridge aegis_b14_ports"):
                self.assertRegex(row, patterns[0], script)
            for row in ("table inet aegis_device_guard", "table bridge foreign"):
                self.assertNotRegex(row, patterns[0], script)

    def test_gateway_ownership_survives_any_later_role_route(self):
        import re as regex
        script = (SOURCE.parents[1] / "aegis-ubuntu-uninstall.sh").read_text()
        start = script.index('        gateway_tables="$(nft list tables)"')
        decision = script.index('    if [[ "${v2_owned}" == 1 ]]; then', start)
        segment = script[start:decision]
        assignments = [match.start() for match in regex.finditer(r"v2_owned=", segment)]
        guard = segment.index('    if [[ "${B14_GATEWAY_OWNED:-0}" == 1 ]]; then\n'
                              '        v2_owned=1\n    fi\n')
        self.assertGreater(guard, 0)
        self.assertEqual(max(assignments), guard + segment[guard:].index("v2_owned=1"))
        # Execute the real segment with a role route that would clear ownership.
        # A device-role route placed after the gateway check (as a merge with
        # the explicit-device-role branch places it) runs before the guard.
        role_route = ('    if [[ "${v2_owned}" == 1 ]] && explicit_device_role; then\n'
                      '        v2_owned=0\n    fi\n')
        program = ('set -u\nROOT_PREFIX=\nv2_owned=0\n'
                   'nft() { echo "table inet aegis_b14_gateway"; echo "table bridge aegis_b14_ports"; }\n'
                   'explicit_device_role() { return 0; }\n'
                   'if true; then\n    if [[ -z "${ROOT_PREFIX}" ]] && command -v nft >/dev/null 2>&1; then\n'
                   + segment[:guard] + role_route + segment[guard:] +
                   'fi\necho "v2_owned=${v2_owned}"\n')
        import subprocess
        result = subprocess.run(["bash", "-c", program], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.stdout.strip().splitlines()[-1], "v2_owned=1", result.stderr)

    def test_orphan_stage_or_dropin_refuses_before_effect(self):
        for relative in ("/var/lib/aegis-install/client/gateway-b14.client-stage.json",
                         "/var/lib/aegis-install/client/gateway-b14.identity-stage.json",
                         "/var/lib/aegis-install/client/gateway-b14.optout-actors.json",
                         "/var/lib/aegis-install/client/gateway-b14.private-view.json",
                         "/var/lib/aegis-install/client/gateway-b14-private-view",
                         "/run/aegis-gateway-view",
                         "/etc/systemd/system/aegis-client.service.d/40-gateway-slice.conf",
                         "/etc/systemd/system/aegis-client.service.d/41-gateway-config.conf"):
            with self.subTest(relative=relative):
                path = module.Path(relative)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("orphan")
                with self.assertRaises(Exception):
                    module._uninstall_gateway_preflight()
                self.assertEqual(self.started, 0)
                path.unlink()

    def test_active_view_requires_exact_pair_and_verification(self):
        self.armed()
        root = module.Path("/var/lib/aegis-install/client/gateway-b14-private-view")
        journal = module.Path("/var/lib/aegis-install/client/gateway-b14.private-view.json")
        root.rmdir()
        journal.unlink()
        with self.assertRaises(Exception):
            module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 0)
        root.mkdir()
        journal.write_text("fixture")
        module._uninstall_gateway_preflight()
        self.assertEqual(self.view_verified, 1)
        self.assertEqual(self.started, 1)

    def test_private_view_custody_refusal_precedes_optout(self):
        self.armed()
        with mock.patch.object(module, "_uninstall_verify_gateway_private_view",
                               side_effect=module.Refused()):
            with self.assertRaises(module.Refused):
                module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 0)

    def test_failed_stage_evidence_refuses_before_effect(self):
        path = self.state.with_suffix(".client-stage.json.failed.001")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("retained")
        with self.assertRaises(Exception):
            module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 0)

    def test_emergency_refuses_before_effect(self):
        self.armed()
        self.emergency = True
        with self.assertRaises(Exception):
            module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 0)

    def test_changed_source_refuses_before_effect(self):
        self.armed()
        module.Path("/etc/aegis/client.toml").write_text("changed")
        with self.assertRaises(Exception):
            module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 0)

    def test_changed_egress_guard_source_refuses_before_effect(self):
        self.armed()
        module.Path("/usr/local/lib/aegis/helpers/lib/aegis_gateway_egress.py").write_text("changed")
        with self.assertRaises(Exception):
            module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 0)

    def test_changed_dedicated_account_source_refuses_before_effect(self):
        self.armed()
        module.Path("/usr/local/lib/aegis/helpers/lib/aegis-gateway.sysusers.conf").write_text("changed")
        with self.assertRaises(Exception):
            module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 0)

    def test_changed_broker_or_identity_unit_refuses_before_effect(self):
        for path in ("/usr/local/lib/aegis/helpers/lib/aegis_gateway_client_sandbox.py",
                     "/usr/local/lib/aegis/helpers/lib/aegis_gateway_socket_broker.py",
                     "/etc/systemd/system/aegis-auto-gateway-sockets.service",
                      "/etc/systemd/system/aegis-auto-gateway-identity.service",
                      "/etc/systemd/system/aegis-auto-gateway-identity.timer"):
            with self.subTest(path=path):
                self.armed()
                module.Path(path).write_text("changed")
                with self.assertRaises(Exception):
                    module._uninstall_gateway_preflight()
                self.assertEqual(self.started, 0)

    def test_partial_transaction_refuses_before_effect(self):
        self.armed()
        self.state.with_suffix(".transaction.json").write_text("pending")
        with self.assertRaises(Exception):
            module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 0)

    def test_failed_transaction_evidence_refuses_before_effect(self):
        self.armed()
        self.state.with_suffix(".transaction.json.failed.001").write_text("retained")
        with self.assertRaises(Exception):
            module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 0)

    def test_exact_owned_optout_proves_closure(self):
        self.armed()
        module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 1)
        self.assertFalse(self.state.exists())
        self.assertFalse(self.owned)

    def test_restarted_authority_after_optout_refuses(self):
        self.armed()
        self.reactivate_after_optout = True
        with self.assertRaises(Exception):
            module._uninstall_gateway_preflight()
        self.assertEqual(self.started, 1)


if __name__ == "__main__":
    unittest.main()
