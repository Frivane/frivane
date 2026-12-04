#!/usr/bin/env python3
"""Pure contracts of actual embedded helper guard; no retained/native producer run."""
import argparse
import ast
from pathlib import Path
import re
import stat
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/test-admin-research-delivery-split-contract.sh"
# Independent expected policy, never derive test expectations from its producer.
EXPECTED = ('scripts/lib/aegis-device-guard-ruleset-settle.sh', 'scripts/lib/root-state.sh', 'scripts/lib/aegis-ubuntu-manual-purge.sh', 'scripts/lib/aegis_installer_auto_v2.py', 'scripts/lib/aegis_auto_uninstall_journal.py', 'scripts/lib/aegis_auto_capture.py', 'scripts/lib/aegis_auto_capture_topology.py', 'scripts/lib/aegis_auto_endpoint.py', 'scripts/lib/aegis_auto_guard_policy.py', 'scripts/lib/aegis_auto_foreign_policy.py', 'scripts/lib/aegis_auto_foreign_monitor.py', 'scripts/lib/aegis_gateway_control.py', 'scripts/lib/aegis_gateway_policy_verify.py', 'scripts/lib/aegis_gateway_egress.py', 'scripts/lib/aegis_toml_loader.py', 'scripts/lib/aegis_gateway_tomli/__init__.py', 'scripts/lib/aegis_gateway_tomli/_parser.py', 'scripts/lib/aegis_gateway_tomli/_re.py', 'scripts/lib/aegis_gateway_tomli/_types.py', 'scripts/lib/aegis_gateway_tomli/LICENSE', 'scripts/lib/aegis_gateway_tomli/py.typed', 'scripts/lib/aegis_gateway_client_sandbox.py', 'scripts/lib/aegis_gateway_enroll.py', 'scripts/lib/aegis_gateway_socket_broker.py', 'scripts/lib/aegis_auto_ufw_pins.json', 'scripts/lib/aegis_initrd_policy.py', 'scripts/lib/aegis_initrd_classic.py', 'scripts/lib/aegis_initrd_classic_editions.json', 'scripts/lib/aegis_auto_guardian.py', 'scripts/lib/aegis_auto_guardian_watchdog.py', 'scripts/lib/aegis_auto_terminal_witness.py', 'scripts/lib/aegis_auto_terminal_boot_store.py', 'scripts/lib/aegis_auto_terminal_register.py', 'scripts/lib/aegis_auto_boot_transition.py', 'scripts/lib/aegis_auto_launch.py', 'scripts/lib/aegis_auto_native_witness.py', 'scripts/lib/aegis_auto_sink.py', 'scripts/lib/aegis_auto_trace_rollback.py', 'scripts/lib/aegis_auto_witness_topology.py', 'scripts/aegis-device-egress-guard.sh', 'scripts/aegis-relay-geneva-profile.sh', 'scripts/bootstrap-wide-linux-validation-host.sh', 'scripts/generate-relay-materials.sh', 'scripts/render-client-bundle.sh', 'scripts/package-client-bundle.sh', 'scripts/issue-fronted-bundle.sh', 'scripts/purge-installed-aegis.sh', 'scripts/aegis-ubuntu-uninstall.sh', 'scripts/aegis-origin-guard.sh', 'scripts/aegis-wide-enable.sh', 'scripts/aegis-wide-disable.sh', 'scripts/aegis-wide-persist-install.sh', 'scripts/janitor-wide-linux-tproxy.sh', 'scripts/setup-wide-linux-redirect.sh', 'scripts/setup-wide-linux-tproxy.sh', 'scripts/setup-wide-linux-nfqueue.sh', 'scripts/aegis-rpi-gateway.sh', 'scripts/validate-debian-package-host.sh', 'scripts/build-ubuntu-controlled-pilot-playbook.sh', 'scripts/build-ubuntu-operator-reapply-canary.sh', 'scripts/build-ubuntu-controlled-pilot-bundle.sh', 'scripts/build-ubuntu-release-review.sh', 'scripts/build-ubuntu-controlled-pilot-review-bundle.sh', 'scripts/ubuntu-release-wave-status.sh', 'scripts/build-ubuntu-release-wave-bundle.sh', 'scripts/build-ubuntu-field-pilot-remote-bundle.sh', 'scripts/build-post-release-stealth-wave-summary.sh', 'scripts/mimicry-wire-validation-contract.sh', 'scripts/build-mimicry-wire-witness-summary.sh', 'scripts/validate-mimicry-wire-host.sh', 'scripts/build-ubuntu-mimicry-next-contour.sh')

def load_guard(script):
    source = script.read_text(encoding="utf-8")
    parts = source.split("<<'PY_SPLIT'\n", 1)
    if len(parts) != 2 or "\nPY_SPLIT" not in parts[1]:
        raise AssertionError("contract Python boundary absent")
    module = ast.parse(parts[1].split("\nPY_SPLIT", 1)[0])
    nodes = []
    for node in module.body:
        if isinstance(node, ast.FunctionDef) and node.name in {"require", "validate_helper_inventory"}:
            if node.decorator_list or node.returns or any(arg.annotation for arg in node.args.args):
                raise AssertionError("unexpected guard API")
            nodes.append(node)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "EXPECTED_HELPER_SCRIPTS":
            value = ast.literal_eval(node.value)
            if not isinstance(value, tuple) or not all(isinstance(name, str) for name in value):
                raise AssertionError("guard expected policy is not literal")
            nodes.append(node)
    namespace = {}
    if not any(isinstance(n, ast.FunctionDef) and n.name == "validate_helper_inventory" for n in nodes):
        # RED control executes the old actual count guard AST, not a recreated
        # validator. Bind only its original manifest input; no shell body runs.
        legacy = [n for n in module.body if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
                  and isinstance(n.value.func, ast.Name) and n.value.func.id == "require"
                  and len(n.value.args) >= 2 and isinstance(n.value.args[1], ast.Constant)
                  and n.value.args[1].value == "all existing32 helpers required"]
        if len(legacy) != 1:
            raise AssertionError("actual helper guard absent")
        nodes = [n for n in nodes if isinstance(n, ast.FunctionDef) and n.name == "require"]
        tree = ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[]))
        exec(compile(tree, "<actual-helper-guard>", "exec"), namespace)
        guard = compile(ast.fix_missing_locations(ast.Module(body=legacy, type_ignores=[])), "<actual-legacy-helper-guard>", "exec")
        def check(value):
            exec(guard, dict(namespace, manifest={"helper_scripts": value}))
        return check
    exec(compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])), "<actual-helper-guard>", "exec"), namespace)
    return namespace["validate_helper_inventory"]

class HelperInventory(unittest.TestCase):
    def setUp(self):
        self.guard = load_guard(SCRIPT)
    def refused(self, value):
        with self.assertRaises((AssertionError, TypeError)):
            self.guard(value)
    def test_current_exact71_policy_is_accepted(self):
        self.guard(list(EXPECTED))
    def test_missing_nfqueue_is_refused(self):
        self.refused([name for name in EXPECTED if name != "scripts/setup-wide-linux-nfqueue.sh"])
    def test_classic_module_is_shipped_protected_and_root_only_in_both_package_roles(self):
        module='lib/aegis_initrd_classic.py'
        self.assertIn('scripts/'+module,EXPECTED)
        package=(ROOT/'scripts/build-package-root.sh').read_text()
        for name in ('HELPER_SCRIPTS','WIDE_HELPER_SCRIPTS'):
            block=re.search(r'^'+name+r'=\(\n(.*?)^\)',package,re.M|re.S)
            self.assertIsNotNone(block);self.assertIn('"'+module+'"',block[1])
        self.assertIn('|lib/aegis_initrd_classic.py|lib/aegis_initrd_classic_editions.json) chmod 0500',package)
        editions='lib/aegis_initrd_classic_editions.json'
        self.assertIn('scripts/'+editions,EXPECTED)
        self.assertIn('"usr/local/lib/aegis/helpers/'+editions+'"',
                      (ROOT/'scripts/build-split-deb-packages.sh').read_text())
        self.assertIn('lib/aegis_gateway_*.py|',package)
        protected=(ROOT/'scripts/build-split-deb-packages.sh').read_text()
        self.assertIn('"usr/local/lib/aegis/helpers/'+module+'"',protected)
    def test_measure_build_script_requires_the_same_whole_inventory(self):
        build=(ROOT/'tools/measure/build.rs').read_text()
        match=re.search(r'assert_eq!\(count, ([0-9]+), "helper inventory count changed"\)',build)
        self.assertIsNotNone(match)
        self.assertEqual(int(match[1]),len(EXPECTED))
    def test_missing_extra_and_samecount_replacement_refuse(self):
        self.refused(list(EXPECTED[:-1]))
        self.refused([*EXPECTED, "scripts/unapproved-helper.sh"])
        value = list(EXPECTED); value[17] = "scripts/unapproved-helper.sh"; self.refused(value)
    def test_duplicate_count71_and_reordered_policy_refuse(self):
        value = list(EXPECTED); value[17] = value[0]; self.refused(value)
        value = list(EXPECTED); value[0], value[1] = value[1], value[0]; self.refused(value)
    def test_wrong_container_and_element_types_refuse(self):
        for value in (None, tuple(EXPECTED), {name: True for name in EXPECTED}, "x" * 49):
            self.refused(value)
        value = list(EXPECTED); value[17] = 17; self.refused(value)
    def test_absolute_traversal_and_wrong_role_path_refuse(self):
        for bad in ("/scripts/setup-wide-linux-nfqueue.sh", "scripts/../outside", "bin/aegis-server", "scripts/setup-wide-linux-nfqueue.sh/extra"):
            value = list(EXPECTED); value[17] = bad; self.refused(value)
    def test_actual_canonical_rust_and_shell_producer_identities_match(self):
        rust = (ROOT / "tools/measure/src/release_artifacts.rs").read_text()
        shell = (ROOT / "scripts/build-release-bundle.sh").read_text()
        match = re.search(r"const HELPER_SCRIPTS:.*?= &\[(.*?)\];", rust, re.S)
        self.assertIsNotNone(match)
        rust_names = re.findall(r'"([^"\n]+)"', match.group(1))
        self.assertEqual(rust_names, list(EXPECTED))
        match = re.search(r"^HELPER_SCRIPTS=\(\n(.*?)^\)", shell, re.S | re.M)
        self.assertIsNotNone(match)
        shell_names = ["scripts/" + name for name in re.findall(r'^  "([^"\n]+)"$', match.group(1), re.M)]
        self.assertEqual(shell_names, list(EXPECTED))
        self.guard(rust_names); self.guard(shell_names)

    def test_all_71_embedded_source_bytes_bind_exact_helper_paths(self):
        rust = (ROOT / 'tools/measure/src/release_artifacts.rs').read_text()
        body = rust.split('const HELPER_SOURCE_BYTES: &[(&str, &[u8])] = &[',1)[1].split('];',1)[0]
        pattern = (r'\(\s*"([^"\n]+)",\s*'
                   r'include_bytes!\("([^"\n]+)"\),\s*\),')
        rows = re.findall(pattern,body)
        self.assertEqual(len(rows),71)
        self.assertFalse(re.sub(pattern,'',body).strip())
        self.assertEqual([name for name,_ in rows],list(EXPECTED))
        for name,embedded in rows:
            self.assertEqual(embedded,'../../../'+name)
            source=ROOT/name
            info=source.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertFalse(source.is_symlink())
            self.assertTrue(0 < info.st_size <= 8_388_608)

    def test_manifest_auto_units_and_conditional_relay_conf_are_exact(self):
        rust = (ROOT/'tools/measure/src/release_artifacts.rs').read_text()
        package = (ROOT/'scripts/build-package-root.sh').read_text()
        contract = SCRIPT.read_text()
        auto = re.search(r'^AUTO_SYSTEMD_UNITS=\(\n(.*?)^\)',package,re.M|re.S)
        self.assertIsNotNone(auto)
        units = re.findall(r'^  "([^"\n]+)"$',auto[1],re.M)
        self.assertEqual(len(units),26)
        manifest = rust.split('"systemd_templates": [',1)[1].split('],',1)[0]
        names = re.findall(r'"packaging/systemd/([^"\n]+)"',manifest)
        self.assertEqual(len(names),28)
        self.assertFalse(re.sub(r'"packaging/systemd/[^"\n]+"','',manifest)
                         .replace(',','').strip())
        self.assertEqual(names,['aegis-server.service','aegis-client.service',*units])
        guard = ast.literal_eval(contract.split('EXPECTED_SYSTEMD_TEMPLATES = ',1)[1]
                                 .split(')\ndef validate_helper_inventory',1)[0]+')')
        self.assertEqual(len(guard),29)
        self.assertEqual(list(guard),['packaging/systemd/'+name for name in names]+[
            'packaging/systemd/25-relay-geneva-profile.conf'])
        self.assertIn('.join("tools/geneva/install-relay-profile.sh")',rust)
        self.assertEqual(rust.count(
            '.push(json!("packaging/systemd/25-relay-geneva-profile.conf"));'),1)

    def test_canonical_batch_rootfs_and_selected_ancestry_before_release(self):
        producer=(ROOT/'scripts/qa/auto-native/launch-canonical-linux-batch-r43.py').read_text()
        tree=ast.parse(producer)
        roots=[node for node in ast.walk(tree) if isinstance(node,ast.Assign) and
               len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and
               node.targets[0].id=='pkgroot']
        self.assertEqual(len(roots),1)
        expected=ast.parse("OUT/f'aegis-package-root-{UPSTREAM}-linux-aarch64'/'rootfs'",
                           mode='eval').body
        self.assertEqual(ast.dump(roots[0].value),ast.dump(expected))
        scripts=[node for node in tree.body if isinstance(node,ast.Assign) and
                 len(node.targets)==1 and isinstance(node.targets[0],ast.Name) and
                 node.targets[0].id=='script']
        literal_shells=[]
        for assignment in scripts:
            value=assignment.value
            while isinstance(value,ast.Call) and isinstance(value.func,ast.Attribute) and \
                  value.func.attr=='replace':
                value=value.func.value
            if isinstance(value,ast.Constant) and isinstance(value.value,str):
                literal_shells.append(value.value)
        self.assertEqual(len(literal_shells),1)
        shell=literal_shells[0]
        self.assertIsInstance(shell,str)
        selected=('cargo test --offline --locked -j2 -p aegis-client --bin aegis-client '
                  'profile_auto_transaction::installer_v2_generation::tests::'
                  'later_successor_does_not_select_archived_boot_ancestry -- --ignored --exact')
        self.assertEqual(shell.count(selected),1)
        self.assertTrue(shell.index('EXISTING_HELPER_CONTRACTS')<
                        shell.index('cargo clippy --offline --locked')<
                        shell.index(selected)<
                        shell.index('scripts/build-release-delivery.sh'))
        self.assertIn('AEGIS_SUCCESSOR_ARCHIVE_TEST_DISPOSABLE=1',shell)
        self.assertIn('1 passed; 0 failed; 0 ignored',shell)
        self.assertIn("regression_copy.returncode==0",producer)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract-script", type=Path)
    parser.add_argument("--producer-root", type=Path)
    args = parser.parse_args()
    if args.contract_script is not None:
        SCRIPT = args.contract_script
    if args.producer_root is not None:
        ROOT = args.producer_root
    unittest.main(argv=["helper-inventory-contract"], verbosity=2)
