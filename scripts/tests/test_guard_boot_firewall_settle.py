"""The boot block waits for the host ruleset loaders before it assesses.

AlmaLinux 9.8 guest (B-02 fix round, after dnf upgrade and reboot): the guard
unit is ordered only after ufw.service, firewalld started in the same window,
and the block refused with PolicySnapshotChanged ("ruleset changed during
assessment"), keeping the network closed. The block now waits, bounded, while
firewalld or a oneshot nftables/iptables/netfilter-persistent restore still
has a start job or is activating, and until an active firewalld answers
running. The assessment itself is untouched. Stubs only; no root.
"""

import os
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GUARD = (ROOT / "scripts/aegis-device-egress-guard.sh").read_text()

MODULE = ROOT / "scripts/lib/aegis-device-guard-ruleset-settle.sh"
SETTLE = MODULE.read_text() if MODULE.exists() else ""
ROOT_STATE = (ROOT / "scripts/lib/root-state.sh").read_text()

# Each poll reads one line per unit: "<ActiveState> <job|-> <firewall-cmd state>".
SYSTEMCTL = r'''#!/bin/bash
step="$(cat "$STEP")"
unit="${@: -1}"
line="$(sed -n "$((step + 1))p" "$PLAN")"
[[ -n "$line" ]] || line="$(tail -n 1 "$PLAN")"
for pair in $line; do
  name="${pair%%=*}"; value="${pair#*=}"
  [[ "$name" == "${unit%.service}" ]] || continue
  IFS=: read -r active job fw <<<"$value"
  if [[ "$1" == show ]]; then echo "$active"; fi
  if [[ "$1" == list-jobs && "$job" == job ]]; then echo "1 $unit start waiting"; fi
  exit 0
done
[[ "$1" == show ]] && echo inactive
exit 0
'''
FIREWALL_CMD = r'''#!/bin/bash
step="$(cat "$STEP")"
line="$(sed -n "$((step + 1))p" "$PLAN")"
[[ -n "$line" ]] || line="$(tail -n 1 "$PLAN")"
for pair in $line; do
  [[ "${pair%%=*}" == firewalld ]] || continue
  IFS=: read -r _ _ fw <<<"${pair#*=}"
  echo "$fw"; [[ "$fw" == running ]]; exit
done
echo "not running"; exit 252
'''
SLEEP = '#!/bin/bash\necho $(( $(cat "$STEP") + 1 )) > "$STEP"\n'


def function(name):
    start = SETTLE.index(name + "() {\n")
    return SETTLE[start:SETTLE.index("\n}\n", start) + 3]


class BootFirewallSettle(unittest.TestCase):
    def run_plan(self, plan, firewall_cmd=True):
        with tempfile.TemporaryDirectory() as raw:
            work = Path(raw)
            tools = work / "bin"
            tools.mkdir()
            stubs = {"systemctl": SYSTEMCTL, "sleep": SLEEP}
            if firewall_cmd:
                stubs["firewall-cmd"] = FIREWALL_CMD
            for name, body in stubs.items():
                (tools / name).write_text(body)
                (tools / name).chmod(0o755)
            (work / "plan").write_text("\n".join(plan) + "\n")
            (work / "step").write_text("0\n")
            loaders = SETTLE[SETTLE.index("RULESET_LOADERS="): ].split("\n", 1)[0]
            script = ("set -euo pipefail\n" + loaders + "\n" +
                      function("settle_boot_ruleset_loaders") +
                      "settle_boot_ruleset_loaders; echo returned\n")
            done = subprocess.run(
                ["bash", "-c", script], capture_output=True, text=True, timeout=60,
                env={"PATH": f"{tools}:/usr/bin:/bin", "PLAN": str(work / "plan"),
                     "STEP": str(work / "step")})
            return done, int((work / "step").read_text())

    def test_waits_through_queued_activating_and_initialising_firewalld(self):
        done, sleeps = self.run_plan([
            "firewalld=inactive:job:x",
            "firewalld=activating:-:x",
            "firewalld=active:-:not-running",
            "firewalld=active:-:running",
        ])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, "returned\n")
        self.assertEqual(sleeps, 3)
        self.assertEqual(done.stderr, "")

    def test_waits_for_each_oneshot_restore_loader(self):
        for unit in ("nftables", "iptables", "ip6tables", "netfilter-persistent"):
            with self.subTest(unit=unit):
                done, sleeps = self.run_plan([f"{unit}=activating:-:x",
                                              f"{unit}=inactive:job:x",
                                              f"{unit}=active:-:x"])
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual(sleeps, 2)

    def test_no_loader_and_a_settled_firewalld_do_not_wait(self):
        for plan in (["none=inactive:-:x"], ["firewalld=active:-:running"],
                     ["firewalld=inactive:-:x"], ["firewalld=failed:-:x"]):
            with self.subTest(plan=plan):
                done, sleeps = self.run_plan(plan)
                self.assertEqual((done.returncode, sleeps), (0, 0), done.stderr)

    def test_a_loader_that_never_settles_is_bounded_and_then_assessed(self):
        done, sleeps = self.run_plan(["firewalld=activating:-:x"])
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, "returned\n")
        self.assertEqual(sleeps, 60)
        self.assertIn("firewalld.service is still loading the host ruleset", done.stderr)

    def test_block_settles_before_any_binding_assessment_or_rule(self):
        branch = GUARD.index("\n  block|block-rotation|bind|bind-manager|capture-bind)\n")
        body = GUARD[branch:]
        settle = body.index('[[ "$ACTION" != block ]] || settle_boot_ruleset_loaders')
        for later in ("collect_v2_bindings", "apply_rules", "foreign_assessment",
                      "retire_ordinary_old_boot_manager", "stopping-deny-readback"):
            self.assertLess(settle, body.index(later), later)
        # Only the block waits; a bind inside the client start does not.
        self.assertEqual(GUARD.count("settle_boot_ruleset_loaders"), 1)


    def run_module(self, case="valid", action="block"):
        with tempfile.TemporaryDirectory() as raw:
            work = Path(raw)
            (work / "lib").mkdir()
            module = work / "lib" / MODULE.name
            module.write_text(SETTLE)
            module.chmod(0o644)
            if case == "missing":
                module.unlink()
            elif case == "symlink":
                target = work / "target"
                module.rename(target)
                module.symlink_to(target)
            elif case in ("group", "world"):
                module.chmod(0o664 if case == "group" else 0o646)
            elif case == "digest":
                module.write_text(SETTLE + "\necho substituted\n")
            tools = work / "bin"
            tools.mkdir()
            # The fixture is unprivileged; virtualise only stat's owner field.
            # Type, link, inode, mode, hash and held-FD reads stay real.
            wrapper = tools / "stat"
            wrapper.write_text("#!/bin/bash\n" +
                'if [[ "$2" == %u:%a ]]; then\n' +
                '  value="$(/usr/bin/stat "$@")" || exit\n' +
                '  echo "' + ("12345" if case == "owner" else "0") + ':${value#*:}"\n' +
                'else\n  exec /usr/bin/stat "$@"\nfi\n')
            wrapper.chmod(0o755)
            start = GUARD.index('if [[ "$ACTION" == block ]]; then\n  aegis_guard_load_ruleset_settle')
            end = GUARD.index("\nfi", start) + 3
            script = ("set -euo pipefail\n" + ROOT_STATE +
                      '\nAEGIS_GUARD_DIR="$1"\nACTION="$2"\n' + GUARD[start:end] +
                      '\n[[ "$ACTION" != block ]] || settle_boot_ruleset_loaders\necho blocking-continues\n')
            (tools / "systemctl").write_text("#!/bin/bash\necho probed >> \"$PROBES\"\nexit 0\n")
            (tools / "systemctl").chmod(0o755)
            done = subprocess.run(["bash", "-c", script, "test", str(work), action],
                capture_output=True, text=True, timeout=10,
                env={**os.environ, "PATH": f"{tools}:/usr/bin:/bin", "PROBES": str(work / "probes")})
            return done, (work / "probes").exists()

    def test_verified_module_is_loaded_for_block(self):
        done, probed = self.run_module()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(probed)
        self.assertEqual(done.stdout, "blocking-continues\n")
        self.assertEqual(done.stderr, "")
        self.assertIn(hashlib.sha256(MODULE.read_bytes()).hexdigest(), GUARD)

    def test_untrusted_module_warns_and_continues_block_without_execution(self):
        for case in ("missing", "symlink", "owner", "group", "world", "digest"):
            with self.subTest(case=case):
                done, probed = self.run_module(case)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertFalse(probed)
                self.assertEqual(done.stdout, "blocking-continues\n")
                self.assertIn("WARN: device guard:", done.stderr)
                self.assertIn("assessing it now", done.stderr)

    def test_other_actions_do_not_load_module(self):
        for action in ("bind", "block-rotation", "status", "recover"):
            with self.subTest(action=action):
                done, probed = self.run_module("digest", action)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertFalse(probed)
                self.assertEqual(done.stderr, "")

    def test_the_assessment_still_compares_two_snapshots(self):
        policy = (ROOT / "scripts/lib/aegis_auto_foreign_policy.py").read_text()
        self.assertIn("class PolicySnapshotChanged", policy)
        self.assertIn("raise PolicySnapshotChanged", policy)


if __name__ == "__main__":
    unittest.main()
