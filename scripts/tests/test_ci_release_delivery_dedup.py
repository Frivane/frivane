#!/usr/bin/env python3
"""Each release-delivery contract runs once in the Rust job, never zero times.

The generic sweep (`run-unwired-contracts.sh`) skips only contracts named in a
workflow file. The mandatory `Release delivery contracts` batch names its 28
scripts in Python, so the sweep re-ran 26 of them right before the batch ran
them again under its stricter rules (zero-exit SKIP refused, root variant,
failure-collecting logs). On the persistent x64 runner that repeat cost
660-672 s per run (runs 43012094365, 43077005466, 43201370055); the last of
those runs then hit the 120-minute job bound inside the batch.

These checks require:

* without an explicit request the sweep keeps its original selection;
* `--release-delivery-batch-follows` delegates exactly the batch roster and
  fails closed, before running anything, when the roster cannot be read;
* the batch still executes every roster entry;
* CI requests delegation only from the Rust sweep whose following batch step
  runs whenever the sweep ran, under a finite step bound below the job bound.

The sweep is exercised only inside a temporary tree of inert stand-in
contracts; no real contract (and so no Cargo build) runs here.
"""

import ast
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SWEEP = ROOT / "scripts/run-unwired-contracts.sh"
BATCH = ROOT / "scripts/qa/release-delivery-contract-batch-r1.py"
WORKFLOWS = ROOT / ".github/workflows"
FLAG = "--release-delivery-batch-follows"
SWEEP_STEP = "Contract: everything not named individually above"
BATCH_STEP = "Release delivery contracts"
BATCH_CONDITION = (
    "if: ${{ !cancelled() && (steps.unwired-contracts.outcome == 'success' || "
    "steps.unwired-contracts.outcome == 'failure') }}"
)
JOB_BOUND_CEILING = 270

STAND_IN = (
    "#!/usr/bin/env bash\n"
    "printf '%s\\n' \"$(basename \"$0\")\" >> \"${AEGIS_TEST_SWEEP_TRACE:?}\"\n"
)


def real_roster():
    tree = ast.parse(BATCH.read_text(encoding="utf-8"), str(BATCH))
    values = [
        node.value for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "SCRIPTS"
                for target in node.targets)
    ]
    assert len(values) == 1, "batch roster must be assigned exactly once"
    roster = ast.literal_eval(values[0])
    assert isinstance(roster, tuple) and roster
    return roster


def sweep_exclusions():
    text = SWEEP.read_text(encoding="utf-8")
    block = text.split("declare -a EXCLUDE=(", 1)[1].split("\n)\n", 1)[0]
    return {f"test-{name}-contract.sh"
            for name in re.findall(r'^\s*"([^":]+):', block, re.M)}


def run_sweep(contracts, batch_source, workflow, *args):
    """Run a copy of the real sweep over inert stand-ins; return (result, ran)."""
    with tempfile.TemporaryDirectory(prefix="aegis-sweep-dedup-") as raw:
        base = Path(raw)
        root = base / "repo"
        (root / "scripts/qa").mkdir(parents=True)
        (root / ".github/workflows").mkdir(parents=True)
        shutil.copy2(SWEEP, root / "scripts/run-unwired-contracts.sh")
        (root / ".github/workflows/ci.yml").write_text(workflow, encoding="utf-8")
        if batch_source is not None:
            (root / "scripts/qa/release-delivery-contract-batch-r1.py").write_text(
                batch_source, encoding="utf-8")
        for name in contracts:
            path = root / "scripts" / name
            path.write_text(STAND_IN, encoding="utf-8")
            path.chmod(0o755)
        trace = base / "trace"
        env = dict(os.environ, AEGIS_TEST_SWEEP_TRACE=str(trace))
        result = subprocess.run(
            ["bash", str(root / "scripts/run-unwired-contracts.sh"), *args],
            cwd=root, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=120, check=False)
        ran = trace.read_text(encoding="utf-8").split() if trace.exists() else []
        return result, ran


def job_steps(job):
    text = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    match = re.search(rf"^  {re.escape(job)}:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
                      text, re.M | re.S)
    assert match is not None, job
    block = match.group(1)
    starts = list(re.finditer(r"^      - name: (.+)$", block, re.M))
    steps = {}
    for index, start in enumerate(starts):
        name = start.group(1).strip().strip("'\"")
        assert name not in steps, "duplicate step name: " + name
        end = starts[index + 1].start() if index + 1 < len(starts) else len(block)
        steps[name] = (index, block[start.start():end])
    header = block[:starts[0].start()] if starts else block
    return header, steps


class SweepDelegation(unittest.TestCase):
    PLAIN = "test-plain-contract.sh"
    OWNED = "test-owned-contract.sh"
    NAMED = "test-named-contract.sh"
    EXCLUDED = "test-macos-wide-pf-contract.sh"
    ROSTER = ('SCRIPTS = (\n'
              '    "test-owned-contract.sh",\n'
              '    "test-macos-wide-pf-contract.sh",\n'
              ')\n')
    WORKFLOW = "steps:\n  - run: bash ./scripts/test-named-contract.sh\n"
    CONTRACTS = (PLAIN, OWNED, NAMED, EXCLUDED)

    def test_fixture_exclusion_is_a_real_sweep_exclusion(self):
        self.assertIn(self.EXCLUDED, sweep_exclusions())

    def test_default_selection_is_unchanged(self):
        result, ran = run_sweep(self.CONTRACTS, self.ROSTER, self.WORKFLOW)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(ran), sorted([self.PLAIN, self.OWNED]))
        self.assertNotIn("delegated", result.stdout)

    def test_flag_delegates_exactly_the_batch_roster(self):
        result, ran = run_sweep(self.CONTRACTS, self.ROSTER, self.WORKFLOW, FLAG)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(ran, [self.PLAIN])
        self.assertIn("1 delegated to the release delivery batch: owned", result.stdout)
        self.assertIn("unwired contracts: 1 passed, 0 failed, 1 excluded by name",
                      result.stdout)

    def test_flag_fails_closed_without_a_readable_roster(self):
        broken = {
            "missing": None,
            "empty": "SCRIPTS = ()\n",
            "path": 'SCRIPTS = ("../test-owned-contract.sh",)\n',
            "not-a-contract": 'SCRIPTS = ("owned.sh",)\n',
            "unnamed": 'OTHER = ("test-owned-contract.sh",)\n',
            "reassigned": self.ROSTER + self.ROSTER,
            "computed": 'SCRIPTS = tuple(["test-owned-contract.sh"])\n',
            "syntax": "SCRIPTS = (\n",
        }
        for label, source in broken.items():
            with self.subTest(label):
                result, ran = run_sweep(self.CONTRACTS, source, self.WORKFLOW, FLAG)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(ran, [])
                self.assertIn("release delivery batch roster", result.stderr)

    def test_unknown_arguments_are_refused_before_any_contract(self):
        for args in (("--bogus",), (FLAG, FLAG), (FLAG, "extra"), ("",)):
            with self.subTest(args=args):
                result, ran = run_sweep(self.CONTRACTS, self.ROSTER, self.WORKFLOW, *args)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertEqual(ran, [])

    def test_actual_batch_roster_is_delegated_whole(self):
        roster = real_roster()
        contracts = (self.PLAIN, *roster)
        source = BATCH.read_text(encoding="utf-8")
        result, ran = run_sweep(contracts, source, self.WORKFLOW, FLAG)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(ran, [self.PLAIN])
        result, ran = run_sweep(contracts, source, self.WORKFLOW)
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = {self.PLAIN, *roster} - sweep_exclusions()
        self.assertEqual(sorted(ran), sorted(expected))


class BatchCoverage(unittest.TestCase):
    def test_batch_executes_every_roster_entry_and_each_exists(self):
        spec = importlib.util.spec_from_file_location("delivery_batch_dedup", BATCH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        rows = module.commands(Path("/checkout"), "/user-home")
        executed = {Path(argv[-1]).name for _, argv in rows}
        self.assertEqual(executed, set(real_roster()))
        for name in executed:
            self.assertTrue((ROOT / "scripts" / name).is_file(), name)


class WorkflowDelegation(unittest.TestCase):
    def test_only_the_rust_sweep_requests_delegation(self):
        hits = [
            (path.name, line.strip())
            for path in sorted(WORKFLOWS.glob("*.y*ml"))
            for line in path.read_text(encoding="utf-8").splitlines()
            if FLAG in line
        ]
        self.assertEqual(
            hits, [("ci.yml", f"run: bash ./scripts/run-unwired-contracts.sh {FLAG}")])
        _, steps = job_steps("rust")
        self.assertIn(SWEEP_STEP, steps)
        _, sweep = steps[SWEEP_STEP]
        self.assertRegex(sweep, r"(?m)^        id: unwired-contracts$")
        self.assertRegex(
            sweep, rf"(?m)^        run: bash \./scripts/run-unwired-contracts\.sh {FLAG}$")
        self.assertNotIn("continue-on-error", sweep)

    def test_batch_runs_whenever_the_sweep_ran(self):
        header, steps = job_steps("rust")
        self.assertIn(BATCH_STEP, steps)
        sweep_index, _ = steps[SWEEP_STEP]
        batch_index, batch = steps[BATCH_STEP]
        self.assertGreater(batch_index, sweep_index)
        conditions = re.findall(r"(?m)^        if: .*$", batch)
        self.assertEqual([line.strip() for line in conditions], [BATCH_CONDITION])
        self.assertNotIn("RUN_LINUX_EXTENDED", batch)
        self.assertNotIn("continue-on-error", batch)
        for command in (
            "python3 -I -B ./scripts/tests/test_release_delivery_contract_batch.py",
            "python3 -I -B ./scripts/qa/release-delivery-contract-batch-r1.py",
            '--logs "$RUNNER_TEMP/aegis-release-delivery-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"',
        ):
            self.assertIn(command, batch)
        step_bound = re.findall(r"(?m)^        timeout-minutes: ([0-9]+)$", batch)
        job_bound = re.findall(r"(?m)^    timeout-minutes: ([0-9]+)$", header)
        self.assertEqual(len(step_bound), 1)
        self.assertEqual(len(job_bound), 1)
        self.assertLess(int(step_bound[0]), int(job_bound[0]))
        self.assertLessEqual(int(job_bound[0]), JOB_BOUND_CEILING)

    def test_no_other_step_reads_the_sweep_outcome(self):
        _, steps = job_steps("rust")
        readers = [name for name, (_, body) in steps.items()
                   if "steps.unwired-contracts." in body]
        self.assertEqual(readers, [BATCH_STEP])


if __name__ == "__main__":
    unittest.main()
