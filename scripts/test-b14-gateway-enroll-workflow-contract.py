#!/usr/bin/env python3
"""The existing dependency-security job runs the gateway enroll tests.

No new external action is added for that step.
"""
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
STEP = "      - name: B-14 gateway enrollment source contract\n"
RUN = (
    "        if: ${{ !cancelled() }}\n"
    "        run: |\n"
    "          python3 -I -B scripts/test-b14-gateway-enroll.py\n"
    "          python3 -I -B scripts/test-b14-gateway-enroll-workflow-contract.py\n"
)
OWNED_ACTIONS = (
    "        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
    "        uses: dtolnay/rust-toolchain@4360b52568e2003a75bf9bc1d59f33a8e3fc893c",
)


def job(text, name):
    match = re.search(r"^  " + re.escape(name) + r":\s*$", text, re.M)
    if match is None:
        raise AssertionError(name)
    next_job = re.search(r"^  [a-z][a-z0-9_-]*:\s*$", text[match.end():], re.M)
    end = match.end() + next_job.start() if next_job else len(text)
    return text[match.end():end]


class GatewayEnrollWorkflow(unittest.TestCase):
    def test_dependency_security_runs_enroll_without_a_new_action(self):
        body = job(WORKFLOW.read_text(), "dependency-security")
        self.assertEqual(body.count(STEP), 1)
        self.assertEqual(body.count("python3 -I -B scripts/test-b14-gateway-enroll.py"), 1)
        step = body.split(STEP, 1)[1].split("\n      - name:", 1)[0]
        self.assertEqual(step, RUN)
        self.assertNotIn("uses:", step)
        uses = tuple(re.findall(r"^        uses: .+$", body, re.M))
        self.assertEqual(uses, OWNED_ACTIONS)


if __name__ == "__main__":
    unittest.main()
