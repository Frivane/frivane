#!/usr/bin/env python3
"""Fail closed if any workflow of this public repository can reach a self-hosted runner.

A fork pull request runs the workflow text of its own branch, so an expression
filter in `runs-on` is no protection: the only safe public routing is a fixed
GitHub-hosted label in every job. This contract therefore requires, for every
workflow file:

  - every `runs-on` is a literal GitHub-hosted label, or `${{ matrix.os }}`
    whose matrix lists only GitHub-hosted labels;
  - no repository-variable runner selection (`vars.AEGIS_RUNNER_*`);
  - no step or job conditioned on, or case-branching to, a self-hosted runner;
  - no self-hosted smoke workflow.

It reads text only; it runs no tool, network request or build.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys


HOSTED = {
    "ubuntu-latest", "ubuntu-24.04", "ubuntu-24.04-arm", "ubuntu-22.04",
    "macos-latest", "macos-15", "macos-14", "windows-latest", "windows-2022",
}


def failures_for(name: str, text: str) -> list[str]:
    failures = []
    if "vars.AEGIS_RUNNER_" in text:
        failures.append(f"{name}: repository-variable runner selection")
    if "runner.environment == 'self-hosted'" in text:
        failures.append(f"{name}: self-hosted conditional")
    for number, line in enumerate(text.splitlines(), start=1):
        body = line.strip()
        if body.startswith("#"):
            continue
        if re.match(r"self-hosted[:)]", body) or re.search(r"\[\s*self-hosted", body):
            failures.append(f"{name}:{number}: self-hosted runner reference")
        match = re.match(r"runs-on:\s*(.+?)\s*$", body)
        if match:
            value = match.group(1)
            if value == "${{ matrix.os }}":
                matrices = re.findall(r"^\s*os:\s*\[([^\]]*)\]\s*$", text, re.M)
                labels = {item.strip() for matrix in matrices for item in matrix.split(",")}
                if not matrices or not labels <= HOSTED:
                    failures.append(f"{name}:{number}: matrix runner is not GitHub-hosted")
            elif value not in HOSTED:
                failures.append(f"{name}:{number}: runs-on is not a GitHub-hosted label")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    workflow_dir = args.root / ".github" / "workflows"
    names = sorted(p.name for p in workflow_dir.glob("*.yml")) + sorted(
        p.name for p in workflow_dir.glob("*.yaml"))
    failures = []
    if not names:
        failures.append("no workflows found")
    if (workflow_dir / "self-hosted-runner-smoke.yml").exists():
        failures.append("self-hosted-runner-smoke.yml must not be published")
    for name in names:
        failures.extend(failures_for(name, (workflow_dir / name).read_text(encoding="utf-8")))
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print(f"PASS: {len(names)} public workflows use GitHub-hosted runners only")
    return 0


if __name__ == "__main__":
    sys.exit(main())
