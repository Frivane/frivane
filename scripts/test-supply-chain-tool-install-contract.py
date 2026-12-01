#!/usr/bin/env python3
"""Exercise the workflow's tool installation with an occupied Cargo bin dir."""

import os
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SUPPLY_WORKFLOW = ROOT / ".github/workflows/supply-chain.yml"
CI_WORKFLOW = ROOT / ".github/workflows/ci.yml"


def install_step(workflow: pathlib.Path, name: str) -> str:
    lines = workflow.read_text().splitlines()
    marker = f"      - name: {name}"
    start = lines.index(marker)
    run = lines.index("        run: |", start + 1)
    assert all(not line.startswith("      - ") for line in lines[start + 1 : run])
    body = []
    for line in lines[run + 1 :]:
        if line.startswith("      - "):
            break
        if not line.strip():
            continue
        assert line.startswith("          "), line
        body.append(line[10:])
    return "\n".join(body) + "\n"


class SupplyToolInstallContract(unittest.TestCase):
    def exercise_occupied_global_tools(self, script: str, expected_tools: list[str]):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            cargo_home = root / "cargo-home"
            global_bin = cargo_home / "bin"
            global_bin.mkdir(parents=True)
            for tool in ("cargo-deny", "cargo-audit", "cargo-cyclonedx"):
                (global_bin / tool).write_text("previous job binary\n")
            shim_bin = root / "shim-bin"
            shim_bin.mkdir()
            calls = root / "calls"
            shim = shim_bin / "cargo"
            shim.write_text(
                "#!/bin/sh\n"
                "set -eu\n"
                "test \"$1\" = install\n"
                "tool=$2\n"
                "shift 2\n"
                "install_root=\n"
                "locked=0\n"
                "version=\n"
                "while [ \"$#\" -gt 0 ]; do\n"
                "  case \"$1\" in\n"
                "    --root) install_root=$2; shift 2 ;;\n"
                "    --version) version=$2; shift 2 ;;\n"
                "    --locked) locked=1; shift ;;\n"
                "    *) shift ;;\n"
                "  esac\n"
                "done\n"
                "case \"$tool:$version:$locked\" in\n"
                "  cargo-deny:=0.20.2:1|cargo-audit:=0.22.2:1|cargo-cyclonedx:=0.5.9:1) ;;\n"
                "  *) echo \"missing reviewed tool pin or lock\" >&2; exit 102 ;;\n"
                "esac\n"
                "if [ -z \"$install_root\" ]; then install_root=$CARGO_HOME; fi\n"
                "if [ -e \"$install_root/bin/$tool\" ]; then\n"
                "  echo \"binary $tool already exists in destination\" >&2\n"
                "  exit 101\n"
                "fi\n"
                "mkdir -p \"$install_root/bin\"\n"
                "touch \"$install_root/bin/$tool\"\n"
                "chmod +x \"$install_root/bin/$tool\"\n"
                "printf '%s %s\\n' \"$tool\" \"$install_root\" >> \"$AEGIS_TEST_CALLS\"\n"
            )
            shim.chmod(0o755)
            github_path = root / "github-path"
            env = os.environ.copy()
            env.update(
                CARGO_HOME=str(cargo_home),
                RUNNER_TEMP=str(root / "runner-temp"),
                GITHUB_PATH=str(github_path),
                AEGIS_TEST_CALLS=str(calls),
                PATH=str(shim_bin) + os.pathsep + env["PATH"],
            )
            (root / "runner-temp").mkdir()
            result = subprocess.run(
                ["bash", "-e", "-o", "pipefail", "-c", script],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            installed = [line.split(" ", 1) for line in calls.read_text().splitlines()]
            self.assertEqual(
                [name for name, _ in installed],
                expected_tools,
            )
            roots = {path for _, path in installed}
            self.assertEqual(len(roots), 1)
            install_root = pathlib.Path(roots.pop())
            self.assertEqual(install_root.parent, root / "runner-temp")
            self.assertEqual(github_path.read_text(), str(install_root / "bin") + "\n")
            for tool in ("cargo-deny", "cargo-audit", "cargo-cyclonedx"):
                self.assertEqual((global_bin / tool).read_text(), "previous job binary\n")

    def test_existing_global_tools_cannot_collide_with_supply_install(self):
        self.exercise_occupied_global_tools(
            install_step(SUPPLY_WORKFLOW, "Install pinned verification tools"),
            ["cargo-deny", "cargo-audit", "cargo-cyclonedx"],
        )

    def test_existing_global_auditor_cannot_collide_with_ci_install(self):
        self.exercise_occupied_global_tools(
            install_step(CI_WORKFLOW, "Install dependency auditor"),
            ["cargo-audit"],
        )


if __name__ == "__main__":
    unittest.main()
