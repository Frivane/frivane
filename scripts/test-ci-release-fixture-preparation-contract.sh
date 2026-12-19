#!/usr/bin/env bash
# Static CI orchestration guard; actual builder/installer checks remain in CI.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
python3 - "${ROOT}" "$@" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
if len(sys.argv) == 2:
    workflow = root / ".github/workflows/ci.yml"
elif len(sys.argv) == 4 and sys.argv[2] == "--workflow":
    workflow = pathlib.Path(sys.argv[3])
else:
    raise SystemExit("usage: test-ci-release-fixture-preparation-contract.sh [--workflow PATH]")

def require(condition, message):
    if not condition:
        raise SystemExit("release fixture CI contract: " + message)

text = workflow.read_text()
require(len(text) <= 1024 * 1024, "workflow input too large")
match = re.search(r"^  rust:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", text, re.M | re.S)
require(match is not None, "Rust job missing")
job = match.group(1)
starts = list(re.finditer(r"^      - name: (.+)$", job, re.M))
steps = {}
for index, start in enumerate(starts):
    name = start.group(1).strip().strip('"\'')
    require(name not in steps, "duplicate step name: " + name)
    end = starts[index + 1].start() if index + 1 < len(starts) else len(job)
    steps[name] = (start.start(), job[start.start():end])

prep_name = "Prepare real host release fixture for installer contracts"
sweep_name = "Contract: everything not named individually above"
require(prep_name in steps, "bounded actual release preparation missing")
require(sweep_name in steps, "original contract sweep missing")
prep_position, prep = steps[prep_name]
sweep_position, sweep = steps[sweep_name]
require(prep_position < sweep_position, "release preparation must precede contract sweep")
timeout = re.search(r"^        timeout-minutes: ([0-9]+)$", prep, re.M)
require(timeout is not None and 8 <= int(timeout.group(1)) <= 50,
        "cold compilation needs its own finite preparation budget")
deadline = re.search(r'^          timeout --signal=KILL ([1-9][0-9]*)m nice -n 10 '
                     r'bash ./scripts/build-release-bundle.sh "\$\{fixture_dir\}"$',
                     prep, re.M)
require(deadline is not None and 6 <= int(deadline.group(1)) <= int(timeout.group(1)) - 2,
        "owned build group needs a hard deadline before the outer step expires")
require(prep.count('bash ./scripts/build-release-bundle.sh "${fixture_dir}"') == 1,
        "preparation must invoke one actual release builder")
require("source ./scripts/lib/test-host-release-abi.sh" in prep
        and "aegis_test_use_host_release_abi" in prep,
        "preparation must use the same disposable-host ABI policy")
require('bash ./scripts/build-release-bundle.sh "${fixture_dir}"' in prep,
        "preparation must execute the real release builder")
require(re.search(r"(?m)^\s*(?:export\s+)?(?:AEGIS_BUILD_GIT_SHA|AEGIS_BUILD_TIMESTAMP|"
                  r"CARGO_TARGET_DIR|CARGO_BUILD_TARGET|RUSTUP_TOOLCHAIN|"
                  r"AEGIS_RELEASE_RUST_TOOLCHAIN)\s*=", prep) is None,
        "preparation must not override the source, timestamp, target cache or toolchain")
require('${RUNNER_TEMP}/installer-source-prebuild-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}' in prep,
        "preparation output must belong to this disposable run/attempt")
require('[[ -e "${fixture_dir}" || -L "${fixture_dir}" ]]' in prep,
        "preparation must refuse prior output and symlinks")
require("bash ./scripts/run-unwired-contracts.sh" in sweep,
        "original installer contract sweep must still execute")
runner = (root / "scripts/run-unwired-contracts.sh").read_text()
require("timeout 420 bash" in runner and "gtimeout 420 bash" in runner
        and "timeout=420" in runner,
        "original per-contract 420-second bounds must remain unchanged")
target_name = "test-install-server-relay-source-contract.sh"
for path in (root / ".github/workflows").glob("*.yml"):
    content = text if path.name == "ci.yml" else path.read_text()
    require(target_name not in content,
            "address contract would be silently omitted by filename matching: " + str(path))
native_name = "Native root SOCKS Finalize and generation seal readback"
require(native_name not in steps, "native installed fixture must not share canonical paths with Rust smoke contracts")
native_job = re.search(r"^  native-generation-seal:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)", text, re.M | re.S)
require(native_job is not None, "isolated native seal job missing")
native = native_job.group(1)
require("runs-on: [self-hosted, Linux, X64, aegis-linux]" in native and "needs:" not in native
        and native.split("    steps:\n", 1)[1].startswith("      - name: Require a disposable native seal host\n"),
        "native seal must be its own owned-x64 job that refuses a persistent runner first")
require("inputs.run_linux_extended == 'true'" in native and "github.event_name == 'pull_request'" in native,
        "native seal must run in the extended exact-source and PR gates")
require(native_name in native and "native-generation-seal-${{ github.run_id }}-${{ github.run_attempt }}" in native,
        "actual seal and receipt upload must belong to the isolated job")
require("- name: Prepare native generation seal packages\n        timeout-minutes: 40" in native,
        "cold package compilation needs a separate finite preparation budget")
require("- name: Native root SOCKS Finalize and generation seal readback\n        timeout-minutes: 10" in native,
        "actual installed fixture must keep its bounded install/readback step")
require(native.index("- name: Prepare native generation seal packages") < native.index("- name: Native root SOCKS"),
        "native package preparation must precede actual install/seal")
require("scripts/qa/test-native-generation-seal.py" in native
        and "frivane-client_*-15_amd64.deb" in native
        and '--source-sha "${GITHUB_SHA}"' in native,
        "native seal must execute the installed x86 fixture bound to this exact source")
print("PASS: real bounded release preparation precedes unchanged installer contract sweep; no address-contract exclusion")
PY

python3 -I -B -m unittest discover -s "${ROOT}/scripts/tests" -p 'test_native_generation_seal.py'
