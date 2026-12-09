#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONFIG="${ROOT}/scripts/security/cargo-audit.toml"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

grep -Fq 'ignore = ["RUSTSEC-2026-0173", "RUSTSEC-2023-0071", "RUSTSEC-2026-0543"]' "${CONFIG}"
grep -Fq 'deny = ["warnings"]' "${CONFIG}"
grep -Fq 'bash scripts/security/audit-dependencies.sh' "${ROOT}/.github/workflows/ci.yml"
grep -Fq 'cargo audit --deny warnings --file' "${ROOT}/scripts/security/audit-dependencies.sh"
grep -Fq 'cp "${POLICY}" "${AUDIT_WORKDIR}/.cargo/audit.toml"' "${ROOT}/scripts/security/audit-dependencies.sh"
python3 - "${ROOT}/.github/workflows/ci.yml" <<'PY'
from pathlib import Path
import sys

workflow = Path(sys.argv[1]).read_text()
job = workflow.split("\n  dependency-security:\n", 1)[1].split("\n  rust:\n", 1)[0]
steps = (
    "      - name: Install Rust 1.97.1\n",
    "      - name: Dependency audit policy contract\n",
    "      - name: Install dependency auditor\n",
    "      - name: Dependency vulnerability audit\n",
)
positions = [job.index(step) for step in steps]
assert positions == sorted(positions), "dependency-security audit step order changed"
contract = job.split(steps[1], 1)[1].split("      - name: ", 1)[0]
assert "        if: ${{ !cancelled() }}\n" in contract
assert "        run: bash scripts/test-cargo-audit-policy-contract.sh\n" in contract
PY

# Exercise policy discovery, exact lockfile selection, audit failure propagation
# and temporary-directory cleanup without consulting an advisory database.
mkdir -p "${TMP}/bin"
cat >"${TMP}/bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "$#" == 6 && "$1" == audit && "$2" == --deny && "$3" == warnings && "$4" == --file ]]
[[ "$6" == --no-fetch ]]
[[ "$5" == "${AUDIT_EXPECTED_ROOT}/Cargo.lock" || \
   "$5" == "${AUDIT_EXPECTED_ROOT}/tools/macos/aegis-network-extension/Cargo.lock" || \
   "$5" == "${AUDIT_EXPECTED_ROOT}/third_party/h2/Cargo.lock" || \
   "$5" == "${AUDIT_EXPECTED_ROOT}/third_party/quinn-proto/Cargo.lock" ]]
cmp .cargo/audit.toml "${AUDIT_EXPECTED_ROOT}/scripts/security/cargo-audit.toml"
pwd >"${AUDIT_OBSERVED_CWD}"
printf '%s\n' "$5" >>"${AUDIT_OBSERVED_FILES}"
if [[ "$5" == "${AUDIT_FIXTURE_FAIL_LOCK}" ]]; then
  exit 37
fi
EOF
chmod +x "${TMP}/bin/cargo"
for failing_lock in none root macos h2 quinn; do
  case "${failing_lock}" in
    none) fail_path=""; expected_exit=0 ;;
    root) fail_path="${ROOT}/Cargo.lock"; expected_exit=37 ;;
    macos) fail_path="${ROOT}/tools/macos/aegis-network-extension/Cargo.lock"; expected_exit=37 ;;
    quinn) fail_path="${ROOT}/third_party/quinn-proto/Cargo.lock"; expected_exit=37 ;;
    h2) fail_path="${ROOT}/third_party/h2/Cargo.lock"; expected_exit=37 ;;
  esac
  : >"${TMP}/audit-files"
  actual_exit=0
  PATH="${TMP}/bin:${PATH}" AUDIT_EXPECTED_ROOT="${ROOT}" \
    AUDIT_OBSERVED_CWD="${TMP}/audit-cwd" AUDIT_OBSERVED_FILES="${TMP}/audit-files" \
    AUDIT_FIXTURE_FAIL_LOCK="${fail_path}" \
    bash "${ROOT}/scripts/security/audit-dependencies.sh" --no-fetch || actual_exit=$?
  [[ "${actual_exit}" == "${expected_exit}" ]]
  [[ ! -e "$(cat "${TMP}/audit-cwd")" ]]
  case "${failing_lock}" in
    root) printf '%s\n' "${ROOT}/Cargo.lock" >"${TMP}/expected-files" ;;
    macos) printf '%s\n' "${ROOT}/Cargo.lock" \
         "${ROOT}/tools/macos/aegis-network-extension/Cargo.lock" >"${TMP}/expected-files" ;;
    h2) printf '%s\n' "${ROOT}/Cargo.lock" \
         "${ROOT}/tools/macos/aegis-network-extension/Cargo.lock" \
         "${ROOT}/third_party/h2/Cargo.lock" >"${TMP}/expected-files" ;;
    *) printf '%s\n' "${ROOT}/Cargo.lock" \
         "${ROOT}/tools/macos/aegis-network-extension/Cargo.lock" \
         "${ROOT}/third_party/h2/Cargo.lock" \
         "${ROOT}/third_party/quinn-proto/Cargo.lock" >"${TMP}/expected-files" ;;
  esac
  cmp "${TMP}/audit-files" "${TMP}/expected-files"
done


# Удаление активного lock и появление нового CI-потребителя должны отказать.
python3 -I -B - "${ROOT}" "${TMP}" <<'PY_COVERAGE'
from pathlib import Path
import runpy
import sys

root, temporary = map(Path, sys.argv[1:])
check = runpy.run_path(str(root / 'scripts/security/check-audit-lock-coverage.py'))['check']
locks = ['third_party/h2/Cargo.lock', 'third_party/quinn-proto/Cargo.lock']
check(root, locks)
for omitted in locks:
    try:
        check(root, [lock for lock in locks if lock != omitted])
    except ValueError as error:
        assert omitted in str(error)
    else:
        raise AssertionError('Пропущенный активный lock не отклонён: ' + omitted)
fixture = temporary / 'coverage'
(fixture / '.github/workflows').mkdir(parents=True)
(fixture / 'scripts').mkdir()
(fixture / 'third_party/new-protocol').mkdir(parents=True)
(fixture / 'third_party/new-protocol/Cargo.lock').touch()
(fixture / '.github/workflows/ci.yml').write_text('run: bash scripts/entry.sh\n')
(fixture / 'scripts/entry.sh').write_text('bash scripts/protocol.sh\n')
(fixture / 'scripts/protocol.sh').write_text(
    'cp -R "$root/third_party/new-protocol" "$work/proto"\n'
    'cargo test --locked --manifest-path "$work/proto/Cargo.toml"\n')
try:
    check(fixture, locks)
except ValueError as error:
    assert 'third_party/new-protocol/Cargo.lock' in str(error)
else:
    raise AssertionError('Новый косвенный CI-потребитель не отклонён')
check(fixture, locks + ['third_party/new-protocol/Cargo.lock'])
PY_COVERAGE

# RUSTSEC-2026-0543 (chrono unmaintained): lockfile, manifest, policy and
# review-date binding with negative fixtures; needs no Cargo.
python3 -I -B "${ROOT}/scripts/security/check-chrono-advisory-exposure.py" "${ROOT}"

cargo tree \
  --manifest-path "${ROOT}/Cargo.toml" \
  --workspace \
  --all-features \
  --target all \
  --locked \
  --prefix none \
  --format '{p}' \
  >"${TMP}/tree.txt"

cargo tree \
  --manifest-path "${ROOT}/tools/macos/aegis-network-extension/Cargo.toml" \
  --all-features \
  --target all \
  --locked \
  --prefix none \
  --format '{p}' \
  >"${TMP}/macos-tree.txt"

grep -Fq 'name = "proc-macro-error2"' "${ROOT}/Cargo.lock" || {
  echo "proc-macro-error2 is no longer in Cargo.lock; remove the stale audit ignore" >&2
  exit 1
}
if grep -Eq '^proc-macro-error2 v' "${TMP}/tree.txt"; then
  echo "RUSTSEC-2026-0173 ignore is unsafe: proc-macro-error2 entered the active graph" >&2
  exit 1
fi
if grep -Eq '^proc-macro-error2 v' "${TMP}/macos-tree.txt"; then
  echo "RUSTSEC-2026-0173 ignore is unsafe: proc-macro-error2 entered the macOS extension active graph" >&2
  exit 1
fi

# RUSTSEC-2023-0071 is admitted only for the exact russh-pinned rsa prerelease.
# aegis-provision owns the SSH implementation; aegis-winctl (Windows UI) and
# aegis-android-jni (Android own-server install) are its only callers. No
# other crate may reach this branch or use RSA/russh directly.
python3 -I - "${ROOT}" <<'PY'
from pathlib import Path
import subprocess
import sys
import tomllib

EXPOSURE = {"rsa": ["russh", "ssh-key"], "russh": ["aegis-provision"],
            "ssh-key": ["russh"],
            "aegis-provision": ["aegis-android-jni", "aegis-winctl"],
            "aegis-android-jni": [], "aegis-winctl": []}


def violation(packages, other_locks):
    versions, dependents = {}, {}
    for package in packages:
        versions.setdefault(package["name"], set()).add(package["version"])
        for dep in package.get("dependencies", []):
            dependents.setdefault(dep.split()[0], set()).add(package["name"])
    rsa = versions.get("rsa", set())
    if rsa != {"0.10.0-rc.18"}:
        return f"RUSTSEC-2023-0071 ignore is stale or unsafe: rsa versions {sorted(rsa)}"
    if versions.get("russh") != {"0.65.1"}:
        return f"russh changed to {sorted(versions.get('russh', set()))}; re-review RUSTSEC-2023-0071"
    for name, expected in EXPOSURE.items():
        actual = sorted(dependents.get(name, set()))
        if actual != expected:
            return f"RUSTSEC-2023-0071 exposure changed: {name} dependents {actual}, expected {expected}"
    for lock, lock_packages in other_locks.items():
        if any(p["name"] in EXPOSURE for p in lock_packages):
            return f"RUSTSEC-2023-0071 ignore is unsafe: rsa exposure entered {lock}"
    return None


root = Path(sys.argv[1])
packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]
other = {lock: tomllib.loads((root / lock).read_text())["package"]
         for lock in ("tools/macos/aegis-network-extension/Cargo.lock", "third_party/h2/Cargo.lock",
                      "third_party/quinn-proto/Cargo.lock")}
error = violation(packages, other)
if error:
    sys.exit(error)


def mutated(change):
    rows = [dict(p, dependencies=list(p.get("dependencies", []))) for p in packages]
    change(rows)
    return rows


def add_dependency(rows, package, dependency):
    next(p for p in rows if p["name"] == package)["dependencies"].append(dependency)


def set_version(rows, package, version):
    next(p for p in rows if p["name"] == package)["version"] = version


fixtures = {
    "client reaches russh": lambda r: add_dependency(r, "aegis-client", "russh"),
    "another package reaches ssh-key": lambda r: add_dependency(r, "aegis-server", "ssh-key"),
    "another package reaches rsa": lambda r: add_dependency(r, "aegis-core", "rsa"),
    "client reaches aegis-provision": lambda r: add_dependency(r, "aegis-client", "aegis-provision"),
    "server reaches aegis-provision": lambda r: add_dependency(r, "aegis-server", "aegis-provision"),
    "downstream reaches Windows caller": lambda r: add_dependency(r, "aegis-server", "aegis-winctl"),
    "Windows caller no longer owns provision": lambda r: next(p for p in r if p["name"] == "aegis-winctl")["dependencies"].remove("aegis-provision"),
    "downstream reaches Android caller": lambda r: add_dependency(r, "aegis-server", "aegis-android-jni"),
    "Android caller no longer owns provision": lambda r: next(p for p in r if p["name"] == "aegis-android-jni")["dependencies"].remove("aegis-provision"),
    "fixed rsa selected": lambda r: set_version(r, "rsa", "0.10.0"),
    "russh upgraded": lambda r: set_version(r, "russh", "0.66.0"),
    "rsa removed": lambda r: r.remove(next(p for p in r if p["name"] == "rsa")),
}
for label, change in fixtures.items():
    if violation(mutated(change), other) is None:
        sys.exit(f"RUSTSEC-2023-0071 contract fixture not refused: {label}")
if violation(packages, {"fixture.lock": [{"name": "ssh-key", "version": "0"}]}) is None:
    sys.exit("RUSTSEC-2023-0071 contract fixture not refused: exposure in another lockfile")

direct = subprocess.run(
    ["git", "-C", str(root), "grep", "-n", "-E", r"\brsa::|extern crate rsa|^rsa *=|\brussh\b|\bssh-key\b|\bssh_key::",
     "--", "*.rs", "*Cargo.toml", ":!third_party", ":!aegis-provision"],
    capture_output=True, text=True, check=False)
if direct.returncode not in (0, 1):
    sys.exit(f"git grep failed: {direct.stderr.strip()}")
if direct.stdout:
    sys.exit("RUSTSEC-2023-0071 ignore is unsafe: code outside aegis-provision uses rsa/russh/ssh-key\n" + direct.stdout)
PY

# RUSTSEC-2026-0543 premise: russh-util 0.52.0 declares chrono only for
# wasm32. chrono must be absent from the eleven workspace graphs below.
# x86_64-unknown-linux-musl is scripts/build-musl-release.sh (Alpine client
# and server; no CI job). armv7-unknown-linux-gnueabihf is the armv7l host
# triple in scripts/build-package-root.sh and scripts/build-release-bundle.sh
# (armhf packages; no CI cross job). aarch64-unknown-linux-musl has no build
# script. aarch64-apple-ios has no CI job and no build script in this tree.
# cargo tree --target reads the lock; do not install a target std here.
# russh in the graph shows the provisioning tree was resolved.
for target in \
  x86_64-unknown-linux-gnu \
  aarch64-unknown-linux-gnu \
  x86_64-apple-darwin \
  aarch64-apple-darwin \
  aarch64-linux-android \
  armv7-linux-androideabi \
  x86_64-linux-android \
  x86_64-pc-windows-msvc \
  aarch64-pc-windows-msvc \
  x86_64-unknown-linux-musl \
  armv7-unknown-linux-gnueabihf
do
  cargo tree --manifest-path "${ROOT}/Cargo.toml" --workspace --all-features \
    --target "${target}" --locked --prefix none --format '{p}' \
    >"${TMP}/chrono-${target}.txt"
  grep -Eq '^russh v0\.65\.1' "${TMP}/chrono-${target}.txt" || {
    echo "RUSTSEC-2026-0543 contract: russh absent from ${target} graph; tree not resolved" >&2
    exit 1
  }
  if grep -Eq '^chrono v' "${TMP}/chrono-${target}.txt"; then
    echo "RUSTSEC-2026-0543 ignore is unsafe: chrono entered the ${target} graph" >&2
    exit 1
  fi
done
for target in x86_64-apple-darwin aarch64-apple-darwin; do
  cargo tree --manifest-path "${ROOT}/tools/macos/aegis-network-extension/Cargo.toml" \
    --all-features --target "${target}" --locked --prefix none --format '{p}' \
    >"${TMP}/chrono-ne-${target}.txt"
  grep -Eq '^aegis-network-extension v' "${TMP}/chrono-ne-${target}.txt"
  if grep -Eq '^chrono v' "${TMP}/chrono-ne-${target}.txt"; then
    echo "RUSTSEC-2026-0543 ignore is unsafe: chrono entered the macOS extension ${target} graph" >&2
    exit 1
  fi
done

echo "cargo-audit policy contract: PASS"
