#!/usr/bin/env bash
# Run every contract the workflow does not name individually.
#
# The repo had 156 contract scripts and CI ran 46. The other 110 passed when
# anyone ran them by hand and guarded nothing in between, which is the same as
# not having them: an unenforced contract and an unenforceable one look
# identical from the outside.
#
# This inverts the default. Every scripts/test-*contract*.sh runs here unless
# it is either named explicitly in a workflow step or listed in EXCLUDE below
# WITH A REASON. Adding a contract now wires it in automatically; excluding one
# takes a deliberate edit that says why.
#
# Empirically triaged 2026-08-12 on Linux: of the 98 candidates that need only
# cargo, shell, python or root networking, 85 passed as-is.
#
# --release-delivery-batch-follows: the caller guarantees that the mandatory
# release-delivery batch (scripts/qa/release-delivery-contract-batch-r1.py)
# runs in the same job whenever this sweep runs. Its roster is then skipped
# here and executed once, under the batch's stricter rules (zero-exit SKIP
# refused, root variant, failure-collecting logs). Without the flag the
# selection is unchanged. On the persistent x64 runner the repeat cost
# 660-672 s per run (CHG-2026-11-12-70).
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT}"

delegate_to_batch=false
case "$#:${1-}" in
  0:) ;;
  1:--release-delivery-batch-follows) delegate_to_batch=true ;;
  *)
    echo "usage: $0 [--release-delivery-batch-follows]" >&2
    exit 2
    ;;
esac

# Read the literal roster without importing the batch module. Anything but one
# literal tuple of plain contract file names refuses the whole sweep before a
# single contract runs, so an unreadable roster can never drop coverage.
BATCH_ROSTER_PARSER='
import ast, re, sys
path = sys.argv[1]
try:
    tree = ast.parse(open(path, encoding="utf-8").read(), path)
except (OSError, SyntaxError, ValueError) as error:
    raise SystemExit("release delivery batch roster unreadable: %s" % error)
values = [node.value for node in tree.body
          if isinstance(node, ast.Assign)
          and any(isinstance(target, ast.Name) and target.id == "SCRIPTS"
                  for target in node.targets)]
if len(values) != 1:
    raise SystemExit("release delivery batch roster must be assigned exactly once")
try:
    names = ast.literal_eval(values[0])
except Exception:
    raise SystemExit("release delivery batch roster must be a literal tuple")
if not isinstance(names, tuple) or not names:
    raise SystemExit("release delivery batch roster must be a non-empty tuple")
for name in names:
    if not isinstance(name, str) or not re.fullmatch(
            r"test-[A-Za-z0-9][A-Za-z0-9._-]*-contract\.sh", name):
        raise SystemExit("release delivery batch roster entry is not a contract file name: %r" % (name,))
print("\n".join(dict.fromkeys(names)))
'

declare -a BATCH_ROSTER=()
if [[ "${delegate_to_batch}" == true ]]; then
  if ! roster_text="$(python3 -I -B -c "${BATCH_ROSTER_PARSER}" \
      scripts/qa/release-delivery-contract-batch-r1.py)"; then
    echo "refusing sweep: release delivery batch roster could not be read" >&2
    exit 1
  fi
  while IFS= read -r entry; do
    [[ -n "${entry}" ]] && BATCH_ROSTER+=("${entry}")
  done <<< "${roster_text}"
  if [[ ${#BATCH_ROSTER[@]} -eq 0 ]]; then
    echo "refusing sweep: release delivery batch roster is empty" >&2
    exit 1
  fi
fi

# Excluded, each with the reason it cannot run on a plain Linux CI runner.
# Anything not listed here runs. Keep the reasons specific enough that someone
# can tell whether they still apply.
declare -a EXCLUDE=(
  # --- needs a platform this job is not ---
  "macos-bootstrap-tempdir:macOS only"
  "macos-bpf-observer:macOS only"
  "macos-client-service-model:macOS only"
  "macos-networkextension-system-wide-proof:macOS only"
  "macos-release-cargo-resolution:macOS only"
  "macos-utun-w3-relay-path-proof:macOS only"
  "macos-utun-w4-policy-cleanup:macOS only"
  "macos-utun-w5-controlled-external-relay-path:macOS only"
  "macos-wide-pf:macOS only"
  "windows-install-scaffold:Windows only"
  "windows-reboot-proof-powershell-wrapper:Windows only"
  "windows-uninstall-scaffold:Windows only"
  "windows-wide-service-reboot-proof:Windows only"
  "phase-d-windows-dns-udp-next-scope:Windows only"
  "phase-d-windows-reach-evidence:Windows only"
  "windows-wfp-proof-manual:Windows only, manual"
  # --- needs infrastructure a runner does not have ---
  "adversarial-gateway-docker:needs a Docker gateway container"
  "phase-c-fronted-transport-two-vps-live-runner:needs two live VPS"
  "redeploy-two-vps-current-bundle:needs two live VPS"
  "redeploy-two-vps-release:needs two live VPS"
  # --- needs private custody input that public CI must never hold ---
  "chrome-canonical-ja4-parity:needs a separately supplied private SHA-bound captured Chrome ClientHello (AEGIS_PRIVATE_CHROME157_*) and fails closed without it by design (CHG-2026-11-14-315 r2); captured-browser parity belongs to the private signed parity receipt gate (release.yml signing-governance), never to public CI"
)

# Print the recorded reason and succeed when the contract is excluded, so an
# exclusion is never silent in the sweep log.
is_excluded() {
  local name="$1" entry
  for entry in "${EXCLUDE[@]}"; do
    if [[ "${entry%%:*}" == "${name}" ]]; then
      printf '%s\n' "${entry#*:}"
      return 0
    fi
  done
  return 1
}

named_in_workflow() {
  grep -qF "$1" .github/workflows/*.yml 2>/dev/null
}

owned_by_delivery_batch() {
  local base="$1" entry
  [[ "${delegate_to_batch}" == true ]] || return 1
  for entry in "${BATCH_ROSTER[@]}"; do
    [[ "${entry}" == "${base}" ]] && return 0
  done
  return 1
}

run_with_timeout() {
  local script="$1"
  if command -v timeout >/dev/null 2>&1; then
    timeout 420 bash "${script}"
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout 420 bash "${script}"
  else
    python3 - "${script}" <<'PY'
import subprocess
import sys

try:
    completed = subprocess.run(["bash", sys.argv[1]], timeout=420, check=False)
except subprocess.TimeoutExpired:
    print(f"contract timed out after 420s: {sys.argv[1]}", file=sys.stderr)
    raise SystemExit(124)
raise SystemExit(completed.returncode)
PY
  fi
}

pass=0; fail=0; skipped=0; delegated=0
declare -a FAILED=()
declare -a DELEGATED=()

for script in scripts/test-*contract*.sh; do
  base="$(basename "${script}")"
  name="${base#test-}"; name="${name%-contract.sh}"

  if named_in_workflow "${base}"; then
    continue  # a dedicated step already runs it
  fi
  if reason="$(is_excluded "${name}")"; then
    skipped=$((skipped + 1))
    printf 'contract: %s EXCLUDED (%s)\n' "${name}" "${reason}"
    continue
  fi
  if owned_by_delivery_batch "${base}"; then
    delegated=$((delegated + 1))
    DELEGATED+=("${name}")
    continue  # the release delivery batch in this job runs it
  fi

  # A cold build inside one contract can take minutes. Emit its name before
  # execution so live CI logs identify the active check instead of appearing
  # stalled until the entire suite finishes. Keep successful command output
  # suppressed; names and elapsed time contain no fixture credentials.
  started_at="${SECONDS}"
  printf 'contract: %s RUNNING\n' "${name}"
  if out="$(run_with_timeout "${script}" 2>&1)"; then
    pass=$((pass + 1))
    printf 'contract: %s PASS (%ss)\n' "${name}" "$((SECONDS - started_at))"
  else
    fail=$((fail + 1))
    FAILED+=("${name}")
    printf 'contract: %s FAIL (%ss)\n' "${name}" "$((SECONDS - started_at))"
    echo "--- FAIL ${name} ---"
    echo "${out}" | tail -20
  fi
done

echo
echo "unwired contracts: ${pass} passed, ${fail} failed, ${skipped} excluded by name"
if [[ "${delegate_to_batch}" == true ]]; then
  echo "${delegated} delegated to the release delivery batch: ${DELEGATED[*]-}"
fi

if [[ ${fail} -gt 0 ]]; then
  echo "failed: ${FAILED[*]}" >&2
  exit 1
fi
