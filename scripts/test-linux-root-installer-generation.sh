#!/usr/bin/env bash
# Root-only installer generation tests. They are #[ignore]d in the runner-user
# test sweep because their production readers require root-owned protected
# directories. This runs the already compiled test binary itself as root,
# selects exactly these tests and requires each to pass, so no assertion is
# skipped and no root-owned Cargo output is created.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[[ "$(uname -s)" == Linux ]] || { echo 'root installer generation contract requires Linux' >&2; exit 1; }
cd "${ROOT}"
build_messages="$(mktemp)"
trap 'rm -f "${build_messages}"' EXIT
# The same workspace and features as the preceding test sweep, so the binary
# that ran the non-root half is the one reused here.
cargo test --locked --workspace --all-features --no-run --message-format=json >"${build_messages}"
test_binary="$(jq -rs '
  [.[] | select(.reason == "compiler-artifact" and .target.name == "aegis-client"
    and .target.kind == ["bin"] and .profile.test == true and .executable != null) | .executable]
  | if length == 1 then .[0] else error("expected one client binary test executable") end
' "${build_messages}")"
[[ ! -L "${test_binary}" && -f "${test_binary}" && -x "${test_binary}" ]]
test_binary="$(realpath "${test_binary}")"
target_root="$(realpath "${CARGO_TARGET_DIR:-${ROOT}/target}")"
case "${test_binary}" in
  "${target_root}"/debug/deps/aegis_client-*) ;;
  *) echo 'unexpected client test executable location' >&2; exit 1 ;;
esac
for selector in \
  profile_auto_transaction::installer_v2_generation::boot_pointer_version_tests::copied_v1_refuses_including_archives_but_null_v1_and_new_v2_are_typed \
  profile_auto_transaction::installer_v2_generation::tests::sealed_boot_successor_reopens_distinct_pointer_with_and_without_stopped_predecessor
do
  listed="$(timeout --kill-after=5s 30s "${test_binary}" --exact "${selector}" --ignored --list)"
  printf '%s\n' "${listed}" | awk -v expected="${selector}: test" \
    '$0 == expected { count++ } END { exit count == 1 ? 0 : 1 }' || {
      echo "root installer generation contract must select exactly ${selector}" >&2; exit 1;
    }
  status=0
  executed="$(timeout --kill-after=5s 120s sudo -n -- "${test_binary}" \
    --exact "${selector}" --ignored --nocapture --test-threads=1)" || status=$?
  printf '%s\n' "${executed}"
  (( status == 0 )) || exit "${status}"
  printf '%s\n' "${executed}" | awk \
    '/^test result: ok\. 1 passed; 0 failed; 0 ignored;/ { count++ }
     END { exit count == 1 ? 0 : 1 }' || {
      echo "root installer generation contract did not pass exactly ${selector}" >&2; exit 1;
    }
done
