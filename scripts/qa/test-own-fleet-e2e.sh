#!/usr/bin/env bash
# Отложенная проверка сценария. Не вызывает настоящие provision/nft/curl.
set -euo pipefail
SCRIPT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/own-fleet-e2e.sh"
TEST_WORK="$(mktemp -d)"
trap 'rm -rf -- "$TEST_WORK"' EXIT
mkdir "$TEST_WORK/bin" "$TEST_WORK/state"
cat >"$TEST_WORK/bin/nft" <<'MOCK'
#!/usr/bin/env bash
if [[ "$1" == list ]]; then exit 1; fi
[[ "$1" == -f && "$2" == - ]] || exit 91
cat >"$BATCH"
printf 'batch\n' >>"$CALLS"
MOCK
chmod +x "$TEST_WORK/bin/nft"
export PATH="$TEST_WORK/bin:$PATH" BATCH="$TEST_WORK/batch" CALLS="$TEST_WORK/calls"
bash "$SCRIPT" plan >"$TEST_WORK/plan"
[[ ! -e "$CALLS" ]]
if bash "$SCRIPT" block-first >"$TEST_WORK/refused" 2>&1; then exit 1; fi
[[ ! -e "$CALLS" ]]
export AEGIS_OWN_FLEET_E2E=disposable-guests-only LAB_ROLE=client-guest
export E2E_WORK="$TEST_WORK/state" FIRST_RELAY=192.0.2.1:443
bash "$SCRIPT" block-first >"$TEST_WORK/result"
[[ "$(wc -l <"$CALLS" | tr -d ' ')" == 1 ]]
[[ -f "$E2E_WORK/firewall-owned" ]]
grep -q 'tcp dport 443 counter drop' "$BATCH"
grep -q 'udp dport 443 counter drop' "$BATCH"
if grep -Eq 'flush|delete|policy accept' "$BATCH"; then exit 1; fi
if FIRST_RELAY='192.0.2.1;accept:443' bash "$SCRIPT" block-first >"$TEST_WORK/bad" 2>&1; then exit 1; fi
[[ "$(wc -l <"$CALLS" | tr -d ' ')" == 1 ]]
printf 'Сценарий: проверки оболочки завершены.\n'
