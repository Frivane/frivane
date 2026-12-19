#!/usr/bin/env bash
# Independent best-effort cleanup for an owned ephemeral CI lifecycle attempt.
set -u -o pipefail
[[ $# -eq 1 && $1 = /* ]] || exit 64
evidence=$1
if [[ ! -e $evidence && ! -L $evidence ]]; then
  mkdir -m 0700 -- "$evidence"
fi
[[ -d $evidence && ! -L $evidence && $(stat -c '%u:%a' "$evidence") == 0:700 ]] || exit 65
owner=$evidence/owner.txt
if [[ ! -f $owner || -L $owner ]]; then
  printf '%s\n' 'no owned lifecycle marker; no package mutation' > "$evidence/cleanup-status.txt"
  exit 0
fi
expected="${GITHUB_SHA:-} ${GITHUB_RUN_ID:-} ${GITHUB_RUN_ATTEMPT:-} $(cat /proc/sys/kernel/random/boot_id)"
if [[ $(cat "$owner") != "$expected" ]]; then
  printf '%s\n' 'owned lifecycle marker mismatch; no package mutation' > "$evidence/cleanup-status.txt"
  exit 65
fi

package_state() {
  local label=$1 result code
  result=$(LC_ALL=C timeout -k 5s 10s dpkg-query -W -f='${Status}' frivane-client \
    2> "$evidence/dpkg-query-$label.err")
  code=$?
  printf '%d %s\n' "$code" "$result" > "$evidence/dpkg-query-$label.status"
  if [[ $code -eq 0 && -n $result ]]; then
    return 0  # Package has an actual database record.
  fi
  if [[ $code -eq 1 && -z $result ]] && \
     grep -Fxq 'dpkg-query: no packages found matching frivane-client' "$evidence/dpkg-query-$label.err" && \
     LC_ALL=C timeout -k 5s 10s dpkg-query -W -f='${Status}' dpkg > "$evidence/dpkg-database-$label.status" 2>&1; then
    return 1  # Exact absent case with healthy package database.
  fi
  return 2  # I/O, timeout, malformed or unknown state.
}

capture_ok=1
capture_network() {
  local family=$1 kind=$2 stage=$3 file
  file="$evidence/cleanup-ipv${family}-${kind}-${stage}.json"
  if ! python3 -I -B "$(dirname "${BASH_SOURCE[0]}")/capture-network.py" "$family" "$kind" "$file" > "$file.validate" 2>&1; then
    capture_ok=0
  fi
}

for family in 4 6; do
  capture_network "$family" routes before
  capture_network "$family" rules before
done
timeout -k 5s 10s systemctl show aegis-client.service -p ActiveState -p ExecMainStartTimestampMonotonic -p NRestarts > "$evidence/cleanup-client-before.txt" 2>&1
printf '%d\n' "$?" > "$evidence/cleanup-client-before.exit"
timeout -k 5s 10s dpkg-query -W -f='${Package} ${Status}\n' frivane-client > "$evidence/cleanup-package-before.txt" 2>&1
printf '%d\n' "$?" > "$evidence/cleanup-package-before.exit"

package_state before
initial_state=$?
if [[ $initial_state -eq 0 ]]; then
  timeout -k 10s 90s dpkg --configure frivane-client > "$evidence/cleanup-configure.log" 2>&1
  configure_exit=$?
  printf '%s\n' "$configure_exit" > "$evidence/cleanup-configure.exit"
  timeout -k 10s 90s dpkg -P frivane-client > "$evidence/cleanup-purge.log" 2>&1
  purge_exit=$?
  printf '%s\n' "$purge_exit" > "$evidence/cleanup-purge.exit"
fi

for family in 4 6; do
  capture_network "$family" routes after
  capture_network "$family" rules after
done
timeout -k 5s 10s systemctl show aegis-client.service -p ActiveState -p ExecMainStartTimestampMonotonic -p NRestarts > "$evidence/cleanup-client-after.txt" 2>&1
printf '%d\n' "$?" > "$evidence/cleanup-client-after.exit"
timeout -k 5s 10s dpkg-query -W -f='${Package} ${Status}\n' frivane-client > "$evidence/cleanup-package-after.txt" 2>&1
printf '%d\n' "$?" > "$evidence/cleanup-package-after.exit"
timeout -k 5s 10s journalctl -q -b -u aegis-client.service --no-pager -o cat > "$evidence/cleanup-client-journal.log" 2>&1
printf '%d\n' "$?" > "$evidence/cleanup-client-journal.exit"
package_state after
final_state=$?
if [[ $final_state -ne 1 ]]; then
  printf '%s\n' 'owned package remains after bounded cleanup' > "$evidence/cleanup-status.txt"
  exit 1
fi
if [[ $initial_state -eq 2 ]]; then
  printf '%s\n' 'package database check was inconclusive before cleanup' > "$evidence/cleanup-status.txt"
  exit 1
fi
baseline_ok=$capture_ok
for family in 4 6; do
  for kind in routes rules; do
    baseline="$evidence/ipv${family}-${kind}-before.json"
    after="$evidence/cleanup-ipv${family}-${kind}-after.json"
    if [[ ! -f $baseline || ! -f $after ]] || \
       ! python3 -I -B "$(dirname "${BASH_SOURCE[0]}")/validate-network-json.py" "$baseline" >/dev/null 2>&1 || \
       ! cmp -s "$baseline" "$after"; then
      printf 'MISMATCH_OR_MISSING ipv%s %s\n' "$family" "$kind" >> "$evidence/baseline-comparison.txt"
      baseline_ok=0
    else
      printf 'MATCH ipv%s %s\n' "$family" "$kind" >> "$evidence/baseline-comparison.txt"
    fi
  done
done
if [[ $baseline_ok -ne 1 ]]; then
  printf '%s\n' 'owned package absent; independent network baseline incomplete or mismatched' > "$evidence/cleanup-status.txt"
  exit 1
fi
printf '%s\n' 'owned package absent and route/rule baseline matched after bounded cleanup' > "$evidence/cleanup-status.txt"
