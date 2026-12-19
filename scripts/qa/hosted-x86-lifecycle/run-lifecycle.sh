#!/usr/bin/env bash
# Client-only split DEB lifecycle on a fresh GitHub-hosted Ubuntu 24.04 x86_64 VM.
# No Aegis service is started. Workflow cleanup runs independently after failure.
set -euo pipefail

verify_postinst() {
  local postinst=$1
  [[ -f $postinst && ! -L $postinst ]] || return 1
  grep -Fxq 'command -v systemd-tmpfiles >/dev/null 2>&1' "$postinst" || return 1
  grep -Fxq 'systemd-tmpfiles --create /usr/lib/tmpfiles.d/aegis-client.conf' "$postinst" || return 1
  grep -Fq 'if [ "${1:-}" = configure ] && [ -z "${2:-}" ]; then' "$postinst" || return 1
  grep -Fq 'systemctl preset --preset-mode=enable-only aegis-client.service' "$postinst" || return 1
  ! grep -Eq 'systemd-tmpfiles.*\|\|[[:space:]]*true' "$postinst" || return 1
  sh -n "$postinst"
}

verify_control_scripts() {
  local control_dir=$1 script
  [[ ! -e $control_dir/preinst ]] || return 1
  for script in postinst prerm postrm; do
    [[ -f $control_dir/$script && ! -L $control_dir/$script ]] || return 1
    sh -n "$control_dir/$script" || return 1
    # The client-only lifecycle allows preset, disable and daemon-reload,
    # but never a transient start/restart from a maintainer script.
    ! grep -Eiq 'systemctl.*[[:space:]](start|restart|try-restart|reload-or-restart)([[:space:]]|$)' "$control_dir/$script" || return 1
    ! grep -Eiq 'systemctl.*([[:space:]](enable|preset).*--now|--now.*[[:space:]](enable|preset))' "$control_dir/$script" || return 1
  done
  verify_postinst "$control_dir/postinst"
}

verify_ci_receipt() {
  local receipt=$1 source=$2 package_sha=$3 basename=$4
  python3 -I -B - "$receipt" "$source" "$package_sha" "$basename" <<'PY'
import json, pathlib, re, sys
def unique(pairs):
  result = {}
  for key, value in pairs:
    assert key not in result, 'duplicate JSON field'
    result[key] = value
  return result
receipt = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'), object_pairs_hook=unique)
assert set(receipt) == {'schema', 'source_sha', 'cargo_lock_sha256', 'package',
                        'package_sha256', 'signed', 'installed'}
assert receipt.get('schema') == 'aegis_unsigned_x86_64_deb_ci_v1'
assert receipt.get('source_sha') == sys.argv[2]
assert receipt.get('package_sha256') == sys.argv[3]
assert receipt.get('package') == sys.argv[4]
assert receipt.get('signed') is False and receipt.get('installed') is False
assert re.fullmatch(r'[0-9a-f]{64}', receipt.get('cargo_lock_sha256', ''))
PY
}

# Local read-only scriptlet check, used before the final package is available.
if [[ ${1:-} == --check-postinst ]]; then
  [[ $# -eq 2 ]] || exit 64
  verify_postinst "$2"
  exit $?
fi
if [[ ${1:-} == --check-control ]]; then
  [[ $# -eq 2 ]] || exit 64
  verify_control_scripts "$2"
  exit $?
fi
if [[ ${1:-} == --check-receipt ]]; then
  [[ $# -eq 5 ]] || exit 64
  verify_ci_receipt "$2" "$3" "$4" "$5"
  exit $?
fi

usage() {
  echo 'usage: run-lifecycle.sh CLIENT_DEB EXPECTED_SHA256 SOURCE_SHA CI_RECEIPT EVIDENCE_DIR' >&2
  exit 64
}
[[ $# -eq 5 ]] || usage
package=$1
expected_sha=$2
source_sha=$3
ci_receipt=$4
evidence=$5
[[ $expected_sha =~ ^[a-f0-9]{64}$ && $source_sha =~ ^[a-f0-9]{40}$ ]] || exit 65
[[ $package = /* && $ci_receipt = /* && $evidence = /* ]] || exit 65
[[ -f $package && ! -L $package && -f $ci_receipt && ! -L $ci_receipt ]] || exit 65
[[ ! -e $evidence && ! -L $evidence ]] || exit 65
[[ $EUID -eq 0 && $(uname -m) == x86_64 ]] || exit 65
[[ $(. /etc/os-release; printf '%s:%s' "$ID" "$VERSION_ID") == ubuntu:24.04 ]] || exit 65
[[ $(cat /proc/1/comm) == systemd ]] || exit 65
virt_name=$(python3 -I -B "$(dirname "${BASH_SOURCE[0]}")/verify-hosted-virt.py") || exit 65
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 65
case "${GITHUB_REPOSITORY:-}" in
  example-org/aegis|example-org/aegis) ;;
  *) exit 65 ;;
esac
[[ ${GITHUB_SHA:-} == "$source_sha" ]] || exit 65
[[ ${GITHUB_EVENT_NAME:-} == workflow_dispatch ]] || exit 65
if [[ ${GITHUB_REF:-} != refs/heads/reviewer_a/beta-stabilization-20261012 ]]; then
  [[ ${GITHUB_REF:-} == "refs/tags/aegis-ci-full-$source_sha" ]] || exit 65
  [[ ${AEGIS_CI_FULL_MATRIX:-} == true ]] || exit 65
else
  [[ ${GITHUB_REPOSITORY:-} == example-org/aegis ]] || exit 65
fi
[[ ${AEGIS_HOSTED_X86_LIFECYCLE:-} == "${GITHUB_RUN_ID:-}:${GITHUB_RUN_ATTEMPT:-}:$source_sha" ]] || exit 65
[[ $(sha256sum "$package" | cut -d ' ' -f 1) == "$expected_sha" ]] || exit 65
[[ $(timeout -k 10s 15s dpkg-deb -f "$package" Package) == frivane-client ]] || exit 65
[[ $(timeout -k 10s 15s dpkg-deb -f "$package" Architecture) == amd64 ]] || exit 65
python3 -I -B "$(dirname "${BASH_SOURCE[0]}")/verify-clean-dpkg.py" || exit 65
[[ $(timeout -k 10s 15s systemctl show aegis-client.service -p LoadState --value) == not-found ]] || exit 65
[[ $(timeout -k 10s 15s systemctl show aegis-server.service -p LoadState --value) == not-found ]] || exit 65
verify_ci_receipt "$ci_receipt" "$source_sha" "$expected_sha" "$(basename "$package")" || exit 65

# The final package must contain the corrected, required setup call and
# first-configure-only preset. Extracting control does not run its scripts.
control_dir=$(mktemp -d /tmp/aegis-client-control.XXXXXXXX)
trap 'rm -rf -- "$control_dir"' EXIT
timeout -k 10s 15s dpkg-deb -e "$package" "$control_dir"
postinst=$control_dir/postinst
verify_control_scripts "$control_dir" || exit 65
python3 -I -B "$(dirname "${BASH_SOURCE[0]}")/verify-control-source.py" \
  "$(dirname "${BASH_SOURCE[0]}")/../../build-split-deb-packages.sh" "$control_dir" || exit 65

mkdir -m 0700 -- "$evidence"
printf '%s %s %s %s\n' "$source_sha" "${GITHUB_RUN_ID}" "${GITHUB_RUN_ATTEMPT}" "$(cat /proc/sys/kernel/random/boot_id)" > "$evidence/owner.txt"
chmod 0600 "$evidence/owner.txt"
phase=preflight
on_exit() {
  code=$?
  set +e
  printf 'phase=%s\nexit=%d\n' "$phase" "$code" > "$evidence/terminal.txt"
  if [[ $code -ne 0 ]]; then
    echo "B03 client lifecycle failed at $phase; collect VM evidence before deleting it" >&2
    for family in 4 6; do
      timeout -k 10s 10s ip -j -"$family" route show > "$evidence/ipv${family}-routes-failure.json" 2> "$evidence/ipv${family}-routes-failure.err"
      timeout -k 10s 10s ip -j -"$family" rule show > "$evidence/ipv${family}-rules-failure.json" 2> "$evidence/ipv${family}-rules-failure.err"
    done
    timeout -k 10s 15s dpkg-query -W -f='${Package} ${Status}\n' frivane-client > "$evidence/package-failure.status" 2>&1
    timeout -k 10s 15s journalctl -q -b -u aegis-client.service --no-pager -o cat > "$evidence/client-journal-failure.log" 2>&1
  fi
  rm -rf -- "$control_dir"
}
trap on_exit EXIT
printf '%s\n' "$source_sha" > "$evidence/source.sha"
sha256sum "$package" > "$evidence/package.sha256"
sha256sum "$ci_receipt" > "$evidence/ci-receipt.sha256"
cp -- "$ci_receipt" "$evidence/ci-receipt.json"
timeout -k 10s 15s dpkg-deb -f "$package" Package Version Architecture > "$evidence/package.fields"
for script in postinst prerm postrm; do
  cp -- "$control_dir/$script" "$evidence/$script"
  sha256sum "$control_dir/$script" >> "$evidence/control-scripts.sha256"
done
uname -a > "$evidence/uname.txt"
timeout -k 10s 10s systemd-detect-virt --vm > "$evidence/virt.txt"
timeout -k 10s 15s journalctl -q -b -u aegis-client.service --no-pager -o cat > "$evidence/client-journal-before.log"
[[ ! -s $evidence/client-journal-before.log ]]
for family in 4 6; do
  python3 -I -B "$(dirname "${BASH_SOURCE[0]}")/capture-network.py" "$family" routes "$evidence/ipv${family}-routes-before.json"
  python3 -I -B "$(dirname "${BASH_SOURCE[0]}")/capture-network.py" "$family" rules "$evidence/ipv${family}-rules-before.json"
done

assert_no_client_start() {
  local stage=$1
  timeout -k 10s 15s journalctl -q -b -u aegis-client.service --no-pager -o cat > "$evidence/client-journal-$stage.log"
  cmp -s "$evidence/client-journal-before.log" "$evidence/client-journal-$stage.log"
  [[ $(timeout -k 10s 15s systemctl show aegis-client.service -p ExecMainStartTimestampMonotonic --value) == 0 ]]
  [[ $(timeout -k 10s 15s systemctl show aegis-client.service -p ActiveEnterTimestampMonotonic --value) == 0 ]]
  [[ $(timeout -k 10s 15s systemctl show aegis-client.service -p NRestarts --value) == 0 ]]
}

phase=install
timeout -k 10s 90s dpkg -i "$package" > "$evidence/install.log" 2>&1
[[ $(timeout -k 10s 15s dpkg-query -W -f='${Status}' frivane-client) == 'install ok installed' ]]
[[ $(timeout -k 10s 15s systemctl show aegis-client.service -p ActiveState --value) == inactive ]]
[[ $(timeout -k 10s 15s systemctl is-enabled aegis-client.service) == disabled ]]
[[ $(timeout -k 10s 15s systemctl show aegis-server.service -p LoadState --value) == not-found ]]
[[ -x /usr/local/bin/aegis-client && ! -e /usr/local/bin/aegis-server ]]
timeout -k 10s 15s /usr/local/bin/aegis-client --version > "$evidence/client-version.txt" 2>&1
grep -Fq -- "$source_sha" "$evidence/client-version.txt"
assert_no_client_start install

phase=admin-enable-reapply
timeout -k 10s 20s systemctl enable aegis-client.service > "$evidence/enable.log" 2>&1
[[ $(timeout -k 10s 15s systemctl is-enabled aegis-client.service) == enabled ]]
timeout -k 10s 90s dpkg -i "$package" > "$evidence/reapply.log" 2>&1
[[ $(timeout -k 10s 15s systemctl is-enabled aegis-client.service) == enabled ]]
[[ $(timeout -k 10s 15s systemctl show aegis-client.service -p ActiveState --value) == inactive ]]
assert_no_client_start reapply

phase=admin-disable-reapply
timeout -k 10s 20s systemctl disable aegis-client.service > "$evidence/disable.log" 2>&1
[[ $(timeout -k 10s 15s systemctl is-enabled aegis-client.service) == disabled ]]
timeout -k 10s 90s dpkg -i "$package" > "$evidence/disable-reapply.log" 2>&1
[[ $(timeout -k 10s 15s systemctl is-enabled aegis-client.service) == disabled ]]
[[ $(timeout -k 10s 15s systemctl show aegis-client.service -p ActiveState --value) == inactive ]]
assert_no_client_start disable-reapply

phase=injected-failure
shim=$evidence/injected-bin
mkdir -m 0700 -- "$shim"
cat > "$shim/systemd-tmpfiles" <<'SHIM'
#!/bin/sh
printf '%s\n' "$*" >> "$AEGIS_TMPFILES_CALL_LOG"
exit 42
SHIM
chmod 0700 "$shim/systemd-tmpfiles"
set +e
env AEGIS_TMPFILES_CALL_LOG="$evidence/tmpfiles-injection.calls" \
  PATH="$shim:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  timeout -k 10s 90s dpkg -i "$package" > "$evidence/injected-failure.log" 2>&1
injected_rc=$?
set -e
printf '%d\n' "$injected_rc" > "$evidence/injected-failure.exit"
[[ $injected_rc -eq 1 ]]
[[ $(timeout -k 10s 15s dpkg-query -W -f='${Status}' frivane-client) == 'install ok half-configured' ]]
[[ -f $evidence/tmpfiles-injection.calls ]]
grep -Fxq -- '--create /usr/lib/tmpfiles.d/aegis-client.conf' "$evidence/tmpfiles-injection.calls"
grep -Fq 'exit status 42' "$evidence/injected-failure.log"
[[ $(timeout -k 10s 15s systemctl is-enabled aegis-client.service) == disabled ]]
[[ $(timeout -k 10s 15s systemctl show aegis-client.service -p ActiveState --value) == inactive ]]
assert_no_client_start injected-failure

phase=recover
timeout -k 10s 90s dpkg --configure frivane-client > "$evidence/recover.log" 2>&1
[[ $(timeout -k 10s 15s dpkg-query -W -f='${Status}' frivane-client) == 'install ok installed' ]]
[[ $(timeout -k 10s 15s systemctl is-enabled aegis-client.service) == disabled ]]
[[ $(timeout -k 10s 15s systemctl show aegis-client.service -p ActiveState --value) == inactive ]]
assert_no_client_start recover

phase=remove
timeout -k 10s 90s dpkg -r frivane-client > "$evidence/remove.log" 2>&1
[[ ! -e /usr/local/bin/aegis-client ]]
[[ $(timeout -k 10s 15s systemctl show aegis-client.service -p LoadState --value) == not-found ]]
timeout -k 10s 15s journalctl -q -b -u aegis-client.service --no-pager -o cat > "$evidence/client-journal-remove.log"
cmp -s "$evidence/client-journal-before.log" "$evidence/client-journal-remove.log"

phase=purge
timeout -k 10s 90s dpkg -P frivane-client > "$evidence/purge.log" 2>&1
[[ $(timeout -k 10s 15s dpkg-query -W -f='${Status}' frivane-client 2>/dev/null || :) == '' ]]
[[ ! -e /etc/default/aegis-client && ! -e /usr/lib/systemd/system/aegis-client.service ]]
[[ $(timeout -k 10s 15s systemctl show aegis-client.service -p LoadState --value) == not-found ]]
[[ $(timeout -k 10s 15s systemctl show aegis-server.service -p LoadState --value) == not-found ]]
timeout -k 10s 15s journalctl -q -b -u aegis-client.service --no-pager -o cat > "$evidence/client-journal-purge.log"
cmp -s "$evidence/client-journal-before.log" "$evidence/client-journal-purge.log"
for family in 4 6; do
  python3 -I -B "$(dirname "${BASH_SOURCE[0]}")/capture-network.py" "$family" routes "$evidence/ipv${family}-routes-after.json"
  python3 -I -B "$(dirname "${BASH_SOURCE[0]}")/capture-network.py" "$family" rules "$evidence/ipv${family}-rules-after.json"
  cmp -s "$evidence/ipv${family}-routes-before.json" "$evidence/ipv${family}-routes-after.json"
  cmp -s "$evidence/ipv${family}-rules-before.json" "$evidence/ipv${family}-rules-after.json"
done
phase=complete
echo 'CLIENT_DEB_LIFECYCLE_SCOPED_PASS; no client service start or full-wide acceptance' > "$evidence/verdict.txt"
