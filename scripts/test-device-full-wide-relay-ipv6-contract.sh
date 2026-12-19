#!/usr/bin/env bash
# Contract: the full-wide-tun activation probes follow what the relay offers
# for IPv6, and the guard never depends on it.
#   auto (default): IPv4 must pass; a failed IPv6 leg does not arm the failure,
#     IPv6 stays captured and blocked, the installer warns and records
#     relay_ipv6=blocked-no-server-v6; a passing IPv6 leg is the same as carried.
#   none: no IPv6 contact at all, same blocked record.
#   carried: today's strict behaviour, both families or fail closed.
#   An IPv4 failure fails closed in every mode.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL="$ROOT/install.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# The real probe functions, byte for byte from the installer.
for fn in device_full_wide_family_probe device_full_wide_probes record_product_mode; do
  sed -n "/^$fn() {/,/^}\$/p" "$INSTALL" >> "$work/functions.sh"
  grep -q "^$fn() {" "$work/functions.sh" || fail "$fn missing"
done

cat > "$work/fake_socket.py" <<'PY'
import os
AF_INET, AF_INET6, SOCK_DGRAM = 2, 10, 2
LOG = os.environ['PROBE_LOG']
FAIL = os.environ.get('PROBE_FAIL', '').split()
class socket:
    def __init__(self, family, kind):
        self.family = family
    def __enter__(self):
        return self
    def __exit__(self, *exc):
        return False
    def settimeout(self, value):
        pass
    def connect(self, address):
        name = 'udp6' if self.family == AF_INET6 else 'udp4'
        with open(LOG, 'a') as log:
            log.write(name + ' ' + address[0] + '\n')
        if name in FAIL:
            raise OSError('unreachable')
    def send(self, request):
        self.request = request
    def recv(self, size):
        # A minimal positive answer: same id, QR, one question, one answer.
        return self.request[:2] + b'\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00'
PY

run_probe() { # mode ("" = default) and the legs that fail
  local relay_ipv6="$1"; shift
  : > "$work/log"; : > "$work/err"; : > "$work/state"
  (
    export PROBE_LOG="$work/log" PROBE_FAIL="$*" FAKE="$work/fake_socket.py"
    curl() {
      local family=''
      for arg in "$@"; do case "$arg" in -4) family=4;; -6) family=6;; esac; done
      echo "curl$family" >> "$PROBE_LOG"
      [[ " $PROBE_FAIL " != *" curl$family "* ]]
    }
    getent() { echo "getent $*" >> "$PROBE_LOG"; [[ " $PROBE_FAIL " != *" getent "* ]]; }
    python3() {
      [[ "$1" == -I && "$2" == - ]] || return 99
      shift 2
      cat > "$PROBE_LOG.program"
      command python3 -I -c '
import importlib.util,sys
spec=importlib.util.spec_from_file_location("socket",sys.argv[1])
fake=importlib.util.module_from_spec(spec);spec.loader.exec_module(fake)
sys.modules["socket"]=fake
program=open(sys.argv[2]).read();sys.argv=["-"]+sys.argv[3:]
exec(compile(program,"<probe>","exec"),{"__name__":"__main__"})' "$FAKE" "$PROBE_LOG.program" "$@"
    }
    if [[ -n "$relay_ipv6" ]]; then RELAY_IPV6="$relay_ipv6"; else unset RELAY_IPV6; fi
    unset DEVICE_RELAY_IPV6_STATE
    # shellcheck source=/dev/null
    source "$work/functions.sh"
    rc=0; device_full_wide_probes || rc=$?
    echo "${DEVICE_RELAY_IPV6_STATE:-}" > "$work/state"
    exit "$rc"
  ) 2> "$work/err"
}

calls() { tr '\n' ' ' < "$work/log" | sed 's/ $//'; }
V4='curl4 udp4 1.1.1.1 getent ahostsv4 example.com'
V6='curl6 udp6 2606:4700:4700::1111'
warned() { grep -q '^WARNING: IPv6 is not available through the server: IPv6 is blocked (it never leaves natively), IPv4 works. Recorded relay_ipv6=blocked-no-server-v6' "$work/err"; }
expect() { # rc state calls warned(yes|no) -- mode failing-legs...
  local want_rc="$1" want_state="$2" want_calls="$3" want_warn="$4"; shift 5
  local rc=0
  run_probe "$@" || rc=$?
  [[ "$rc" == "$want_rc" ]] || fail "probe($*) rc=$rc want=$want_rc calls=[$(calls)] $(cat "$work/err")"
  [[ "$(cat "$work/state")" == "$want_state" ]] || fail "probe($*) state=[$(cat "$work/state")] want=[$want_state]"
  [[ "$(calls)" == "$want_calls" ]] || fail "probe($*) calls=[$(calls)] want=[$want_calls]"
  if [[ "$want_warn" == yes ]]; then warned || fail "probe($*) did not warn"; else ! warned || fail "probe($*) warned"; fi
}

for mode in '' auto; do
  # v6 passes: identical to carried.
  expect 0 carried "$V4 $V6" no -- "$mode"
  # v6 fails: stays online, IPv6 blocked, stated and recorded.
  expect 0 blocked-no-server-v6 "$V4 curl6" yes -- "$mode" curl6
  expect 0 blocked-no-server-v6 "$V4 $V6" yes -- "$mode" udp6
  # IPv4 failure fails closed and never reaches IPv6.
  expect 1 '' 'curl4' no -- "$mode" curl4
  expect 1 '' 'curl4 udp4 1.1.1.1' no -- "$mode" udp4
  expect 1 '' "$V4" no -- "$mode" getent
done
expect 0 carried "$V4 $V6" no -- carried
expect 1 carried "$V4 curl6" no -- carried curl6
expect 1 carried "$V4 $V6" no -- carried udp6
expect 1 '' 'curl4' no -- carried curl4
expect 0 blocked-no-server-v6 "$V4" yes -- none
expect 0 blocked-no-server-v6 "$V4" yes -- none curl6 udp6
expect 1 '' 'curl4' no -- none curl4
expect 1 '' '' no -- required

# The receipt carries relay_ipv6 only when a device probe set it.
receipt() {
  (
    install_manifest_path_for_role() { echo "$work/meta/install-manifest.json"; }
    install_atomic_write() { cat > "$1"; }
    PRODUCT_MODE=full-wide-tun RES_UDP_POLICY=masque_direct RES_DNS_POLICY=preview RES_IPV6_POLICY=tun_carried RES_LEAK_RISK=low WIDE_INTERFACE=eth0
    if [[ -n "$1" ]]; then DEVICE_RELAY_IPV6_STATE="$1"; else unset DEVICE_RELAY_IPV6_STATE; fi
    set -u
    # shellcheck source=/dev/null
    source "$work/functions.sh"
    record_product_mode "$work/state-dir"
  )
  python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1])).get("relay_ipv6","-"))' "$work/meta/wide-profile.json"
}
mkdir -p "$work/meta"
[[ "$(receipt '')" == - ]] || fail 'receipt without a device probe gained relay_ipv6'
[[ "$(receipt blocked-no-server-v6)" == blocked-no-server-v6 ]] || fail 'blocked state missing from receipt'
[[ "$(receipt carried)" == carried ]] || fail 'carried state missing from receipt'

# Native IPv6 stays blocked in every mode: the mode reaches only the probes,
# the option check and the receipt, never the guard or the capture, and the
# capture unit keeps blocking native IPv6 while carrying it in the TUN.
python3 -I - "$INSTALL" <<'PY' || fail 'relay IPv6 mode reaches more than probes, option check and receipt'
import re,sys
text=open(sys.argv[1]).read()
allowed={'device_full_wide_probes','record_product_mode',None}
current=None
for line in text.splitlines():
    m=re.match(r'^([A-Za-z_][A-Za-z0-9_]*)\(\) \{',line)
    if m: current=m.group(1)
    elif line=='}': current=None
    if re.search(r'\b(RELAY_IPV6|DEVICE_RELAY_IPV6_STATE)\b',line) and current not in allowed:
        raise SystemExit('used in '+str(current)+': '+line.strip())
PY
grep -qF 'install_wide_tun_boot_unit "$capture" 15080 0 0 0 1 1 aegis-tun0' "$INSTALL" || fail 'capture no longer blocks native IPv6 (b_ipv6=1)'
for guard_reader in scripts/aegis-device-egress-guard.sh aegis-core/src/relay_geneva/teardown.rs aegis-client/src/removal_barrier/rules.rs; do
  ! grep -q 'relay_ipv6' "$ROOT/$guard_reader" || fail "$guard_reader depends on relay_ipv6"
done

# Option admission in the real installer: refused with exit 2 before any write.
refuse() {
  local want="$1"; shift
  local rc=0
  HOME="$work/home" bash "$INSTALL" "$@" > "$work/out" 2>&1 || rc=$?
  [[ "$rc" == 2 ]] && grep -qF -- "$want" "$work/out" || {
    echo "FAIL: install.sh $* rc=$rc" >&2; cat "$work/out" >&2; exit 1; }
}
mkdir -p "$work/home"
refuse 'accepts auto, none or carried' client --relay-ipv6 required --device-id d1 --profile full-wide-tun
refuse 'applies only to a full-wide-tun device installation' client --relay-ipv6 none --profile full-wide-tun
refuse 'applies only to a full-wide-tun device installation' client --relay-ipv6 auto --device-id d1 --profile full-wide-hybrid-geneva
refuse 'applies only to a full-wide-tun device installation' server --relay-ipv6 carried
dup=0; HOME="$work/home" bash "$INSTALL" client --relay-ipv6 none --relay-ipv6 none --device-id d1 --profile full-wide-tun > "$work/out" 2>&1 || dup=$?
[[ "$dup" == 2 ]] || fail "repeated --relay-ipv6 rc=$dup"
[[ -z "$(ls -A "$work/home")" ]] || fail 'refused install wrote into HOME'

echo 'PASS: relay IPv6 auto stays online with IPv6 blocked when only IPv6 fails and equals carried otherwise; none never contacts IPv6; carried and every IPv4 failure fail closed; receipt records relay_ipv6; the mode never reaches guard or capture'
