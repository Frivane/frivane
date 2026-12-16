#!/usr/bin/env bash
# Native neighbour discovery through the Linux guards (root, Linux only).
#
# Two private network namespaces joined by one veth pair share
# 2001:db8:1::/64. Namespace A loads the batch printed by the committed
# renderer: the device guard render() through the test render harness, and
# the legacy TUN guard function of setup-wide-linux-redirect.sh. With both
# neighbour caches flushed, B sends from its GLOBAL address to A's global
# address, so B's solicitation carries a global source and A must advertise
# to that global address (RFC 4861 7.2.4). Passes only when B learns A's
# link-layer address while the guard still drops A's echo replies, and the
# device guard readback equals the trusted verifier mirror.
#
# Fail-closed: a missing tool, root or step fails the run. The namespaces are
# deleted on every exit. The host namespace, its sysctls and nft tables are
# not touched; sysctls are written only inside the private namespaces.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
[[ "$(uname -s)" == Linux && "$EUID" == 0 ]] || { echo "FAIL: root on Linux required" >&2; exit 1; }
for tool in ip nft ping python3 awk; do
  command -v "$tool" >/dev/null || { echo "FAIL: $tool missing" >&2; exit 1; }
done

RUN="aegis-ndp-$$"
NS_A="$RUN-a"
NS_B="$RUN-b"
A_IF=ndpa0
B_IF=ndpb0
A_GLOBAL=2001:db8:1::a
B_GLOBAL=2001:db8:1::b
WORK="$(mktemp -d)"
FAILED=0

cleanup() {
  ip netns del "$NS_A" 2>/dev/null || true
  ip netns del "$NS_B" 2>/dev/null || true
  rm -rf -- "${WORK:?}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

fail() { echo "FAIL[$1]: $2"; FAILED=1; }
pass() { echo "ok[$1]: $2"; }

render_device() {
  python3 -I -B - "$ROOT/scripts/tests" "$A_IF" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import auto_guard_render_harness as harness
code, out, err = harness.render(profile="full-wide-tun", uplink=sys.argv[2],
                                management_ports="22", client=None, scoped=None)
if code != 0 or err:
    sys.exit(f"device guard render failed: {code} {err}")
sys.stdout.write(out)
PY
}

render_legacy() {
  local body
  body="$(awk '/^  legacy_guard_render\(\) \{$/ {on = 1} on {print} on && /^  \}$/ {exit}' \
    "$ROOT/scripts/setup-wide-linux-redirect.sh")"
  [[ "$body" == *"legacy_guard_render() {"* ]] || return 1
  (
    table=aegis_legacy_tun_guard tun=aegis-tun0 tcp_port=980 udp_port=981
    ports=(22)
    eval "$body"
    legacy_guard_render ""
  )
}

# The packet count of the one rule of a chain whose text contains $3.
rule_packets() {
  local table="$1" chain="$2" needle="$3" line
  line="$(ip netns exec "$NS_A" nft list chain inet "$table" "$chain" | grep -F -- "$needle")" || return 1
  [[ "$(grep -c . <<< "$line")" == 1 ]] || return 1
  sed -n 's/.* counter packets \([0-9][0-9]*\) bytes .*/\1/p' <<< "$line"
}

make_pair() {
  ip netns add "$NS_A"
  ip netns add "$NS_B"
  for ns in "$NS_A" "$NS_B"; do
    ip netns exec "$ns" sysctl -q -w net.ipv6.conf.all.accept_dad=0 \
      net.ipv6.conf.default.accept_dad=0
    ip -n "$ns" link set lo up
  done
  ip -n "$NS_A" link add "$A_IF" type veth peer name "$B_IF" netns "$NS_B"
  ip -n "$NS_A" addr add "$A_GLOBAL/64" dev "$A_IF" nodad
  ip -n "$NS_B" addr add "$B_GLOBAL/64" dev "$B_IF" nodad
  ip -n "$NS_A" link set "$A_IF" up
  ip -n "$NS_B" link set "$B_IF" up
}

drop_pair() {
  ip netns del "$NS_A"
  ip netns del "$NS_B"
}

# scenario NAME TABLE BATCH CHAINS...
scenario() {
  local name="$1" table="$2" batch="$3" chain count entry status
  shift 3
  make_pair
  ip netns exec "$NS_A" nft --check --file "$batch"
  ip netns exec "$NS_A" nft --file "$batch"
  ip netns exec "$NS_A" nft list table inet "$table" > "$WORK/$name.loaded"
  grep -q 'policy drop;' "$WORK/$name.loaded" || { fail "$name" "guard table not loaded"; drop_pair; return; }
  ip -n "$NS_A" -6 neigh flush dev "$A_IF"
  ip -n "$NS_B" -6 neigh flush dev "$B_IF"
  status=0
  ip netns exec "$NS_B" ping -6 -n -c 3 -i 0.5 -W 1 -I "$B_GLOBAL" "$A_GLOBAL" \
    > "$WORK/$name.ping" 2>&1 || status=$?
  if [[ "$status" == 1 ]] && grep -q ' 0 received' "$WORK/$name.ping"; then
    pass "$name" "A's echo replies are dropped by the guard"
  else
    fail "$name" "echo probe status $status: $(tail -n 2 "$WORK/$name.ping" | tr '\n' ' ')"
  fi
  # Precondition: A learned B's GLOBAL address from B's solicitation.
  entry="$(ip -n "$NS_A" -6 neigh show "$B_GLOBAL" dev "$A_IF")"
  if [[ "$entry" == *lladdr* ]]; then
    pass "$name" "B solicited from its global address (A: $entry)"
  else
    fail "$name" "no solicitation from B's global address reached A (A: '${entry}')"
  fi
  # The decision: A's advertisement to B's global address left A.
  entry="$(ip -n "$NS_B" -6 neigh show "$A_GLOBAL" dev "$B_IF")"
  if [[ "$entry" == *lladdr* && "$entry" =~ (REACHABLE|STALE|DELAY|PROBE) ]]; then
    pass "$name" "B resolved A from A's advertisement (B: $entry)"
  else
    fail "$name" "A's advertisement to B's global address was dropped (B: '${entry}')"
  fi
  for chain in "$@"; do
    count="$(rule_packets "$table" "$chain" 'icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert }')" || count=""
    if [[ "$count" =~ ^[0-9]+$ && "$count" -ge 1 ]]; then
      pass "$name" "$chain neighbour rule counted $count packet(s)"
    else
      fail "$name" "$chain neighbour rule absent or unused ('${count}')"
    fi
  done
  # The echo replies end at the OUTPUT chain's final drop.
  count="$(ip netns exec "$NS_A" nft list chain inet "$table" output |
    sed -n 's/^[[:space:]]*counter packets \([0-9][0-9]*\) bytes [0-9]* drop$/\1/p')"
  if [[ "$count" =~ ^[0-9]+$ && "$count" -ge 1 ]]; then
    pass "$name" "output final drop counted $count packet(s)"
  else
    fail "$name" "output final drop did not count ('${count}')"
  fi
  if [[ "$table" == aegis_device_guard ]]; then
    ip netns exec "$NS_A" nft --json list table inet "$table" > "$WORK/$name.json"
    ip netns exec "$NS_A" nft -a list table inet "$table" > "$WORK/$name.text"
    if python3 -I -B - "$ROOT/scripts/lib" "$WORK/$name.json" "$WORK/$name.text" "$A_IF" <<'PY'
import pathlib, sys
sys.path.insert(0, sys.argv[1])
from aegis_auto_guard_policy import verify_expected_policy
state = ("schema=aegis_device_guard_v2\narmed=1\nservice=aegis-client.service\n"
         f"uplink={sys.argv[4]}\nmanager=systemd-networkd.service\n"
         "capture_interface=aegis-tun0\ncapture_profile=full-wide-tun\n"
         "management_address_policy=current_local\nmanagement_ports=22\n"
         "dhcp4=0\ndhcp6=0\ninitramfs_network=absent_verified\n").encode()
boot = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
verify_expected_policy(state, pathlib.Path(sys.argv[2]).read_bytes(),
                       pathlib.Path(sys.argv[3]).read_bytes(), boot_id=boot)
PY
    then
      pass "$name" "kernel readback equals the trusted verifier mirror"
    else
      fail "$name" "kernel readback refused by the verifier mirror"
    fi
  fi
  drop_pair
}

render_device > "$WORK/device.nft"
render_legacy > "$WORK/legacy.nft"
grep -c '' "$WORK/device.nft" "$WORK/legacy.nft" | sed 's/^/batch lines: /'
scenario device-guard aegis_device_guard "$WORK/device.nft" output postroute
scenario legacy-tun-guard aegis_legacy_tun_guard "$WORK/legacy.nft" output

if [[ "$FAILED" != 0 ]]; then
  echo "RESULT: FAIL"
  exit 1
fi
echo "RESULT: PASS"
