#!/bin/bash
# Local mac-builder fixture and fresh emulator data. No fleet or host network changes.
set -euo pipefail

if [[ "${AEGIS_ANDROID_PROOF_HOST:-}" != mac-builder ]]; then
  echo "Run through remote-run mac-builder with AEGIS_ANDROID_PROOF_HOST=mac-builder" >&2
  exit 2
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "${root}"
: "${CARGO_TARGET_DIR:?Use the shared target directory specified by coordinator}"
export ANDROID_HOME="${HOME}/Library/Android/sdk"
export PATH="${HOME}/.cargo/bin:${ANDROID_HOME}/platform-tools:${ANDROID_HOME}/emulator:${PATH}"
export AEGIS_ANDROID_UDP_QUIC_DATAGRAM=1
export AEGIS_ANDROID_FIXTURE_ROOT="${root}/.voice-quic-fixture"
export AEGIS_ANDROID_FIXTURE_BIN="${CARGO_TARGET_DIR}/debug"
ndk="${ANDROID_HOME}/ndk/29.0.14206865/toolchains/llvm/prebuilt/darwin-x86_64"
apk="${root}/android/app/build/outputs/apk/debug/app-debug.apk"
proof="${root}/.voice-quic-proof"
serial="emulator-5596"
mkdir -p "${proof}"
chmod 700 "${proof}"
test -f "${apk}"
if adb devices | awk '{print $1}' | grep -qx "${serial}"; then
  echo "The proof emulator port is already in use" >&2
  exit 2
fi

# Only children recorded here may be stopped. Check their start time and cwd
# before signalling the exact PID; never match command lines or other emulators.
children="${proof}/children"
: > "${children}"
record_child() {
  local pid="$1" started cwd
  started="$(ps -p "${pid}" -o lstart=)"
  cwd="$(lsof -a -p "${pid}" -d cwd -Fn | sed -n 's/^n//p')"
  test -n "${started}" && test -n "${cwd}"
  printf '%s|%s|%s\n' "${pid}" "${started}" "${cwd}" >> "${children}"
}
cleanup() {
  local pid started cwd now actual
  while IFS='|' read -r pid started cwd; do
    now="$(ps -p "${pid}" -o lstart= 2>/dev/null || true)"
    actual="$(lsof -a -p "${pid}" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p' || true)"
    if [[ -n "${now}" && "${now}" == "${started}" && "${actual}" == "${cwd}" ]]; then
      kill -TERM "${pid}" 2>/dev/null || true
      for _ in $(seq 1 15); do
        kill -0 "${pid}" 2>/dev/null || break
        sleep 1
      done
      now="$(ps -p "${pid}" -o lstart= 2>/dev/null || true)"
      actual="$(lsof -a -p "${pid}" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p' || true)"
      if [[ -n "${now}" && "${now}" == "${started}" && "${actual}" == "${cwd}" ]]; then
        kill -KILL "${pid}" 2>/dev/null || true
      fi
      wait "${pid}" 2>/dev/null || true
    fi
  done < "${children}"
}
trap cleanup EXIT

python3 -I -B android/scripts/local-relay-fixture.py setup > "${proof}/setup.log" 2>&1
"${CARGO_TARGET_DIR}/debug/aegis-server" --config "${AEGIS_ANDROID_FIXTURE_ROOT}/server.toml" > "${proof}/relay.log" 2>&1 &
record_child "$!"
"${CARGO_TARGET_DIR}/debug/aegis-server" enrollment serve --config "${AEGIS_ANDROID_FIXTURE_ROOT}/authority.toml" > "${proof}/authority.log" 2>&1 &
record_child "$!"
python3 -I -B android/scripts/local-relay-fixture.py serve > "${proof}/echo.log" 2>&1 &
record_child "$!"

rustc --edition 2021 --target aarch64-linux-android \
  -C "linker=${ndk}/bin/aarch64-linux-android29-clang" \
  aegis-client/examples/android_udp_probe.rs -o "${proof}/udp-probe"

emulator -avd aegis_api33 -port 5596 -no-window -no-audio -no-snapshot-load \
  -no-snapshot-save -read-only -data "${proof}/userdata.img" \
  -gpu swiftshader_indirect > "${proof}/emulator.log" 2>&1 &
record_child "$!"
boot=""
for _ in $(seq 1 120); do
  boot="$(adb -s "${serial}" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)"
  [[ "${boot}" == 1 ]] && break
  sleep 2
done
test "${boot}" == 1
# boot_completed may precede the guest's first network route. Check the
# disposable authority before importing the one-use invitation.
adb -s "${serial}" push "${proof}/udp-probe" /data/local/tmp/aegis-voice-probe > "${proof}/network-ready-push.log"
adb -s "${serial}" shell chmod 755 /data/local/tmp/aegis-voice-probe
adb -s "${serial}" shell /data/local/tmp/aegis-voice-probe --enrollment-ready > "${proof}/network-ready.log"
cat "${proof}/network-ready.log"
adb -s "${serial}" install -r -t "${apk}" > "${proof}/install.log"
adb -s "${serial}" shell appops set org.aegis.android ACTIVATE_VPN allow
adb -s "${serial}" shell pm grant org.aegis.android android.permission.POST_NOTIFICATIONS
# The app takes an invitation from outside only as a link and enrolls only after
# the user's answer, so the proof answers on the screen. The link goes through
# stdin: its one-use token must not be in a process list.
tap() { # <text or content description of a button>
  local label="$1" point
  for _ in $(seq 1 30); do
    point="$(adb -s "${serial}" exec-out uiautomator dump /dev/tty 2>/dev/null | python3 -I -c '
import re, sys
wanted, page = sys.argv[1], sys.stdin.read()
for node in re.findall(r"<node [^>]*>", page):
    if f"text=\"{wanted}\"" in node or f"content-desc=\"{wanted}\"" in node:
        x1, y1, x2, y2 = map(int, re.search(r"bounds=\"\[(\d+),(\d+)\]\[(\d+),(\d+)\]\"", node).groups())
        print((x1 + x2) // 2, (y1 + y2) // 2)
        break
' "${label}")"
    if [[ -n "${point}" ]]; then
      # shellcheck disable=SC2086
      adb -s "${serial}" shell input tap ${point}
      return 0
    fi
    sleep 2
  done
  echo "No button on the screen: ${label}" >&2
  return 1
}
python3 -I -c '
import sys, urllib.parse
package = open(sys.argv[1], "rb").read()
link = "aegis-invite:" + urllib.parse.quote_from_bytes(package, safe="")
print("am start -n org.aegis.android/.MainActivity -a android.intent.action.VIEW -d " + link)
' "${AEGIS_ANDROID_FIXTURE_ROOT}/device.aegis-invite" | adb -s "${serial}" shell sh > /dev/null
tap "Accept the invitation"
ready=0
for _ in $(seq 1 60); do
  if adb -s "${serial}" shell run-as org.aegis.android test -f files/identity/device.pem; then
    ready=1
    break
  fi
  sleep 2
done
test "${ready}" == 1
tap "Connect"
sleep 5
adb -s "${serial}" logcat -d -s aegis-android:I > "${proof}/android.log"
grep -q 'tun_attached' "${proof}/android.log"
grep -q 'tun_loop' "${proof}/android.log"
echo TUN_PASS
adb -s "${serial}" push "${proof}/udp-probe" /data/local/tmp/aegis-voice-probe > "${proof}/push.log"
adb -s "${serial}" shell chmod 755 /data/local/tmp/aegis-voice-probe
touch "${AEGIS_ANDROID_FIXTURE_ROOT}/h2.blocked"
sleep 2
echo PHASE_DATAGRAM_H2_DISABLED
adb -s "${serial}" shell /data/local/tmp/aegis-voice-probe

echo DATAGRAM_ONLY_PASS

# The disposable proxies gate carriers; host network settings stay intact.
rm "${AEGIS_ANDROID_FIXTURE_ROOT}/h2.blocked"
touch "${AEGIS_ANDROID_FIXTURE_ROOT}/udp.blocked"
echo PHASE_H2_FALLBACK
adb -s "${serial}" shell /data/local/tmp/aegis-voice-probe
echo H2_ONLY_PASS
echo ANDROID_VOICE_PROOF_PASS
