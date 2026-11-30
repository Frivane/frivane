#!/usr/bin/env bash
# Long-run soak / perf harness for AEGIS Linux operator modes.
#
# Repeats direct or authenticated SOCKS requests for a fixed duration and
# records request, latency, process RSS/FD, systemd restart and relay-event
# deltas. SOCKS credentials are read from a protected file and fed to curl over
# stdin, so they never appear in argv or the JSON artifact.
set -euo pipefail
umask 077

DURATION=120
INTERVAL=1
SOCKS=""
DIRECT=0
TARGET="http://1.1.1.1/"
OUT="soak-result.json"
EVENTS=""
WATCH_PID=""
WATCH_UNIT=""
MODE_LABEL="client-socks"
TRANSPORT_LABEL="auto"
SOCKS_USER=""
SOCKS_PASSWORD_FILE=""
MIN_SUCCESS_RATE="0.95"
LIVE_PROFILE="absent"
RAW_SAMPLES=""
IDENTITY_FILE=""
PACKAGE_ADMISSION=""
CONFIG_FILE=""

usage() {
  echo "usage: $0 --duration N [--socks host:port | --direct] [--socks-user USER --socks-password-file FILE] [--target URL] [--out FILE] [--raw-samples FILE] [--identity-file FILE --package-admission FILE --installed-config FILE] [--live-profile absent|full-wide-tun|wide-redirect-safe] [--events JSONL] [--watch-pid PID] [--watch-unit UNIT] [--mode NAME] [--transport NAME] [--min-success-rate RATE]" >&2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --duration) DURATION="$2"; shift 2;;
    --interval) INTERVAL="$2"; shift 2;;
    --socks) SOCKS="$2"; shift 2;;
    --socks-user) SOCKS_USER="$2"; shift 2;;
    --socks-password-file) SOCKS_PASSWORD_FILE="$2"; shift 2;;
    --direct) DIRECT=1; shift;;
    --target) TARGET="$2"; shift 2;;
    --out) OUT="$2"; shift 2;;
    --events) EVENTS="$2"; shift 2;;
    --watch-pid) WATCH_PID="$2"; shift 2;;
    --watch-unit) WATCH_UNIT="$2"; shift 2;;
    --mode) MODE_LABEL="$2"; shift 2;;
    --transport) TRANSPORT_LABEL="$2"; shift 2;;
    --min-success-rate) MIN_SUCCESS_RATE="$2"; shift 2;;
    --live-profile) LIVE_PROFILE="$2"; shift 2;;
    --raw-samples) RAW_SAMPLES="$2"; shift 2;;
    --identity-file) IDENTITY_FILE="$2"; shift 2;;
    --package-admission) PACKAGE_ADMISSION="$2"; shift 2;;
    --installed-config) CONFIG_FILE="$2"; shift 2;;
    -h|--help) usage; exit 0;;
    *) usage; exit 2;;
  esac
done

if [[ "${DIRECT}" -eq 1 && -n "${SOCKS}" ]] || [[ "${DIRECT}" -eq 0 && -z "${SOCKS}" ]]; then
  usage
  exit 2
fi
if [[ -n "${SOCKS_USER}" || -n "${SOCKS_PASSWORD_FILE}" ]]; then
  if [[ -z "${SOCKS_USER}" || -z "${SOCKS_PASSWORD_FILE}" || ! -r "${SOCKS_PASSWORD_FILE}" ]]; then
    echo "both --socks-user and a readable --socks-password-file are required" >&2
    exit 2
  fi
fi
if ! [[ "${DURATION}" =~ ^[0-9]+$ && "${DURATION}" -gt 0 ]]; then
  echo "--duration must be a positive integer" >&2
  exit 2
fi
if ! awk -v rate="${MIN_SUCCESS_RATE}" 'BEGIN { exit !(rate >= 0 && rate <= 1) }'; then
  echo "--min-success-rate must be between 0 and 1" >&2
  exit 2
fi
if [[ "${LIVE_PROFILE}" != absent && "${LIVE_PROFILE}" != full-wide-tun &&
      "${LIVE_PROFILE}" != wide-redirect-safe ]]; then
  echo "unsupported live profile" >&2
  exit 2
fi
if [[ -n "${IDENTITY_FILE}" && ! -f "${IDENTITY_FILE}" ]]; then
  echo "identity file unavailable" >&2
  exit 2
fi
if [[ -n "${CONFIG_FILE}" && ! -f "${CONFIG_FILE}" ]]; then
  echo "installed config unavailable" >&2
  exit 2
fi
if [[ -n "${IDENTITY_FILE}" && ( -z "${CONFIG_FILE}" || -z "${WATCH_PID}" ) ]]; then
  echo "candidate identity requires installed config and watched PID" >&2
  exit 2
fi
if [[ -n "${IDENTITY_FILE}" && -z "${PACKAGE_ADMISSION}" ]]; then
  echo "candidate identity requires current package admission" >&2
  exit 2
fi
if [[ -n "${PACKAGE_ADMISSION}" ]]; then
  python3 "$(dirname "$0")/qa/b11_package_gate.py" \
    --check-admission "${PACKAGE_ADMISSION}" \
    --identity "${IDENTITY_FILE}" || exit 2
fi
# A report path belongs to exactly one attempt. Refuse stale output before
# any request, and use exclusive creation below to close the concurrent race.
if [[ -e "${OUT}" || -L "${OUT}" ]]; then
  echo "--out already exists; choose a fresh path for this attempt" >&2
  exit 2
fi
if [[ -n "${RAW_SAMPLES}" && ( -e "${RAW_SAMPLES}" || -L "${RAW_SAMPLES}" ||
      "${RAW_SAMPLES}" == "${OUT}" ) ]]; then
  echo "raw samples path must be fresh and distinct" >&2
  exit 2
fi
if [[ -n "${RAW_SAMPLES}" ]]; then
  python3 - "${RAW_SAMPLES}" <<'PY_RAW_CREATE'
import sys
with open(sys.argv[1], 'x', encoding='ascii'):
    pass
PY_RAW_CREATE
fi

SOCKS_PASSWORD=""
if [[ -n "${SOCKS_PASSWORD_FILE}" ]]; then
  password_line_count="$(awk 'END { print NR }' "${SOCKS_PASSWORD_FILE}")"
  IFS= read -r SOCKS_PASSWORD < "${SOCKS_PASSWORD_FILE}" || true
  if [[ -z "${SOCKS_PASSWORD}" || "${password_line_count}" -ne 1 ]]; then
    echo "SOCKS password file must contain exactly one non-empty line" >&2
    exit 2
  fi
fi

curl_request() {
  local format="$1"
  if [[ "${DIRECT}" -eq 1 ]]; then
    curl -sS -o /dev/null -w "${format}" --max-time 15 "${TARGET}" 2>/dev/null
  elif [[ -n "${SOCKS_PASSWORD_FILE}" ]]; then
    # Feed RFC 1929 credentials over stdin. Neither the token nor user:token
    # appears in curl's argv/process list or in the soak artifact.
    local escaped_user="${SOCKS_USER//\\/\\\\}"
    local escaped_password="${SOCKS_PASSWORD//\\/\\\\}"
    escaped_user="${escaped_user//\"/\\\"}"
    escaped_password="${escaped_password//\"/\\\"}"
    printf 'proxy-user = "%s:%s"\n' "${escaped_user}" "${escaped_password}" \
      | curl --config - -sS -o /dev/null -w "${format}" --max-time 15 \
          --socks5-hostname "${SOCKS}" "${TARGET}" 2>/dev/null
  else
    curl -sS -o /dev/null -w "${format}" --max-time 15 \
      --socks5-hostname "${SOCKS}" "${TARGET}" 2>/dev/null
  fi
}

count_event() {
  local event_name="$1"
  if [[ -n "${EVENTS}" && -f "${EVENTS}" ]]; then
    grep -cF "${event_name}" "${EVENTS}" 2>/dev/null || true
  else
    printf '0\n'
  fi
}

unit_restarts() {
  if [[ -z "${WATCH_UNIT}" ]]; then
    printf '0\n'
    return
  fi
  local observed
  if ! command -v systemctl >/dev/null 2>&1 \
    || ! observed="$(systemctl show -p NRestarts --value -- "${WATCH_UNIT}" 2>&1)" \
    || ! [[ "${observed}" =~ ^[0-9]+$ ]]; then
    echo 'cannot observe watched unit restarts' >&2
    return 2
  fi
  printf '%s\n' "${observed}"
}

LAT_FILE="$(mktemp)"
RSS_FILE="$(mktemp)"
FD_FILE="$(mktemp)"
IDENTITY_SNAPSHOT="$(mktemp)"
trap 'rm -f "$LAT_FILE" "$RSS_FILE" "$FD_FILE" "$IDENTITY_SNAPSHOT"' EXIT

ok=0
fail=0
total=0
process_crashed=0
identity_changed=0
start_epoch="$(date +%s)"
monotonic_now() { python3 -c 'import time; print(time.monotonic_ns())'; }
start_monotonic_ns="$(monotonic_now)"
deadline_ns=$(( start_monotonic_ns + DURATION * 1000000000 ))
relay_ok_start="$(count_event relay_session_succeeded)"; relay_ok_start="${relay_ok_start:-0}"
relay_transport_fail_start="$(count_event relay_transport_failed)"; relay_transport_fail_start="${relay_transport_fail_start:-0}"
ingress_fail_start="$(count_event ingress_session_failed)"; ingress_fail_start="${ingress_fail_start:-0}"
unit_restarts_start="$(unit_restarts)"; unit_restarts_start="${unit_restarts_start:-0}"
if [[ -n "${WATCH_PID}" ]] && ! kill -0 "${WATCH_PID}" 2>/dev/null; then
  echo "watched PID is not alive at soak start: ${WATCH_PID}" >&2
  exit 2
fi
watch_birth=""
watch_exe_sha256=""
installed_config_sha256=""
if [[ -n "${CONFIG_FILE}" ]]; then
  installed_config_sha256="$(sha256sum "${CONFIG_FILE}" | awk '{print $1}')"
fi
if [[ -n "${WATCH_PID}" && -r "/proc/${WATCH_PID}/stat" &&
      -r "/proc/${WATCH_PID}/exe" ]]; then
  watch_birth="$(python3 - "${WATCH_PID}" <<'PY_WATCH_BIRTH'
from pathlib import Path
import sys
row = (Path('/proc') / sys.argv[1] / 'stat').read_text()
print(row.rsplit(')', 1)[1].split()[19])
PY_WATCH_BIRTH
)"
  watch_exe_sha256="$(sha256sum "/proc/${WATCH_PID}/exe" | awk '{print $1}')"
fi
if [[ -n "${IDENTITY_FILE}" ]]; then
  identity_initial_sha256="$(python3 - "${IDENTITY_FILE}" "${watch_exe_sha256}" "${installed_config_sha256}" <<'PY_IDENTITY'
import hashlib, json, re, sys
raw = open(sys.argv[1], 'rb').read(16385)
assert 0 < len(raw) <= 16384, 'identity file size invalid'
identity = json.loads(raw)
required = {'schema', 'source_commit', 'release_manifest_sha256',
            'client_artifact_sha256', 'operator_artifact_sha256',
            'installed_executable_sha256', 'installed_config_sha256',
            'platform', 'features', 'target_networks',
            'observer_capture_filter'}
assert type(identity) is dict and set(identity) == required
assert identity['schema'] == 'aegis_b11_candidate_identity_v1'
assert re.fullmatch('[0-9a-f]{40}', identity['source_commit'])
assert all(type(identity[key]) is str and re.fullmatch('[0-9a-f]{64}', identity[key])
           for key in required if key.endswith('_sha256'))
assert identity['installed_executable_sha256'] == sys.argv[2]
assert identity['installed_config_sha256'] == sys.argv[3]
assert type(identity['platform']) is str and identity['platform'].startswith('linux-')
assert type(identity['features']) is list and identity['features'] and \
       all(type(feature) is str and feature for feature in identity['features'])
assert type(identity['target_networks']) is list and identity['target_networks'] and \
       all(type(network) is str and network for network in identity['target_networks'])
assert type(identity['observer_capture_filter']) is str and \
       identity['observer_capture_filter']
print(hashlib.sha256(raw).hexdigest())
PY_IDENTITY
  )"
  python3 "$(dirname "$0")/qa/b11_identity_probe.py" \
    --watch-pid "${WATCH_PID}" --config "${CONFIG_FILE}" \
    --identity "${IDENTITY_FILE}" > "${IDENTITY_SNAPSHOT}" || exit 2
  python3 - "${IDENTITY_SNAPSHOT}" "${watch_birth}" \
    "${watch_exe_sha256}" "${installed_config_sha256}" \
    "${identity_initial_sha256}" <<'PY_PIN'
import json, sys
value = json.load(open(sys.argv[1]))
assert value['birth'] == int(sys.argv[2])
assert value['exe']['sha256'] == sys.argv[3]
assert value['config']['sha256'] == sys.argv[4]
assert value['identity']['sha256'] == sys.argv[5]
PY_PIN
fi

check_candidate_identity() {
  [[ -z "${IDENTITY_FILE}" ]] && return 0
  python3 "$(dirname "$0")/qa/b11_identity_probe.py" \
    --watch-pid "${WATCH_PID}" --config "${CONFIG_FILE}" \
    --identity "${IDENTITY_FILE}" --initial "${IDENTITY_SNAPSHOT}" \
    2>/dev/null
}

while [[ ${total} -eq 0 || $(monotonic_now) -lt ${deadline_ns} ]]; do
  total=$((total+1))
  if ! res="$(curl_request '%{http_code} %{time_total}')"; then
    res="000 0"
  fi
  code="${res%% *}"
  latency="${res##* }"
  if [[ -n "${RAW_SAMPLES}" ]]; then
    sample_ns="$(monotonic_now)"
    python3 - "${RAW_SAMPLES}" "${sample_ns}" "${code}" "${latency}" <<'PY_RAW_SAMPLE'
import json, sys
path, tick, code, latency = sys.argv[1:]
with open(path, 'a', encoding='ascii') as out:
    out.write(json.dumps({'monotonic_ns': int(tick), 'http_code': code,
                          'latency_seconds': latency},
                         sort_keys=True, separators=(',', ':')) + '\n')
PY_RAW_SAMPLE
  fi
  if [[ "${code}" =~ ^[23][0-9][0-9]$ ]]; then
    ok=$((ok+1))
    awk -v t="${latency}" 'BEGIN{printf "%d\n", t*1000}' >> "${LAT_FILE}"
  else
    fail=$((fail+1))
  fi

  if [[ -n "${WATCH_PID}" ]]; then
    if ! kill -0 "${WATCH_PID}" 2>/dev/null; then
      process_crashed=1
      break
    fi
    if [[ -n "${watch_birth}" ]]; then
      current_birth="$(python3 - "${WATCH_PID}" <<'PY_WATCH_BIRTH'
from pathlib import Path
import sys
try:
    row = (Path('/proc') / sys.argv[1] / 'stat').read_text()
    print(row.rsplit(')', 1)[1].split()[19])
except (FileNotFoundError, ProcessLookupError):
    print('missing')
PY_WATCH_BIRTH
)"
      if [[ "${current_birth}" != "${watch_birth}" ]]; then
        process_crashed=1
        break
      fi
    fi
    if [[ -r "/proc/${WATCH_PID}/status" ]]; then
      awk '/VmRSS/{print $2}' "/proc/${WATCH_PID}/status" >> "${RSS_FILE}" 2>/dev/null || true
    fi
    if [[ -d "/proc/${WATCH_PID}/fd" ]]; then
      find "/proc/${WATCH_PID}/fd" -mindepth 1 -maxdepth 1 2>/dev/null \
        | wc -l | awk '{print $1}' >> "${FD_FILE}" || true
    fi
  fi
  if ! check_candidate_identity; then
    identity_changed=1
    echo "candidate identity changed during soak" >&2
    break
  fi
  sleep "${INTERVAL}"
done

end_epoch="$(date +%s)"
end_monotonic_ns="$(monotonic_now)"
elapsed_seconds=$(( (end_monotonic_ns - start_monotonic_ns) / 1000000000 ))
if [[ -n "${WATCH_PID}" ]] && ! kill -0 "${WATCH_PID}" 2>/dev/null; then
  process_crashed=1
fi
if ! check_candidate_identity; then
  identity_changed=1
  echo "candidate identity changed at soak end" >&2
fi

# Count only events created during this soak window; cumulative totals can make
# a broken new run look healthy because of sessions from an older run.
relay_ok_end="$(count_event relay_session_succeeded)"; relay_ok_end="${relay_ok_end:-0}"
relay_transport_fail_end="$(count_event relay_transport_failed)"; relay_transport_fail_end="${relay_transport_fail_end:-0}"
ingress_fail_end="$(count_event ingress_session_failed)"; ingress_fail_end="${ingress_fail_end:-0}"
relay_ok=$(( relay_ok_end - relay_ok_start ))
relay_transport_fail=$(( relay_transport_fail_end - relay_transport_fail_start ))
ingress_fail=$(( ingress_fail_end - ingress_fail_start ))
unit_restarts_end="$(unit_restarts)"; unit_restarts_end="${unit_restarts_end:-0}"
unit_restarts_delta=$(( unit_restarts_end - unit_restarts_start ))

# Route/iface observation is a required input. A missing or failed `ip`
# command cannot be interpreted as a clean post-soak network state.
if ! command -v ip >/dev/null 2>&1; then
  echo "cannot observe post-soak routes/interfaces: ip is unavailable" >&2
  exit 2
fi
if ! route_snapshot="$(ip -6 route show)" || ! iface_snapshot="$(ip -o link show)"; then
  echo "cannot observe post-soak routes/interfaces: ip failed" >&2
  exit 2
fi
if [[ "${LIVE_PROFILE}" == full-wide-tun ]]; then
  if ! route_v4_snapshot="$(ip -4 route show table all)"; then
    echo "cannot observe FullTun IPv4 routes: ip failed" >&2
    exit 2
  fi
  route_snapshot+=$'\n'"${route_v4_snapshot}"
fi
residual_routes="$(printf '%s\n' "${route_snapshot}" | grep -c 'aegis-tun' || true)"
residual_ifaces="$(printf '%s\n' "${iface_snapshot}" | grep -c 'aegis-tun' || true)"
if ! end_code="$(curl_request '%{http_code}')"; then
  end_code="000"
fi

python3 - "${LAT_FILE}" "${RSS_FILE}" "${FD_FILE}" "${OUT}" \
  "$(date -u +%Y-%m-%d)" "${MODE_LABEL}" "${TRANSPORT_LABEL}" "${DIRECT}" \
  "${DURATION}" "${total}" "${ok}" "${fail}" "${elapsed_seconds}" \
  "${relay_ok}" "${relay_transport_fail}" "${ingress_fail}" "${unit_restarts_delta}" \
  "${residual_routes}" "${residual_ifaces}" "${end_code}" "${process_crashed}" \
  "${LIVE_PROFILE}" "${RAW_SAMPLES}" "${IDENTITY_FILE}" \
  "${start_monotonic_ns}" "${end_monotonic_ns}" "${WATCH_PID}" "${WATCH_UNIT}" \
  "${watch_birth}" "${watch_exe_sha256}" "${installed_config_sha256}" \
  "${identity_changed}" "${IDENTITY_SNAPSHOT}" <<'PY'
import hashlib, json, sys, statistics
lat = [int(x) for x in open(sys.argv[1]).read().split() if x.strip()]
rss = [int(x) for x in open(sys.argv[2]).read().split() if x.strip()]
fds = [int(x) for x in open(sys.argv[3]).read().split() if x.strip()]
(_, _, _, _, out, date, mode, transport, direct, duration, total, ok, fail,
 elapsed, relay_ok, relay_transport_fail, ingress_fail, unit_restarts_delta,
 residual_routes, residual_ifaces, end_code, process_crashed, live_profile,
 raw_samples, identity_file, monotonic_start_ns, monotonic_end_ns,
 watch_pid, watch_unit, watch_birth, watch_exe_sha256,
 installed_config_sha256, identity_changed, identity_snapshot) = sys.argv
direct = int(direct)
duration, total, ok, fail, elapsed = map(int, (duration, total, ok, fail, elapsed))
relay_ok, relay_transport_fail, ingress_fail, unit_restarts_delta = map(
    int, (relay_ok, relay_transport_fail, ingress_fail, unit_restarts_delta))
residual_routes, residual_ifaces, process_crashed = map(
    int, (residual_routes, residual_ifaces, process_crashed))
lat.sort()
def pct(d, p):
    if not d: return 0
    i = min(len(d)-1, int(round((p/100.0)*(len(d)-1))))
    return d[i]
res = {
  "artifact": "linux-operator-mode-soak-live",
  "schema_version": 2,
  "date": date,
  "mode": mode,
  "transport": transport,
  "request_mode": "direct" if direct else "socks",
  "live_profile": live_profile,
  "duration_seconds": duration,
  "monotonic_start_ns": int(monotonic_start_ns),
  "monotonic_end_ns": int(monotonic_end_ns),
  "raw_samples_sha256": (hashlib.sha256(open(raw_samples, 'rb').read()).hexdigest()
                          if raw_samples else None),
  "identity_file_sha256": (json.load(open(identity_snapshot))['identity']['sha256']
                           if identity_file else None),
  "watch_pid": int(watch_pid) if watch_pid else None,
  "watch_unit": watch_unit or None,
  "watch_pid_start_ticks": int(watch_birth) if watch_birth else None,
  "watch_executable_sha256": watch_exe_sha256 or None,
  "installed_config_sha256": installed_config_sha256 or None,
  "results": {
    "requests_total": total,
    "requests_ok": ok,
    "requests_fail": fail,
    "success_rate": round((ok/total) if total else 0, 4),
    "latency_ms_median": int(statistics.median(lat)) if lat else 0,
    "latency_ms_p95": pct(lat, 95),
    "elapsed_seconds": elapsed,
    "throughput_rps": round((ok/elapsed) if elapsed else 0, 3),
    "relay_session_succeeded": relay_ok,
    "relay_transport_failed": relay_transport_fail,
    "ingress_session_failed": ingress_fail,
    "relay_session_failed": ingress_fail,
    "systemd_restarts_delta": unit_restarts_delta,
    "rss_kb_max": max(rss) if rss else 0,
    "rss_kb_growth": (rss[-1] - rss[0]) if len(rss) > 1 else 0,
    "rss_kb_samples": len(rss),
    "fd_max": max(fds) if fds else 0,
    "fd_growth": (fds[-1] - fds[0]) if len(fds) > 1 else 0,
    "fd_samples": len(fds),
    "route_residual_routes": residual_routes,
    "route_residual_ifaces": residual_ifaces,
    "live_tun_routes": residual_routes,
    "live_tun_ifaces": residual_ifaces,
    "connectivity_at_end_http": end_code,
    "process_crashed": bool(process_crashed),
    "identity_changed": bool(int(identity_changed))
  }
}
with open(out, "x") as output:
    json.dump(res, output, indent=2)
print(json.dumps(res["results"]))
PY

success_rate="$(python3 - "${OUT}" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["results"]["success_rate"])
PY
)"
if [[ "${process_crashed}" -ne 0 || "${identity_changed}" -ne 0 ]] \
  || [[ ! "${end_code}" =~ ^[23][0-9][0-9]$ ]] \
  || [[ "${unit_restarts_delta}" -ne 0 ]] \
  || ! awk -v actual="${success_rate}" -v minimum="${MIN_SUCCESS_RATE}" 'BEGIN { exit !(actual >= minimum) }'; then
  exit 1
fi
if [[ "${LIVE_PROFILE}" == full-wide-tun ]]; then
  [[ "${residual_routes}" -ge 1 && "${residual_ifaces}" -eq 1 ]] || exit 1
else
  [[ "${residual_routes}" -eq 0 && "${residual_ifaces}" -eq 0 ]] || exit 1
fi
