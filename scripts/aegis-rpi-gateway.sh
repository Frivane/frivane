#!/usr/bin/env bash
# B-14 explicitly configured, closed-first gateway controller.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
case "${1:-}" in
  enroll-prepare|enroll-redeem|enroll-abort|enroll-abort-resume|enroll-upgrade-close|enroll-upgrade-resume|enroll-upgrade-cancel|enroll-uninstall)
    action="${1#enroll-}"
    shift
    exec /usr/bin/python3 -I -B "${HERE}/lib/aegis_gateway_enroll.py" "$action" "$@"
    ;;
esac
if [[ "${1:-}" == apply ]]; then
  [[ "$#" -eq 1 ]] || { echo "B-14 apply reads /etc/aegis/gateway.json through the installed PID1 unit" >&2; exit 78; }
  exec systemctl start aegis-auto-gateway-apply.service
fi
if [[ "${1:-}" == opt-out ]]; then
  [[ "$#" -eq 1 ]] || { echo "B-14 opt-out uses the installed PID1 cleanup unit" >&2; exit 78; }
  exec systemctl start aegis-auto-gateway-optout.service
fi
if [[ "${1:-}" == recover ]]; then
  [[ "$#" -eq 1 ]] || { echo "B-14 recovery uses the installed PID1 unit" >&2; exit 78; }
  exec systemctl start aegis-auto-gateway-recover.service
fi
exec /usr/bin/python3 -I -B "${HERE}/lib/aegis_gateway_control.py" "$@"
