#!/usr/bin/env bash
# Минимальный контракт соединения оболочки с ядром. Сборка выполняется отдельно.
set -euo pipefail
cd "$(dirname "$0")/.."
grep -E -q 'builder\.addDisallowedApplication\(name\)' android/shell/src/org/aegis/android/SplitTunnelApps.kt
grep -E -q 'nativeExcludedApps' android/shell/src/org/aegis/android/SplitTunnelApps.kt
grep -E -q 'applyExcludedApps\(this, builder\)' android/shell/src/org/aegis/android/AegisVpnService.kt
grep -E -q 'QUERY_ALL_PACKAGES' android/app/src/main/AndroidManifest.xml
grep -E -q 'split_vpn_visible' android/app/src/main/res/values/strings.xml
grep -E -q 'split_vpn_visible' android/app/src/main/res/values-en/strings.xml
if grep -R -E -n 'addAllowedApplication|allowBypass\(' android/shell/src/org/aegis/android; then
    exit 1
fi
printf '%s\n' 'Контракт оболочки исключений выполнен.'
