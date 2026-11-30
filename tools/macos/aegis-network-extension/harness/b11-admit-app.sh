# Re-read the admitted macOS app immediately before the endurance host starts.
# A window that was not given an admitted payload hash keeps its previous path.
b11_admit_app_or_refuse() {
    if [ "${B11_ADMITTED:-0}" != 1 ] && [ -z "${ADMITTED_PAYLOAD_SHA256:-}" ]; then
        return 0
    fi
    [ -n "${APP:-}" ] || { echo "refused: endurance APP missing" >&2; return 3; }
    [ -n "${ADMITTED_BUNDLE_VERSION:-}" ] || {
        echo "refused: admitted bundle version missing" >&2
        return 3
    }
    [ -n "${ADMITTED_PAYLOAD_SHA256:-}" ] || {
        echo "refused: admitted payload hash missing" >&2
        return 3
    }
    [ -n "${ADMITTED_TREE_SHA256:-}" ] || {
        echo "refused: admitted tree hash missing" >&2
        return 3
    }
    local here root
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd) || return 3
    root=$(cd "$here/../../../.." && pwd) || return 3
    python3 -I -B "$root/scripts/qa/b11_macos_bundle.py" \
        --app "$APP" \
        --expect-version "$ADMITTED_BUNDLE_VERSION" \
        --expect-payload "$ADMITTED_PAYLOAD_SHA256" \
        --expect-tree "$ADMITTED_TREE_SHA256" || return 3
}
