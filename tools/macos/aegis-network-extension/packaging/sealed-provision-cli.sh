#!/bin/bash
# The only way a sealed run executes its aegis-provision, a program compiled on
# another host. It never receives the package key. sandbox-exec with default
# deny: no network, no IPC lookup, no child process, no write, no read of file
# contents outside the system libraries, the package and the public key.
# Verbs: verify and release-gate.
set -euo pipefail
die() { echo "sealed-provision-cli: $*" >&2; exit 1; }
RUN=${AEGIS_SEALED_RUN_DIR:-}
case "$RUN" in /*) ;; *) die 'AEGIS_SEALED_RUN_DIR is not set' ;; esac
CLI="$RUN/sealed-build/aegis-provision"
[ -f "$CLI" ] && [ ! -L "$CLI" ] || die 'sealed aegis-provision missing'

# Sandbox rules match real paths, and a path may not end the rule's string.
real() {
    local dir
    dir=$(cd -- "$(dirname -- "$1")" && pwd -P) || die "no such directory: $1"
    case "$dir/$(basename -- "$1")" in
        *['"\']*|*$'\n'*) die 'unsupported character in a path' ;;
    esac
    printf '%s/%s' "$dir" "$(basename -- "$1")"
}

CLI=$(real "$CLI")
VERB=${1:-}
READ=''
case "$VERB" in
    verify|release-gate) ;;
    *) die "verb not available to a sealed run: $VERB" ;;
esac
ARGS=("$VERB")
shift
while [ "$#" -gt 0 ]; do
    case "$1" in --package|--pub) ;; *) die "unexpected argument: $1" ;; esac
    [ "$#" -ge 2 ] || die "missing value: $1"
    value=$(real "$2")
    [ -f "$value" ] && [ ! -L "$value" ] || die "not a regular file: $2"
    READ="$READ(literal \"$value\")"
    ARGS+=("$1" "$value")
    shift 2
done
PROFILE="(version 1)(deny default)(allow process-exec (literal \"$CLI\"))(allow sysctl-read)
(allow file-read-metadata)(allow file-read* (literal \"/\") (literal \"$CLI\")
 (subpath \"/usr/lib\") (subpath \"/System\") (subpath \"/private/var/db/dyld\")
 (literal \"/dev/null\") (literal \"/dev/random\") (literal \"/dev/urandom\") $READ)
(allow file-write-data (literal \"/dev/null\"))"
exec /usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/sandbox-exec -p "$PROFILE" "$CLI" "${ARGS[@]}"
