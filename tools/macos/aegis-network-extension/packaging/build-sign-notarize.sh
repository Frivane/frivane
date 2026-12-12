#!/bin/bash
# B-06 S09: two-role (host app + PacketTunnel system extension) product
# build, assembly, Developer ID signing, verification, ZIP, notarization,
# stapling and Gatekeeper assessment. Each stage is separately selectable.
#
# Stages, always executed in this order:
#   build     nice -n 10 cargo build --release -j 4 (host + provider only);
#             only together with assemble, so the receipt binds the binaries
#   assemble  product-mode assembly; CFBundleVersion from --version must be
#             greater than every receipt, every version-ledger entry and the
#             installed app; embeds the two Developer ID profiles given as
#             paths outside Git
#   sign      codesign inside-out, --options runtime --timestamp, committed
#             packaging/entitlements, with the certificate pinned at assembly
#   verify    codesign --verify --strict, Developer ID authority, the leaf
#             certificate listed in both embedded profiles, an empty diff of
#             signed entitlements against the committed file and the
#             profile-decoded (security cms -D) values, distributable modes
#   zip       ditto ZIP of the verified app
#   notarize  notarytool submit --keychain-profile --wait (requires
#             --approve-zip-sha256 equal to the ZIP's SHA-256)
#   staple    stapler staple + validate, then a stapled ZIP
#   assess    spctl -a -vv (must report source=Notarized Developer ID)
#
# A stage runs only when its predecessor's latest real result is ok and no
# earlier stage ran again after it. --dry-run prints the exact commands and
# writes nothing except dry-run entries in an existing receipt; dry-run
# entries never satisfy or block a gate. Receipts (commit, version, SHA-256
# values, signer, submissions) go to the gitignored artifacts directory; the
# version ledger lives outside every worktree. The receipt keeps run_dir as
# the assemble path and also records assemble_host, build_host, sign_host
# (hostname -s) and sign_run_dir (the sign stage's --run-dir). verify and
# notarize do not consult those fields. Network-touching stages (sign
# timestamp, notarize, staple) refuse inside a capture window.
set -euo pipefail
# Receipts, logs and run directories stay owner-only; the distributable
# bundle is produced under in_bundle_umask (0755 directories, 0644 files).
umask 077

PKG=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
ROOT=$(CDPATH='' cd -- "$PKG/../../.." && pwd)
PACKAGING="$PKG/packaging"
PIPELINE=(python3 -I -B "$PACKAGING/pipeline.py")
TEAM=ABCDE12345
APP_ID=dev.aegis.macos
PROVIDER_ID=dev.aegis.macos.PacketTunnel
APP_GROUP=group.ABCDE12345.dev.aegis.macos
TARGET=aarch64-apple-darwin
TOOLCHAIN=1.97.1
ALL_STAGES="build assemble sign verify zip notarize staple assess"
DEFAULT_LEDGER="$HOME/Library/Application Support/aegis-packaging/version-ledger"
DEFAULT_INSTALLED_APP=/Applications/Frivane.app
. "$PACKAGING/sealed-build.sh"
. "$ROOT/scripts/lib/release-path-remap.sh"

usage() {
    cat >&2 <<'EOF'
usage: build-sign-notarize.sh --stages LIST [options]
  --stages LIST            comma list (no spaces) of: build,assemble,sign,verify,zip,notarize,staple,assess
  --version N              CFBundleVersion (assemble); must exceed every receipt,
                           every version-ledger entry and the installed app
  --short-version S        CFBundleShortVersionString (default 0.1.0)
  --features NAME          build only: apple,udp-quic-datagram (default), apple, apple,sfu-media-vp8,
                           or apple,sfu-media-vp8,enrolled-quic; append ,udp-flow-isolation or ,udp-quic-datagram to opt in
  --native-vp8-receipt P   required with optional VP8: reviewed Darwin recipe receipt
  --native-vp8-prefix P    required with optional VP8: exact verified native prefix
  --artifacts-dir DIR      default $AEGIS_PACKAGING_ARTIFACTS or packaging/artifacts (gitignored)
  --run-dir DIR            existing run directory (required when assemble is not selected)
  --host-profile PATH      or $AEGIS_HOST_PROFILE (Developer ID profile for dev.aegis.macos)
  --provider-profile PATH  or $AEGIS_PROVIDER_PROFILE (dev.aegis.macos.PacketTunnel)
  --identity SHA1          or $AEGIS_SIGN_IDENTITY; both profiles must contain
                           this certificate. It is not looked up in this Mac's
                           keychain. Without it, the unique local
                           "Developer ID Application: ... (ABCDE12345)" identity
                           is used. sign still requires that key on this Mac;
                           later stages reuse the certificate pinned at assembly
  --notary-profile NAME    or $AEGIS_NOTARY_PROFILE (default aegis-notary)
  --host-binary PATH       prebuilt stand-in host binary (not with build)
  --provider-binary PATH   prebuilt stand-in provider binary (not with build)
  --approve-zip-sha256 HEX owner approval binding notarize to one exact ZIP
  --gateway-helper         build/assemble only: B-06 macOS LAN gateway; also build
                           aegis-gateway-helper and add it with its SMAppService
                           plist (Contents/Library/LaunchDaemons); later stages
                           sign and verify it whenever the bundle carries it
  --provision-dylib PATH   assemble without build: Mach-O libaegis_provision.dylib
  --provision-cli PATH     aegis-provision binary used to pack (the build stage
                           produces it; required with --pack-key otherwise)
  --pack-key PATH          Ed25519 PKCS8 key outside the git checkout, mode 0600
  --pack-pub PATH          its 32-byte hex public key, also outside git;
                            pack refuses a pub that is not this key
  --own-server-build-number N  publisher-assigned monotonic build, required with --pack-key
  --server-x86_64 PATH     Linux ELF to pack (max GLIBC 2.35)
  --server-aarch64 PATH    Linux ELF to pack (max GLIBC 2.35)
  --own-server-x86_64 PATH already-packed package (tests only; not with --pack-key)
  --own-server-aarch64 PATH
  --own-server-pub PATH
  --seal-output DIR        build alone, with both --server-* ELFs: seal the outputs for
                           assembly on the Mac that holds the package key
  --sealed-build DIR       assemble from that seal instead of build
  --approve-build-seal-sha256 HEX  required with --sealed-build
  A real assemble places the dylib and both packages. --pack-key packs them
  from the ELFs with the current installer and verifies each package with
  --pack-pub. Prepacked --own-server-* packages are refused unless
  AEGIS_ALLOW_PREPACKED_OWN_SERVER=1, and that path cannot be notarized.
  The dylib is signed with the hardened runtime and a timestamp before the host.
  --dry-run                print the exact commands; do not execute stages
Environment overrides (tests only; such runs cannot be notarized):
  AEGIS_ALLOW_PREPACKED_OWN_SERVER
                           1 accepts --own-server-* instead of packing
  AEGIS_PACKAGING_LEDGER   default ~/Library/Application Support/aegis-packaging/version-ledger
  AEGIS_INSTALLED_APP      default /Applications/Frivane.app
EOF
    exit 2
}

die() { echo "build-sign-notarize: $*" >&2; exit 1; }
note() { echo "== $*"; }
quote() { local out='' arg; for arg in "$@"; do out="$out $(printf '%q' "$arg")"; done; printf '%s\n' "${out# }"; }
sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
sha1_upper() { shasum -a 1 "$1" | awk '{print toupper($1)}'; }
upper() { printf '%s' "$1" | tr 'a-f' 'A-F'; }
utc() { date -u +%Y%m%dT%H%M%SZ; }
short_host() {
    local name
    name=$(hostname -s) || die 'hostname -s failed'
    [ -n "$name" ] || die 'hostname -s returned nothing'
    printf '%s' "$name"
}
# Bounded execution without depending on coreutils: SIGALRM survives exec.
bounded() { local secs=$1; shift; perl -e 'alarm shift; exec @ARGV or die "exec: $!\n"' "$secs" "$@"; }
# Everything that lands inside Frivane.app or its ZIPs uses distributable modes.
in_bundle_umask() { ( umask 022; "$@" ); }

STAGES='' VERSION='' SHORT_VERSION=0.1.0 RUN_DIR='' DRY_RUN=0 APPROVED_ZIP_SHA='' OWN_SERVER_BUILD_NUMBER=''
# The published Mac app carries enrolled QUIC and voice datagrams: an invitation
# whose profile has a QUIC route is refused by a build without them.
BUILD_FEATURES=apple,udp-quic-datagram FEATURES_GIVEN=0 NATIVE_VP8_RECEIPT='' NATIVE_VP8_PREFIX=''
NATIVE_VP8_PROOF=null
native_vp8_enabled() {
    case "$BUILD_FEATURES" in
        apple,sfu-media-vp8|apple,sfu-media-vp8,enrolled-quic|apple,sfu-media-vp8,udp-flow-isolation|apple,sfu-media-vp8,enrolled-quic,udp-flow-isolation|apple,sfu-media-vp8,enrolled-quic,udp-quic-datagram) return 0 ;;
    esac
    return 1
}
ARTIFACTS=${AEGIS_PACKAGING_ARTIFACTS:-$PACKAGING/artifacts}
LEDGER=${AEGIS_PACKAGING_LEDGER:-$DEFAULT_LEDGER}
INSTALLED_APP=${AEGIS_INSTALLED_APP:-$DEFAULT_INSTALLED_APP}
HOST_PROFILE=${AEGIS_HOST_PROFILE:-} PROVIDER_PROFILE=${AEGIS_PROVIDER_PROFILE:-}
IDENTITY=${AEGIS_SIGN_IDENTITY:-} NOTARY_PROFILE=${AEGIS_NOTARY_PROFILE:-aegis-notary}
HOST_BIN='' PROVIDER_BIN='' BINARIES_SOURCE='' RUN_ID=''
# B-06 macOS LAN gateway: the root helper daemon (opt-in role).
GATEWAY=0 GATEWAY_BIN=''
GATEWAY_ID=dev.aegis.macos.Gateway GATEWAY_EXE=aegis-gateway-helper
# Own Server: nested provision library and the two sealed server packages.
PROVISION_ID=dev.aegis.macos.provision
PROVISION_DYLIB_NAME=libaegis_provision.dylib
PROVISION_DYLIB='' PROVISION_CLI=''
PACK_KEY='' PACK_PUB='' SERVER_X86='' SERVER_ARM=''
OWN_X86='' OWN_ARM='' OWN_PUB=''
while [ "$#" -gt 0 ]; do
    case "$1" in
        --stages) STAGES=${2:-}; shift 2 ;;
        --version) VERSION=${2:-}; shift 2 ;;
        --short-version) SHORT_VERSION=${2:-}; shift 2 ;;
        --features) BUILD_FEATURES=${2:-}; FEATURES_GIVEN=1; shift 2 ;;
        --native-vp8-receipt) NATIVE_VP8_RECEIPT=${2:-}; shift 2 ;;
        --native-vp8-prefix) NATIVE_VP8_PREFIX=${2:-}; shift 2 ;;
        --artifacts-dir) ARTIFACTS=${2:-}; shift 2 ;;
        --run-dir) RUN_DIR=${2:-}; shift 2 ;;
        --host-profile) HOST_PROFILE=${2:-}; shift 2 ;;
        --provider-profile) PROVIDER_PROFILE=${2:-}; shift 2 ;;
        --identity) IDENTITY=${2:-}; shift 2 ;;
        --notary-profile) NOTARY_PROFILE=${2:-}; shift 2 ;;
        --host-binary) HOST_BIN=${2:-}; shift 2 ;;
        --provider-binary) PROVIDER_BIN=${2:-}; shift 2 ;;
        --approve-zip-sha256) APPROVED_ZIP_SHA=${2:-}; shift 2 ;;
        --gateway-helper) GATEWAY=1; shift ;;
        --provision-dylib) PROVISION_DYLIB=${2:-}; shift 2 ;;
        --provision-cli) PROVISION_CLI=${2:-}; shift 2 ;;
        --pack-key) PACK_KEY=${2:-}; shift 2 ;;
        --pack-pub) PACK_PUB=${2:-}; shift 2 ;;
        --own-server-build-number) OWN_SERVER_BUILD_NUMBER=${2:-}; shift 2 ;;
        --server-x86_64) SERVER_X86=${2:-}; shift 2 ;;
        --server-aarch64) SERVER_ARM=${2:-}; shift 2 ;;
        --seal-output) SEAL_OUTPUT=${2:-}; shift 2 ;;
        --sealed-build) SEALED_BUILD=${2:-}; shift 2 ;;
        --approve-build-seal-sha256) APPROVED_SEAL_SHA=${2:-}; shift 2 ;;
        --own-server-x86_64) OWN_X86=${2:-}; shift 2 ;;
        --own-server-aarch64) OWN_ARM=${2:-}; shift 2 ;;
        --own-server-pub) OWN_PUB=${2:-}; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage ;;
        *) echo "unknown argument: $1" >&2; usage ;;
    esac
done
[ -n "$STAGES" ] || usage

# One parse of --stages serves both validation and selection.
# An explicit ASCII set is stable under Darwin's locale collation, where
# the range a-z can also match uppercase letters.
case "$STAGES" in *[!abcdefghijklmnopqrstuvwxyz,]*) die "--stages takes a comma list without spaces: '$STAGES'" ;; esac
case ",$STAGES," in *,,*) die "--stages has an empty entry: '$STAGES'" ;; esac
IFS=',' read -r -a STAGE_LIST <<< "$STAGES"
SEEN=' '
for stage in "${STAGE_LIST[@]}"; do
    case " $ALL_STAGES " in *" $stage "*) ;; *) die "unknown stage: $stage" ;; esac
    case "$SEEN" in *" $stage "*) die "duplicate stage: $stage" ;; esac
    SEEN="$SEEN$stage "
done
selected() { case "$SEEN" in *" $1 "*) return 0 ;; esac; return 1; }

case "$ARTIFACTS" in /*) ;; *) die 'absolute --artifacts-dir required' ;; esac
case "$LEDGER" in /*) ;; *) die 'absolute AEGIS_PACKAGING_LEDGER required' ;; esac
seal_option_checks
if [ -n "$HOST_BIN$PROVIDER_BIN" ]; then
    [ -n "$HOST_BIN" ] && [ -n "$PROVIDER_BIN" ] || die 'host and provider stand-in binaries go together'
    selected build && die 'stand-in binaries and the build stage are mutually exclusive'
fi
if selected build && ! selected assemble && [ "$DRY_RUN" = 0 ] && [ -z "$SEAL_OUTPUT" ]; then
    die 'build runs only together with assemble, so the run receipt binds the built binaries'
fi
[ "$FEATURES_GIVEN" = 0 ] || selected build || die '--features requires the build stage'
[ "$GATEWAY" = 0 ] || selected build || selected assemble \
    || die '--gateway-helper requires the build or assemble stage'
if [ -n "$OWN_X86$OWN_ARM$OWN_PUB" ]; then
    [ -n "$OWN_X86" ] && [ -n "$OWN_ARM" ] && [ -n "$OWN_PUB" ] \
        || die 'own-server x86_64, aarch64 and pub are one set'
fi
if [ -n "$PACK_KEY$PACK_PUB$SERVER_X86$SERVER_ARM" ]; then
    [ -n "$PACK_KEY" ] && [ -n "$PACK_PUB" ] && [ -n "$SERVER_X86" ] && [ -n "$SERVER_ARM" ] \
        || die 'pack requires --pack-key, --pack-pub, --server-x86_64 and --server-aarch64'
fi
if [ -n "$PACK_KEY" ] && [ -n "$OWN_X86" ]; then
    die '--pack-key and prepacked --own-server-* packages are mutually exclusive'
fi
if [ -n "$OWN_X86" ] && [ -z "$PACK_KEY" ]; then
    [ "${AEGIS_ALLOW_PREPACKED_OWN_SERVER:-}" = 1 ] \
        || die 'prepacked --own-server-* packages are test-only; pack with --pack-key or set AEGIS_ALLOW_PREPACKED_OWN_SERVER=1'
    if selected notarize || selected staple || selected assess; then
        die 'prepacked own-server packages cannot be notarized'
    fi
fi
if selected build && [ -n "$PROVISION_DYLIB$PROVISION_CLI" ]; then
    die '--provision-dylib and --provision-cli are produced by the build stage'
fi
case "$BUILD_FEATURES" in
    apple|apple,udp-flow-isolation|apple,udp-quic-datagram)
        [ -z "$NATIVE_VP8_RECEIPT$NATIVE_VP8_PREFIX" ] \
            || die 'native VP8 inputs require apple,sfu-media-vp8'
        ;;
    apple,sfu-media-vp8|apple,sfu-media-vp8,enrolled-quic|apple,sfu-media-vp8,udp-flow-isolation|apple,sfu-media-vp8,enrolled-quic,udp-flow-isolation|apple,sfu-media-vp8,enrolled-quic,udp-quic-datagram)
        selected build && { selected assemble || [ -n "$SEAL_OUTPUT" ]; } || die 'native VP8 requires build and assemble together'
        case "$NATIVE_VP8_RECEIPT:$NATIVE_VP8_PREFIX" in
            /*:/*) ;;
            *) die 'native VP8 requires absolute receipt and prefix paths' ;;
        esac
        NATIVE_VP8_PROOF=$(python3 -I -B "$PACKAGING/verify-native-vp8.py" \
            --receipt "$NATIVE_VP8_RECEIPT" --prefix "$NATIVE_VP8_PREFIX") \
            || die 'native VP8 receipt/prefix verification failed'
        ;;
    *) die 'unsupported build feature set' ;;
esac
[ -z "$IDENTITY" ] || IDENTITY=$(upper "$IDENTITY")
REPO=$(git -C "$PKG" rev-parse --show-toplevel)
# Profiles stay outside Git: never inside this checkout, never tracked by any
# repository that happens to contain them.
for path in "$HOST_PROFILE" "$PROVIDER_PROFILE"; do
    [ -n "$path" ] || continue
    case "$path" in /*) ;; *) die 'absolute profile paths required' ;; esac
    case "$path" in "$REPO"/*) die 'profiles must come from a path outside this checkout' ;; esac
    if git -C "$(dirname "$path")" ls-files --error-unmatch -- "$(basename "$path")" >/dev/null 2>&1; then
        die "profile is tracked by Git: $path"
    fi
done

tree_dirty() { if [ -n "$(git -C "$REPO" status --porcelain)" ]; then echo true; else echo false; fi; }
COMMIT=$(git -C "$PKG" rev-parse HEAD)
DIRTY=$(tree_dirty)
if native_vp8_enabled && [ "$DIRTY" != false ]; then
    die 'native VP8 product build requires clean committed source'
fi
RECEIPTS="$ARTIFACTS/receipts"
if [ "$LEDGER" = "$DEFAULT_LEDGER" ] && [ "$INSTALLED_APP" = "$DEFAULT_INSTALLED_APP" ]; then
    VERSION_CHECKS_DEFAULT=true
else
    VERSION_CHECKS_DEFAULT=false
fi

# Run directory and receipt naming: one run per version reservation; a retry
# of assembly is a new run with a new version, so failed receipts stay.
if selected assemble; then
    [ -n "$RUN_DIR" ] && die '--run-dir is for continuing a run; assemble creates a new one'
    [ -n "$VERSION" ] || die '--version is required for assemble'
    RUN_ID="v$VERSION-$(utc)-${COMMIT:0:12}"
    RUN_DIR="$ARTIFACTS/runs/$RUN_ID"
else
    [ -n "$RUN_DIR" ] || selected build || die '--run-dir is required without assemble'
    if [ -n "$RUN_DIR" ]; then
        case "$RUN_DIR" in /*) ;; *) die 'absolute --run-dir required' ;; esac
        [ -d "$RUN_DIR" ] || die "run directory not found: $RUN_DIR"
        RUN_ID=$(basename "$RUN_DIR")
        ARTIFACTS=$(dirname "$(dirname "$RUN_DIR")")
        RECEIPTS="$ARTIFACTS/receipts"
        [ -f "$RECEIPTS/$RUN_ID.json" ] || die "no receipt for run $RUN_ID"
    fi
fi
RECEIPT="$RECEIPTS/${RUN_ID:-none}.json"
APP="$RUN_DIR/bundle/Frivane.app"
EXT="$APP/Contents/Library/SystemExtensions/$PROVIDER_ID.systemextension"
LOGS="$RUN_DIR/logs"
CURRENT_STAGE=''

receipt() { [ "$DRY_RUN" = 1 ] && [ ! -f "$RECEIPT" ] && return 0; "${PIPELINE[@]}" receipt --receipt "$RECEIPT" "$@"; }
receipt_get() { [ -f "$RECEIPT" ] || return 0; "${PIPELINE[@]}" receipt --receipt "$RECEIPT" --get "$1"; }
# Order aware: '' (never ran), ok, failed, or stale (an earlier stage reran).
stage_status() { [ -f "$RECEIPT" ] || return 0; "${PIPELINE[@]}" receipt --receipt "$RECEIPT" --stage-status "$1"; }
require_stage() {
    local status
    status=$(stage_status "$1")
    [ "$status" = ok ] && return 0
    [ "$DRY_RUN" = 1 ] && { echo "note: stage $1 is not current in this run (${status:-not run}); printed commands use planned paths"; return 0; }
    die "stage $1 must be current (latest real result ok, not superseded) before $CURRENT_STAGE; it is ${status:-not run}"
}
on_exit() {
    local code=$?
    if [ "$code" -ne 0 ] && [ -n "$CURRENT_STAGE" ] && [ "$DRY_RUN" = 0 ] && [ -f "$RECEIPT" ]; then
        "${PIPELINE[@]}" receipt --receipt "$RECEIPT" --stage "$CURRENT_STAGE" --status failed \
            --detail "exit $code" || true
        echo "stage $CURRENT_STAGE failed; receipt $RECEIPT retains the failure" >&2
    fi
}
trap on_exit EXIT

# Signing (timestamp server), upload and stapling contact Apple. They must
# never run while an independent packet capture window is open.
refuse_capture_window() {
    if [ -n "${AEGIS_CAPTURE_WINDOW:-}" ] || [ -e "$ARTIFACTS/capture-window.active" ]; then
        die "$CURRENT_STAGE refused: a capture window is marked active"
    fi
    if pgrep -x tcpdump >/dev/null 2>&1 || pgrep -x dumpcap >/dev/null 2>&1 || pgrep -x tshark >/dev/null 2>&1; then
        die "$CURRENT_STAGE refused: a packet capture process is running"
    fi
}

resolve_identity() {
    local listing count
    listing=$(security find-identity -v -p codesigning)
    if [ -z "$IDENTITY" ]; then
        count=$(printf '%s\n' "$listing" | grep -c "\"Developer ID Application: .* ($TEAM)\"" || true)
        [ "$count" = 1 ] || die "expected exactly one Developer ID Application ($TEAM) identity, found $count"
        IDENTITY=$(printf '%s\n' "$listing" | grep "\"Developer ID Application: .* ($TEAM)\"" | awk '{print $2}')
    fi
    printf '%s\n' "$listing" | grep -q "^ *[0-9]*) $IDENTITY \"Developer ID Application: .* ($TEAM)\"$" \
        || die "identity $IDENTITY is not a valid Developer ID Application ($TEAM) code-signing identity"
}

# The certificate checked against both profiles at assembly is the only one
# allowed to sign this run; a different --identity is refused, not adopted.
pinned_identity() {
    local pinned
    pinned=$(receipt_get profile_signer_sha1)
    if [ -n "$pinned" ]; then
        if [ -z "$IDENTITY" ]; then
            IDENTITY=$pinned
        elif [ "$IDENTITY" != "$pinned" ]; then
            die "identity $IDENTITY differs from $pinned, which both profiles were checked against at assembly"
        fi
    elif [ "$DRY_RUN" = 0 ]; then
        die 'receipt has no profile_signer_sha1; assemble a new run'
    fi
    resolve_identity
}

# Sources that decide what is signed and uploaded must be the ones recorded
# at assembly; the dirty flag is sampled again, not trusted from assembly.
recheck_source() {
    [ -f "$RECEIPT" ] || return 0
    [ "$(git -C "$PKG" rev-parse HEAD)" = "$(receipt_get commit)" ] \
        || die "$CURRENT_STAGE refused: HEAD differs from the commit recorded at assembly"
    if [ "$(receipt_get source_dirty)" = False ] && [ "$(tree_dirty)" != false ]; then
        die "$CURRENT_STAGE refused: the tree was clean at assembly and is dirty now"
    fi
    local role file key
    for role in host provider; do
        file="$PACKAGING/entitlements/$role.entitlements"
        "${PIPELINE[@]}" check-committed --role "$role" --entitlements "$file" >/dev/null
        [ "$(sha256 "$file")" = "$(receipt_get "${role}_entitlements_sha256")" ] \
            || die "$CURRENT_STAGE refused: $role entitlements changed since assembly"
    done
    for key in pipeline:"$PACKAGING/pipeline.py" script:"$PACKAGING/build-sign-notarize.sh" \
               assembler:"$PKG/assemble-unsigned.py" \
               native_verifier:"$PACKAGING/verify-native-vp8.py"; do
        [ "$(sha256 "${key#*:}")" = "$(receipt_get "${key%%:*}_sha256")" ] \
            || die "$CURRENT_STAGE refused: ${key#*:} changed since assembly"
    done
}

# An existing file is never overwritten: it is kept under a unique name
# unless Apple already received it, in which case a new run is required.
preserve_existing() {
    local path=$1
    [ -e "$path" ] || return 0
    if [ -n "$(receipt_get notary_submissions)" ]; then
        die "$path exists and this run already submitted to Apple; start a new run"
    fi
    mv "$path" "$path.superseded-$(utc)"
    echo "kept previous $(basename "$path") as $(basename "$path").superseded-*"
}

# Version checks, profile/identity checks and the version reservation happen
# before any long build, so a failed build still leaves a receipt.
preflight_run() {
    note "preflight: CFBundleVersion $VERSION, profiles, identity, committed entitlements"
    local version_args=(--receipts-dir "$RECEIPTS" --ledger-dir "$LEDGER"
        --installed-app "$INSTALLED_APP" --version "$VERSION")
    "${PIPELINE[@]}" check-version "${version_args[@]}"
    [ -n "$HOST_PROFILE" ] && [ -n "$PROVIDER_PROFILE" ] || die 'assemble requires --host-profile and --provider-profile'
    [ -f "$HOST_PROFILE" ] && [ -f "$PROVIDER_PROFILE" ] || die 'profile file not found'
    # Both profiles must name the exact certificate that will sign.
    # An explicit --identity or AEGIS_SIGN_IDENTITY is not resolved in this
    # Mac's keychain: build and assemble run where the Developer ID key is
    # absent. Sign still calls resolve_identity, so a missing key stops there
    # and a different SHA-1 cannot replace the pin.
    if [ -z "$IDENTITY" ]; then
        resolve_identity
    fi
    "${PIPELINE[@]}" check-profile --role host --profile "$HOST_PROFILE" --signer-sha1 "$IDENTITY"
    "${PIPELINE[@]}" check-profile --role provider --profile "$PROVIDER_PROFILE" --signer-sha1 "$IDENTITY"
    "${PIPELINE[@]}" check-committed --role host --entitlements "$PACKAGING/entitlements/host.entitlements"
    "${PIPELINE[@]}" check-committed --role provider --entitlements "$PACKAGING/entitlements/provider.entitlements"
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ $(quote "${PIPELINE[@]}" ledger-reserve "${version_args[@]}" --run-id "$RUN_ID" --commit "$COMMIT" --receipt "$RECEIPT")"
        echo "+ mkdir -p $(quote "$RUN_DIR/logs") $(quote "$RECEIPTS")"
        return 0
    fi
    local assemble_host
    assemble_host=$(short_host)
    mkdir -p "$ARTIFACTS/runs" "$RECEIPTS"
    mkdir "$RUN_DIR" "$LOGS"
    "${PIPELINE[@]}" ledger-reserve "${version_args[@]}" --run-id "$RUN_ID" --commit "$COMMIT" --receipt "$RECEIPT"
    "${PIPELINE[@]}" receipt --receipt "$RECEIPT" --create \
        --set run_id="$RUN_ID" --set commit="$COMMIT" --set-json source_dirty="$DIRTY" \
        --set bundle_version="$VERSION" --set short_version="$SHORT_VERSION" \
        --set app_id="$APP_ID" --set provider_id="$PROVIDER_ID" --set team_id="$TEAM" \
        --set app_group="$APP_GROUP" --set profile_signer_sha1="$IDENTITY" \
        --set ledger_dir="$LEDGER" --set installed_app_checked="$INSTALLED_APP" \
        --set-json version_checks_default="$VERSION_CHECKS_DEFAULT" \
        --set run_dir="$RUN_DIR" --set assemble_host="$assemble_host" \
        --set-json diagnostic_helpers_included=false \
        --set build_features="$(if selected build || [ -n "$SEALED_BUILD" ]; then echo "$BUILD_FEATURES"; else echo stand-in-unverified; fi)" \
        --set-json native_vp8="$NATIVE_VP8_PROOF" \
        --set-json installed=false
}

outside_git() {
    local label=$1 path root
    path=$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$2") || die "cannot resolve $2"
    root=$(git -C "$PKG" rev-parse --show-toplevel)
    case "$path" in
        "$root"|"$root"/*) die "$label must live outside the git checkout: $path" ;;
    esac
}

absolute_regular() {
    local label=$1 path=$2
    case "$path" in /*) ;; *) die "$label must be absolute" ;; esac
    [ -f "$path" ] && [ ! -L "$path" ] || die "$label must be a regular file"
}

# Pack both server ELFs with the current installer. GLIBC is read from the
# ELF version-requirement section, never from a rewritten symbol string.
pack_own_servers() {
    case "$OWN_SERVER_BUILD_NUMBER" in ''|*[!0-9]*) die '--own-server-build-number requires a publisher-assigned positive integer' ;; esac
    absolute_regular 'pack key' "$PACK_KEY"
    absolute_regular 'pack pub' "$PACK_PUB"
    absolute_regular 'server x86_64' "$SERVER_X86"
    absolute_regular 'server aarch64' "$SERVER_ARM"
    [ -n "$PROVISION_CLI" ] || die 'pack requires the aegis-provision binary (build stage or --provision-cli)'
    absolute_regular 'provision cli' "$PROVISION_CLI"
    outside_git 'pack key' "$PACK_KEY"
    outside_git 'pack pub' "$PACK_PUB"
    local key_mode
    key_mode=$(python3 -c 'import os,sys; print(f"{os.stat(sys.argv[1]).st_mode & 0o777:03o}")' "$PACK_KEY") \
        || die 'cannot read pack key mode'
    [ "$key_mode" = 600 ] || die "pack key must be mode 0600 (is $key_mode)"
    OWN_X86="$RUN_DIR/own-server-x86_64.aegis"
    OWN_ARM="$RUN_DIR/own-server-aarch64.aegis"
    OWN_PUB="$PACK_PUB"
    local packer=("$PROVISION_CLI" pack)
    [ -z "$SEALED_BUILD" ] || packer=("${SEAL_PACKER[@]}")
    local check_x86=("${PIPELINE[@]}" check-glibc --binary "$SERVER_X86" --ceiling 2.35)
    local check_arm=("${PIPELINE[@]}" check-glibc --binary "$SERVER_ARM" --ceiling 2.35)
    local pack_x86=("${packer[@]}" --server "$SERVER_X86" --arch x86_64 --key "$PACK_KEY" --pub "$PACK_PUB" --output "$OWN_X86" --build-number "$OWN_SERVER_BUILD_NUMBER")
    local pack_arm=("${packer[@]}" --server "$SERVER_ARM" --arch aarch64 --key "$PACK_KEY" --pub "$PACK_PUB" --output "$OWN_ARM" --build-number "$OWN_SERVER_BUILD_NUMBER")
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ $(quote "${check_x86[@]}")"
        echo "+ $(quote "${check_arm[@]}")"
        echo "+ $(quote "${pack_x86[@]}")"
        echo "+ $(quote "${pack_arm[@]}")"
        verify_own_packages
        return 0
    fi
    PACKED_GLIBC_X86=$("${check_x86[@]}") || die 'x86_64 server exceeds GLIBC 2.35'
    PACKED_GLIBC_ARM=$("${check_arm[@]}") || die 'aarch64 server exceeds GLIBC 2.35'
    "${pack_x86[@]}"
    "${pack_arm[@]}"
    [ -f "$OWN_X86" ] && [ ! -L "$OWN_X86" ] && [ -f "$OWN_ARM" ] && [ ! -L "$OWN_ARM" ] \
        || die 'pack did not write both packages'
    verify_own_packages
}

# Each package must verify under the public key that will sit in the bundle.
verify_own_packages() {
    [ -n "$PROVISION_CLI" ] || die 'own-server verify requires the aegis-provision binary'
    absolute_regular 'provision cli' "$PROVISION_CLI"
    absolute_regular 'own-server pub' "$OWN_PUB"
    local verify_x86=("$PROVISION_CLI" verify --package "$OWN_X86" --pub "$OWN_PUB")
    local verify_arm=("$PROVISION_CLI" verify --package "$OWN_ARM" --pub "$OWN_PUB")
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ $(quote "${verify_x86[@]}")"
        echo "+ $(quote "${verify_arm[@]}")"
        return 0
    fi
    "${verify_x86[@]}" || die 'own-server x86_64 package failed public-key verification'
    "${verify_arm[@]}" || die 'own-server aarch64 package failed public-key verification'
}

check_own_server_bundle() {
    # A separate run with an empty cli used to skip the signature check.
    # Assemble's pack path is not that run: the check itself refuses.
    [ -n "${PROVISION_CLI:-}" ] || die 'own-server bundle check requires the aegis-provision binary (--provision-cli)'
    local cmd=("${PIPELINE[@]}" check-own-server --bundle "$APP" --provision-cli "$PROVISION_CLI")
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ $(quote "${cmd[@]}")"
        return 0
    fi
    absolute_regular 'provision cli' "$PROVISION_CLI"
    "${cmd[@]}"
}

# OS-08: the key file is an assertion, never a trust root. The Rust CLI pins
# authority in reviewed code and refuses every laboratory-feature build here.
check_own_server_release() {
    [ -n "${PROVISION_CLI:-}" ] || die 'own-server release gate requires --provision-cli'
    local resources="$APP/Contents/Resources" arch
    for arch in x86_64 aarch64; do
        local cmd=("$PROVISION_CLI" release-gate --package "$resources/own-server-$arch.aegis" --pub "$resources/own-server.pub")
        if [ "$DRY_RUN" = 1 ]; then
            echo "+ $(quote "${cmd[@]}")"
        else
            "${cmd[@]}" || die 'own-server release authority gate refused (no approved release key or laboratory material)'
        fi
    done
}

# Neither the compile host nor this Mac may be named in what is published.
refuse_host_paths() { verify_release_host_paths "$@" || die "build-host path or name in: $*"; }

stage_build() {
    note 'build: release host + provider + provision library (nice, -j 4)'
    # rustup run selects the pinned toolchain even when a non-rustup cargo
    # (e.g. Homebrew) is first on PATH, where `cargo +TOOLCHAIN` fails.
    # Explicit target dir: CARGO_TARGET_DIR or a config target-dir must not
    # redirect the build while stale binaries stay at the path read below.
    local build_env=(env -u CARGO_TARGET_DIR -u CARGO_BUILD_TARGET_DIR)
    if native_vp8_enabled; then
        build_env+=(-u VPX_LIB_DIR -u VPX_INCLUDE_DIR -u PKG_CONFIG
            -u PKG_CONFIG_PATH_aarch64-apple-darwin
            -u PKG_CONFIG_LIBDIR_aarch64-apple-darwin
            -u PKG_CONFIG_SYSROOT_DIR_aarch64-apple-darwin
            -u PKG_CONFIG_PATH_aarch64_apple_darwin
            -u PKG_CONFIG_LIBDIR_aarch64_apple_darwin
            -u PKG_CONFIG_SYSROOT_DIR_aarch64_apple_darwin
            -u TARGET_PKG_CONFIG_PATH -u TARGET_PKG_CONFIG_LIBDIR
            -u TARGET_PKG_CONFIG_SYSROOT_DIR)
    fi
    build_env+=(MACOSX_DEPLOYMENT_TARGET=14.4)
    if native_vp8_enabled; then
        build_env+=("PKG_CONFIG_PATH=$NATIVE_VP8_PREFIX/lib/pkgconfig"
            "PKG_CONFIG_LIBDIR=$NATIVE_VP8_PREFIX/lib/pkgconfig"
            PKG_CONFIG_SYSROOT_DIR= VPX_VERSION=1.17.0)
    fi
    local build_cmd=("${build_env[@]}"
        nice -n 10 rustup run "$TOOLCHAIN" cargo build --locked --release -j 4
        --manifest-path "$PKG/Cargo.toml" --target "$TARGET" --target-dir "$PKG/target"
        --features "$BUILD_FEATURES" --bin aegis-ne-host --bin aegis-ne-provider)
    if [ "$GATEWAY" = 1 ]; then
        build_cmd+=(--bin "$GATEWAY_EXE")
        GATEWAY_BIN="$PKG/target/$TARGET/release/$GATEWAY_EXE"
    fi
    HOST_BIN="$PKG/target/$TARGET/release/aegis-ne-host"
    PROVIDER_BIN="$PKG/target/$TARGET/release/aegis-ne-provider"
    BINARIES_SOURCE=build-stage
    local provision_cmd=("${build_env[@]}"
        nice -n 10 rustup run "$TOOLCHAIN" cargo build --offline --locked --release -j 4
        --manifest-path "$ROOT/Cargo.toml" --target "$TARGET" --target-dir "$PKG/target"
        -p aegis-provision)
    PROVISION_DYLIB="$PKG/target/$TARGET/release/$PROVISION_DYLIB_NAME"
    PROVISION_CLI="$PKG/target/$TARGET/release/aegis-provision"
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ release_remapped $(quote "${build_cmd[@]}") 2>&1 | tee $(quote "$LOGS/build.log")"
        echo "+ release_remapped $(quote "${provision_cmd[@]}") 2>&1 | tee $(quote "$LOGS/build-provision.log")"
        return 0
    fi
    receipt --set build_host="$(short_host)"
    : > "$LOGS/build.start"
    # Hash the outputs before cargo. A crate cargo considers current keeps
    # its mtime, so "newer than build.start" fails a second build of
    # aegis-provision. check-built compares these hashes instead.
    local -a built_paths=("$HOST_BIN" "$PROVIDER_BIN" "$PROVISION_DYLIB" "$PROVISION_CLI")
    if [ -n "${GATEWAY_BIN:-}" ]; then
        built_paths+=("$GATEWAY_BIN")
    fi
    local -a built_before=()
    local built before_hash
    for built in "${built_paths[@]}"; do
        if [ -f "$built" ] && [ ! -L "$built" ]; then
            before_hash=$(sha256 "$built") || die "cannot hash $built"
            built_before+=("$before_hash")
        else
            built_before+=("missing")
        fi
    done
    release_remapped "${build_cmd[@]}" 2>&1 | tee "$LOGS/build.log"
    if native_vp8_enabled; then
        local after
        after=$(python3 -I -B "$PACKAGING/verify-native-vp8.py" \
            --receipt "$NATIVE_VP8_RECEIPT" --prefix "$NATIVE_VP8_PREFIX") \
            || die 'native VP8 input changed during build'
        [ "$after" = "$NATIVE_VP8_PROOF" ] || die 'native VP8 input changed during build'
    fi
    release_remapped "${provision_cmd[@]}" 2>&1 | tee "$LOGS/build-provision.log"
    local i=0
    for built in "${built_paths[@]}"; do
        "${PIPELINE[@]}" check-built --binary "$built" --before "${built_before[$i]}" \
            || die "build did not produce a fresh $built"
        i=$((i + 1))
    done
    refuse_host_paths "${built_paths[@]}"
    receipt --set build_log_sha256="$(sha256 "$LOGS/build.log")" \
        --set build_provision_log_sha256="$(sha256 "$LOGS/build-provision.log")" \
        --stage build --status ok
}

stage_assemble() {
    note "assemble: product mode, CFBundleVersion $VERSION"
    [ -z "$SEALED_BUILD" ] || seal_open
    if [ -z "$HOST_BIN" ]; then
        HOST_BIN="$PKG/target/$TARGET/release/aegis-ne-host"
        PROVIDER_BIN="$PKG/target/$TARGET/release/aegis-ne-provider"
        BINARIES_SOURCE=cargo-target
    fi
    BINARIES_SOURCE=${BINARIES_SOURCE:-stand-in}
    local assemble_cmd=(python3 -I -B "$PKG/assemble-unsigned.py" --product
        --output "$RUN_DIR/bundle" --host-binary "$HOST_BIN" --provider-binary "$PROVIDER_BIN"
        --app-id "$APP_ID" --provider-id "$PROVIDER_ID" --app-group "$APP_GROUP" --team-id "$TEAM"
        --bundle-version "$VERSION" --short-version "$SHORT_VERSION")
    if [ "$GATEWAY" = 1 ]; then
        GATEWAY_BIN=${GATEWAY_BIN:-"$PKG/target/$TARGET/release/$GATEWAY_EXE"}
        assemble_cmd+=(--gateway-helper-binary "$GATEWAY_BIN")
    fi
    if [ -n "$PACK_KEY" ]; then
        pack_own_servers
    elif [ -n "${PROVISION_CLI:-}" ] && [ -n "$OWN_X86" ]; then
        verify_own_packages
    fi
    if [ "$DRY_RUN" = 0 ]; then
        [ -n "$PROVISION_DYLIB" ] || die 'product assemble requires --provision-dylib (or the build stage)'
        [ -n "$OWN_X86" ] && [ -n "$OWN_ARM" ] && [ -n "$OWN_PUB" ] \
            || die 'product assemble requires --pack-key or --own-server-x86_64/--own-server-aarch64/--own-server-pub'
    fi
    if [ -n "$PROVISION_DYLIB" ]; then
        assemble_cmd+=(--provision-dylib "$PROVISION_DYLIB")
    fi
    if [ -n "$OWN_X86" ]; then
        assemble_cmd+=(--own-server-x86_64 "$OWN_X86" --own-server-aarch64 "$OWN_ARM" --own-server-pub "$OWN_PUB")
    fi
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ (umask 022; $(quote "${assemble_cmd[@]}"))"
        echo "+ (umask 022; $(quote cp "$HOST_PROFILE" "$APP/Contents/embedded.provisionprofile"))"
        echo "+ (umask 022; $(quote cp "$PROVIDER_PROFILE" "$EXT/Contents/embedded.provisionprofile"))"
        echo "+ $(quote chmod -R u=rwX,go=rX "$APP")"
        return 0
    fi
    # The tree state recorded at reservation must still hold after the build.
    [ "$(git -C "$PKG" rev-parse HEAD)" = "$COMMIT" ] || die 'HEAD changed during the run'
    [ "$(tree_dirty)" = "$DIRTY" ] || die "tree dirty state changed during the run (was $DIRTY)"
    in_bundle_umask "${assemble_cmd[@]}"
    in_bundle_umask cp "$HOST_PROFILE" "$APP/Contents/embedded.provisionprofile"
    in_bundle_umask cp "$PROVIDER_PROFILE" "$EXT/Contents/embedded.provisionprofile"
    chmod -R u=rwX,go=rX "$APP"
    [ ! -e "$APP/Contents/Library/Helpers" ] || die 'diagnostic helpers present in product bundle'
    if [ "$GATEWAY" = 1 ]; then
        [ -f "$APP/Contents/MacOS/$GATEWAY_EXE" ] \
            && [ -f "$APP/Contents/Library/LaunchDaemons/$GATEWAY_ID.plist" ] \
            || die 'gateway helper or its launchd plist missing from the bundle'
        receipt --set-json gateway_helper=true \
            --set gateway_helper_binary_sha256="$(sha256 "$APP/Contents/MacOS/$GATEWAY_EXE")" \
            --set gateway_plist_sha256="$(sha256 "$APP/Contents/Library/LaunchDaemons/$GATEWAY_ID.plist")"
    else
        [ ! -e "$APP/Contents/Library/LaunchDaemons" ] && [ ! -e "$APP/Contents/MacOS/$GATEWAY_EXE" ] \
            || die 'gateway helper present without --gateway-helper'
        receipt --set-json gateway_helper=false
    fi
    "${PIPELINE[@]}" check-modes --bundle "$APP"
    check_own_server_bundle
    seal_check_bundle
    refuse_host_paths "$APP"
    # Hash the bytes the assembler captured and copied, not the source paths.
    local pub_hex
    pub_hex=$(tr -d '[:space:]' < "$APP/Contents/Resources/own-server.pub")
    receipt --set binaries_source="$BINARIES_SOURCE" \
        --set host_binary="$HOST_BIN" --set provider_binary="$PROVIDER_BIN" \
        --set host_binary_sha256="$(sha256 "$APP/Contents/MacOS/aegis-ne-host")" \
        --set provider_binary_sha256="$(sha256 "$EXT/Contents/MacOS/aegis-ne-provider")" \
        --set assembly_json_sha256="$(sha256 "$RUN_DIR/bundle/assembly.json")" \
        --set assembler_sha256="$(sha256 "$PKG/assemble-unsigned.py")" \
        --set pipeline_sha256="$(sha256 "$PACKAGING/pipeline.py")" \
        --set script_sha256="$(sha256 "$PACKAGING/build-sign-notarize.sh")" \
        --set native_verifier_sha256="$(sha256 "$PACKAGING/verify-native-vp8.py")" \
        --set cargo_lock_sha256="$(sha256 "$PKG/Cargo.lock")" \
        --set host_entitlements_sha256="$(sha256 "$PACKAGING/entitlements/host.entitlements")" \
        --set provider_entitlements_sha256="$(sha256 "$PACKAGING/entitlements/provider.entitlements")" \
        --set host_profile_sha256="$(sha256 "$HOST_PROFILE")" \
        --set provider_profile_sha256="$(sha256 "$PROVIDER_PROFILE")" \
        --set host_info_plist_sha256="$(sha256 "$APP/Contents/Info.plist")" \
        --set provider_info_plist_sha256="$(sha256 "$EXT/Contents/Info.plist")" \
        --set own_server_pub="$pub_hex" \
        --set own_server_pub_sha256="$(sha256 "$APP/Contents/Resources/own-server.pub")" \
        --set own_server_x86_64_sha256="$(sha256 "$APP/Contents/Resources/own-server-x86_64.aegis")" \
        --set own_server_aarch64_sha256="$(sha256 "$APP/Contents/Resources/own-server-aarch64.aegis")" \
        --set own_server_packages="$(if [ -n "$PACK_KEY" ]; then echo packed; else echo prepacked; fi)" \
        --set provision_dylib_sha256="$(sha256 "$APP/Contents/Frameworks/$PROVISION_DYLIB_NAME")" \
        --stage assemble --status ok
    if [ -n "${PACKED_GLIBC_X86:-}" ]; then
        receipt --set server_x86_64_glibc="$PACKED_GLIBC_X86" \
            --set server_aarch64_glibc="$PACKED_GLIBC_ARM" \
            --set installer_source_sha256="$(sha256 "$ROOT/aegis-provision/installer/install-own-server.py")"
    fi
}

stage_sign() {
    note 'sign: provision library, provider system extension, then host app'
    require_stage assemble
    check_own_server_release
    refuse_capture_window
    recheck_source
    seal_check_bundle
    # The path and host are recorded before the key check, and never on a
    # dry-run. run_dir stays the assemble path. Sign still refuses here
    # without the pinned key in this Mac's keychain.
    if [ "$DRY_RUN" != 1 ]; then
        receipt --set sign_host="$(short_host)" --set sign_run_dir="$RUN_DIR"
    fi
    pinned_identity
    local provider_cmd=(codesign --force --sign "$IDENTITY" --options runtime --timestamp
        --entitlements "$PACKAGING/entitlements/provider.entitlements" "$EXT")
    local host_cmd=(codesign --force --sign "$IDENTITY" --options runtime --timestamp
        --entitlements "$PACKAGING/entitlements/host.entitlements" "$APP")
    # B-06 macOS LAN gateway: the helper is nested code with its own
    # identifier (the provider and host pin it), hardened, no entitlement;
    # signed first, inside-out.
    local gateway_cmd=(codesign --force --sign "$IDENTITY" --options runtime --timestamp
        --identifier "$GATEWAY_ID" "$APP/Contents/MacOS/$GATEWAY_EXE")
    # The provision dylib is nested in the host. Sign it before the host so
    # codesign --verify --deep --strict seals a hardened, timestamped library.
    local provision_path="$APP/Contents/Frameworks/$PROVISION_DYLIB_NAME"
    local provision_cmd=(codesign --force --sign "$IDENTITY" --options runtime --timestamp
        --identifier "$PROVISION_ID" "$provision_path")
    local gateway=0
    if [ "$(receipt_get gateway_helper)" = true ] || [ -e "$APP/Contents/MacOS/$GATEWAY_EXE" ]; then gateway=1; fi
    if [ "$DRY_RUN" = 1 ]; then
        [ "$gateway" = 0 ] || echo "+ (umask 022; $(quote "${gateway_cmd[@]}"))"
        echo "+ (umask 022; $(quote "${provision_cmd[@]}"))"
        echo "+ (umask 022; $(quote "${provider_cmd[@]}"))"; echo "+ (umask 022; $(quote "${host_cmd[@]}"))"; return 0
    fi
    if [ "$gateway" = 1 ]; then
        in_bundle_umask bounded 300 "${gateway_cmd[@]}" > "$LOGS/sign-gateway.log" 2>&1 \
            || { cat "$LOGS/sign-gateway.log" >&2; die 'gateway helper codesign failed (keychain access or timestamp)'; }
    fi
    [ -f "$provision_path" ] && [ ! -L "$provision_path" ] \
        || die 'provision dylib missing from Contents/Frameworks; assemble the own-server bundle before sign'
    in_bundle_umask bounded 300 "${provision_cmd[@]}" > "$LOGS/sign-provision.log" 2>&1 \
        || { cat "$LOGS/sign-provision.log" >&2; die 'provision dylib codesign failed (keychain access or timestamp)'; }
    # A keychain access prompt would block; bound each call and record.
    in_bundle_umask bounded 300 "${provider_cmd[@]}" > "$LOGS/sign-provider.log" 2>&1 \
        || { cat "$LOGS/sign-provider.log" >&2; die 'provider codesign failed (keychain access or timestamp)'; }
    in_bundle_umask bounded 300 "${host_cmd[@]}" > "$LOGS/sign-host.log" 2>&1 \
        || { cat "$LOGS/sign-host.log" >&2; die 'host codesign failed (keychain access or timestamp)'; }
    receipt --set signer_sha1="$IDENTITY" --stage sign --status ok
}

stage_verify() {
    note 'verify: strict signatures, Developer ID authority, profile certificate, entitlement diff, modes'
    require_stage sign
    check_own_server_release
    recheck_source
    local host_profile provider_profile
    host_profile="$APP/Contents/embedded.provisionprofile"
    provider_profile="$EXT/Contents/embedded.provisionprofile"
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ $(quote codesign --verify --strict --verbose=2 "$EXT")"
        echo "+ $(quote codesign --verify --strict --verbose=2 "$APP/Contents/Frameworks/$PROVISION_DYLIB_NAME")"
        echo "+ $(quote codesign --verify --deep --strict --verbose=2 "$APP")"
        echo "+ $(quote codesign -dvv "$EXT") ; $(quote codesign -dvv "$APP")"
        echo "+ $(quote codesign -d --extract-certificates="$LOGS/cert-provider-" "$EXT")  # leaf SHA-1 = pinned, in embedded profile DeveloperCertificates"
        echo "+ $(quote codesign -d --extract-certificates="$LOGS/cert-host-" "$APP")  # leaf SHA-1 = pinned, in embedded profile DeveloperCertificates"
        echo "+ $(quote codesign -d --entitlements - --xml "$EXT") vs committed + security cms -D profile"
        echo "+ $(quote codesign -d --entitlements - --xml "$APP") vs committed + security cms -D profile"
        echo "+ $(quote codesign -dvv "$APP/Contents/Frameworks/$PROVISION_DYLIB_NAME") ; check-signature --identifier $PROVISION_ID"
        echo "+ $(quote "${PIPELINE[@]}" check-modes --bundle "$APP")"
        check_own_server_bundle
        return 0
    fi
    bounded 120 codesign --verify --strict --verbose=2 "$EXT" > "$LOGS/verify-provider.log" 2>&1 \
        || { cat "$LOGS/verify-provider.log" >&2; die 'provider strict verification failed'; }
    bounded 120 codesign --verify --deep --strict --verbose=2 "$APP" > "$LOGS/verify-host.log" 2>&1 \
        || { cat "$LOGS/verify-host.log" >&2; die 'host strict verification failed'; }
    local dylib="$APP/Contents/Frameworks/$PROVISION_DYLIB_NAME"
    [ -f "$dylib" ] && [ ! -L "$dylib" ] || die 'provision dylib missing at verify'
    bounded 120 codesign --verify --strict --verbose=2 "$dylib" > "$LOGS/verify-provision.log" 2>&1 \
        || { cat "$LOGS/verify-provision.log" >&2; die 'provision dylib strict verification failed'; }
    bounded 60 codesign -dvv "$EXT" > "$LOGS/display-provider.log" 2>&1
    bounded 60 codesign -dvv "$APP" > "$LOGS/display-host.log" 2>&1
    "${PIPELINE[@]}" check-signature --identifier "$PROVIDER_ID" --display-text "$LOGS/display-provider.log"
    "${PIPELINE[@]}" check-signature --identifier "$APP_ID" --display-text "$LOGS/display-host.log"
    [ "$(sha256 "$host_profile")" = "$(receipt_get host_profile_sha256)" ] || die 'embedded host profile changed'
    [ "$(sha256 "$provider_profile")" = "$(receipt_get provider_profile_sha256)" ] || die 'embedded provider profile changed'
    # The leaf certificate that actually signed each role must be the one
    # pinned at assembly and must be listed in that role's embedded profile.
    local role bundle profile leaf pinned
    pinned=$(receipt_get profile_signer_sha1)
    [ -n "$pinned" ] || die 'receipt has no profile_signer_sha1'
    for role in provider host; do
        if [ "$role" = host ]; then bundle=$APP profile=$host_profile; else bundle=$EXT profile=$provider_profile; fi
        rm -f "$LOGS/cert-$role-"*
        bounded 60 codesign -d --extract-certificates="$LOGS/cert-$role-" "$bundle" > "$LOGS/certs-$role.log" 2>&1
        [ -f "$LOGS/cert-$role-0" ] || die "$role: no leaf certificate extracted"
        leaf=$(sha1_upper "$LOGS/cert-$role-0")
        [ "$leaf" = "$pinned" ] || die "$role: signed by certificate $leaf, not $pinned checked at assembly"
        "${PIPELINE[@]}" check-profile --role "$role" --profile "$profile" --signer-sha1 "$leaf"
    done
    bounded 60 codesign -d --entitlements - --xml "$EXT" > "$LOGS/signed-provider.entitlements" 2>"$LOGS/signed-provider.stderr"
    bounded 60 codesign -d --entitlements - --xml "$APP" > "$LOGS/signed-host.entitlements" 2>"$LOGS/signed-host.stderr"
    "${PIPELINE[@]}" diff-signed --role provider --profile "$provider_profile" \
        --entitlements "$PACKAGING/entitlements/provider.entitlements" \
        --signed-xml "$LOGS/signed-provider.entitlements" --out "$LOGS/entitlement-diff-provider.json"
    "${PIPELINE[@]}" diff-signed --role host --profile "$host_profile" \
        --entitlements "$PACKAGING/entitlements/host.entitlements" \
        --signed-xml "$LOGS/signed-host.entitlements" --out "$LOGS/entitlement-diff-host.json"
    "${PIPELINE[@]}" check-modes --bundle "$APP"
    # B-06 macOS LAN gateway: the helper is signed by the same pinned leaf
    # with its own identifier and the hardened runtime, and its plist names
    # it as the bundle program.
    local gateway_signed=''
    if [ -e "$APP/Contents/MacOS/$GATEWAY_EXE" ]; then
        local helper="$APP/Contents/MacOS/$GATEWAY_EXE" plist="$APP/Contents/Library/LaunchDaemons/$GATEWAY_ID.plist"
        bounded 120 codesign --verify --strict --verbose=2 "$helper" > "$LOGS/verify-gateway.log" 2>&1 \
            || { cat "$LOGS/verify-gateway.log" >&2; die 'gateway helper strict verification failed'; }
        bounded 60 codesign -dvv "$helper" > "$LOGS/display-gateway.log" 2>&1
        # Developer ID of the Team, this identifier, hardened runtime, timestamp.
        "${PIPELINE[@]}" check-signature --identifier "$GATEWAY_ID" --display-text "$LOGS/display-gateway.log"
        rm -f "$LOGS/cert-gateway-"*
        bounded 60 codesign -d --extract-certificates="$LOGS/cert-gateway-" "$helper" > "$LOGS/certs-gateway.log" 2>&1
        [ -f "$LOGS/cert-gateway-0" ] && [ "$(sha1_upper "$LOGS/cert-gateway-0")" = "$pinned" ] \
            || die 'gateway helper not signed by the pinned certificate'
        [ "$(/usr/libexec/PlistBuddy -c 'Print :Label' "$plist")" = "$GATEWAY_ID" ] \
            && [ "$(/usr/libexec/PlistBuddy -c 'Print :BundleProgram' "$plist")" = "Contents/MacOS/$GATEWAY_EXE" ] \
            || die 'gateway launchd plist does not name the helper'
        gateway_signed=$(sha256 "$helper")
    fi
    local dylib="$APP/Contents/Frameworks/$PROVISION_DYLIB_NAME"
    bounded 60 codesign -dvv "$dylib" > "$LOGS/display-provision.log" 2>&1
    "${PIPELINE[@]}" check-signature --identifier "$PROVISION_ID" --display-text "$LOGS/display-provision.log"
    rm -f "$LOGS/cert-provision-"*
    bounded 60 codesign -d --extract-certificates="$LOGS/cert-provision-" "$dylib" > "$LOGS/certs-provision.log" 2>&1
    [ -f "$LOGS/cert-provision-0" ] && [ "$(sha1_upper "$LOGS/cert-provision-0")" = "$pinned" ] \
        || die 'provision dylib not signed by the pinned certificate'
    check_own_server_bundle
    local authority
    authority=$(grep -m1 '^Authority=' "$LOGS/display-host.log" | cut -d= -f2-)
    receipt --set authority="$authority" --set verified_leaf_sha1="$leaf" \
        --set signed_host_sha256="$(sha256 "$APP/Contents/MacOS/aegis-ne-host")" \
        --set signed_provider_sha256="$(sha256 "$EXT/Contents/MacOS/aegis-ne-provider")" \
        --set host_code_resources_sha256="$(sha256 "$APP/Contents/_CodeSignature/CodeResources")" \
        --set provider_code_resources_sha256="$(sha256 "$EXT/Contents/_CodeSignature/CodeResources")" \
        --set signed_gateway_sha256="$gateway_signed" \
        --set signed_provision_dylib_sha256="$(sha256 "$dylib")" \
        --set-json entitlement_diff_empty=true --stage verify --status ok
}

zip_path() {
    local version commit
    version=$(receipt_get bundle_version); [ -n "$version" ] || version=$VERSION
    commit=$(receipt_get commit); [ -n "$commit" ] || commit=$COMMIT
    printf '%s/Frivane-%s-%s.zip' "$RUN_DIR" "$version" "${commit:0:12}"
}

# The signed bytes must still be the ones verify inspected.
recheck_verified_bundle() {
    local gateway='' provision=''
    [ ! -e "$APP/Contents/MacOS/$GATEWAY_EXE" ] || gateway=$(sha256 "$APP/Contents/MacOS/$GATEWAY_EXE")
    [ "$gateway" = "$(receipt_get signed_gateway_sha256)" ] \
        || die "$CURRENT_STAGE refused: gateway helper differs from the one verify inspected"
    local dylib="$APP/Contents/Frameworks/$PROVISION_DYLIB_NAME"
    if [ -f "$dylib" ] && [ ! -L "$dylib" ]; then provision=$(sha256 "$dylib"); fi
    [ "$provision" = "$(receipt_get signed_provision_dylib_sha256)" ] \
        || die "$CURRENT_STAGE refused: provision dylib differs from the one verify inspected"
    local name key path got
    for name in own-server-x86_64.aegis:own_server_x86_64_sha256 \
        own-server-aarch64.aegis:own_server_aarch64_sha256 \
        own-server.pub:own_server_pub_sha256; do
        path="$APP/Contents/Resources/${name%%:*}"
        key=${name##*:}
        got=''
        if [ -f "$path" ] && [ ! -L "$path" ]; then got=$(sha256 "$path"); fi
        [ "$got" = "$(receipt_get "$key")" ] \
            || die "$CURRENT_STAGE refused: ${name%%:*} differs from the one assemble sealed"
    done
    [ "$(sha256 "$APP/Contents/MacOS/aegis-ne-host")" = "$(receipt_get signed_host_sha256)" ] \
        && [ "$(sha256 "$EXT/Contents/MacOS/aegis-ne-provider")" = "$(receipt_get signed_provider_sha256)" ] \
        && [ "$(sha256 "$APP/Contents/_CodeSignature/CodeResources")" = "$(receipt_get host_code_resources_sha256)" ] \
        && [ "$(sha256 "$EXT/Contents/_CodeSignature/CodeResources")" = "$(receipt_get provider_code_resources_sha256)" ] \
        || die "$CURRENT_STAGE refused: signed bundle differs from the one verify inspected"
}

stage_zip() {
    note 'zip: ditto archive of the verified app'
    require_stage verify
    local zip
    zip=$(zip_path)
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ (umask 022; $(quote ditto -c -k --sequesterRsrc --keepParent "$APP" "$zip"))"
        echo "+ $(quote "${PIPELINE[@]}" check-modes --zip "$zip")"
        return 0
    fi
    recheck_verified_bundle
    preserve_existing "$zip"
    in_bundle_umask ditto -c -k --sequesterRsrc --keepParent "$APP" "$zip"
    "${PIPELINE[@]}" check-modes --zip "$zip"
    refuse_host_paths "$zip"
    receipt --set zip="$zip" --set zip_sha256="$(sha256 "$zip")" --stage zip --status ok
    echo "zip: $zip"
    echo "zip sha256: $(sha256 "$zip")"
}

stage_notarize() {
    note 'notarize: notarytool submit --wait (uploads to Apple)'
    if [ "$(receipt_get own_server_packages)" = prepacked ]; then
        die 'refusing to notarize a bundle assembled from prepacked own-server packages'
    fi
    require_stage zip
    check_own_server_release
    local zip zip_sha submit attempt submit_json log_json
    zip=$(receipt_get zip); [ -n "$zip" ] || zip=$(zip_path)
    zip_sha=$(receipt_get zip_sha256)
    # Every attempt keeps its own files and its own receipt entry.
    attempt=1
    while [ -e "$LOGS/notary-submit-$attempt.json" ]; do attempt=$((attempt + 1)); done
    submit_json="$LOGS/notary-submit-$attempt.json"
    log_json="$LOGS/notary-log-$attempt.json"
    submit=(xcrun notarytool submit "$zip" --keychain-profile "$NOTARY_PROFILE" --wait --timeout 2h --output-format json)
    if [ "$DRY_RUN" = 1 ]; then
        echo "zip: $zip"
        echo "zip sha256: ${zip_sha:-<not yet produced>}"
        echo "attempt: $attempt"
        echo "+ $(quote "${submit[@]}") > $(quote "$submit_json")"
        echo "+ xcrun notarytool log <submission-id> --keychain-profile $(quote "$NOTARY_PROFILE") $(quote "$log_json")"
        echo "owner approval: rerun with --stages notarize --run-dir $(quote "$RUN_DIR") --approve-zip-sha256 ${zip_sha:-<sha256>}"
        receipt --stage notarize --status dry-run --detail "zip_sha256=${zip_sha:-none}"
        return 0
    fi
    [ "$(stage_status notarize)" != ok ] || die "run already notarized (submission $(receipt_get submission_id)); staple it instead"
    refuse_capture_window
    recheck_source
    binaries_admitted || die 'notarize refused: binaries were not built by the build stage of this run or admitted from its seal'
    [ "$(receipt_get source_dirty)" = False ] || die 'notarize refused: source tree was dirty at assembly'
    [ "$(receipt_get version_checks_default)" = True ] || die 'notarize refused: the version rule used a test ledger or installed-app override'
    [ -n "$APPROVED_ZIP_SHA" ] || die 'notarize requires --approve-zip-sha256 from the owner'
    [ "$(sha256 "$zip")" = "$zip_sha" ] || die 'ZIP changed since the zip stage'
    [ "$APPROVED_ZIP_SHA" = "$zip_sha" ] || die 'approved SHA-256 does not match the ZIP'
    bounded 7500 "${submit[@]}" > "$submit_json" || true
    local id status log_sha='' entry
    id=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1])).get("id",""))' "$submit_json" 2>/dev/null || true)
    status=$(python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1])).get("status",""))' "$submit_json" 2>/dev/null || true)
    if [ -n "$id" ]; then
        bounded 300 xcrun notarytool log "$id" --keychain-profile "$NOTARY_PROFILE" "$log_json" || true
        if [ -f "$log_json" ]; then log_sha=$(sha256 "$log_json"); fi
    fi
    entry=$(python3 -I -c 'import json,sys
a = sys.argv
print(json.dumps({"attempt": int(a[1]), "id": a[2], "status": a[3], "zip_sha256": a[4],
                  "submit_json": a[5], "submit_sha256": a[6],
                  "log_json": a[7] if a[8] else "", "log_sha256": a[8]}, sort_keys=True))' \
        "$attempt" "$id" "$status" "$zip_sha" "$submit_json" "$(sha256 "$submit_json")" "$log_json" "$log_sha")
    receipt --set submission_id="$id" --set notary_status="$status" --append-json notary_submissions="$entry"
    [ "$status" = Accepted ] || die "notarization status: ${status:-unknown} (submission ${id:-none}, attempt $attempt)"
    receipt --stage notarize --status ok --detail "submission $id Accepted (attempt $attempt)"
}

stage_staple() {
    note 'staple: stapler staple + validate, stapled ZIP'
    require_stage notarize
    local stapled
    stapled="${RUN_DIR}/$(basename "$(zip_path)" .zip)-stapled.zip"
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ (umask 022; $(quote xcrun stapler staple -v "$APP"))"
        echo "+ $(quote xcrun stapler validate -v "$APP")"
        echo "+ (umask 022; $(quote ditto -c -k --sequesterRsrc --keepParent "$APP" "$stapled"))"
        echo "+ $(quote "${PIPELINE[@]}" check-modes --zip "$stapled")"
        receipt --stage staple --status dry-run
        return 0
    fi
    refuse_capture_window
    [ "$(receipt_get notary_status)" = Accepted ] || die 'staple requires an Accepted notarization'
    recheck_verified_bundle
    if [ -e "$stapled" ]; then mv "$stapled" "$stapled.superseded-$(utc)"; fi
    in_bundle_umask bounded 300 xcrun stapler staple -v "$APP"
    bounded 300 xcrun stapler validate -v "$APP"
    in_bundle_umask ditto -c -k --sequesterRsrc --keepParent "$APP" "$stapled"
    "${PIPELINE[@]}" check-modes --zip "$stapled"
    refuse_host_paths "$stapled"
    receipt --set stapled_zip="$stapled" --set stapled_zip_sha256="$(sha256 "$stapled")" --stage staple --status ok
    echo "stapled zip: $stapled"
    echo "stapled zip sha256: $(sha256 "$stapled")"
}

stage_assess() {
    note 'assess: Gatekeeper'
    require_stage staple
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ $(quote spctl -a -vv -t exec "$APP")  # expect: accepted, source=Notarized Developer ID"
        receipt --stage assess --status dry-run
        return 0
    fi
    local out
    out=$(bounded 120 spctl -a -vv -t exec "$APP" 2>&1) || true
    printf '%s\n' "$out" | tee "$LOGS/spctl.log"
    receipt --set spctl_sha256="$(sha256 "$LOGS/spctl.log")"
    printf '%s\n' "$out" | grep -q '^source=Notarized Developer ID$' || die 'Gatekeeper did not report source=Notarized Developer ID'
    receipt --stage assess --status ok
}

seal_source_checks
note "run: ${RUN_ID:-none} commit ${COMMIT:0:12} dirty=$DIRTY dry_run=$DRY_RUN"
if selected assemble; then
    preflight_run
elif [ -n "$SEAL_OUTPUT" ]; then
    seal_begin
fi
for stage in $ALL_STAGES; do
    selected "$stage" || continue
    CURRENT_STAGE=$stage
    seal_recheck
    "stage_$stage"
    [ -z "$SEAL_OUTPUT" ] || seal_finish
    CURRENT_STAGE=''
done
if [ -f "$RECEIPT" ]; then echo "receipt: $RECEIPT"; fi
exit 0
