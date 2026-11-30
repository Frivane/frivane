# shellcheck shell=bash
# shellcheck disable=SC2034
# Sourced by build-sign-notarize.sh. The compile host seals its outputs
# (`--stages build --seal-output DIR`); the Mac that holds the package key
# assembles from that seal (`--sealed-build DIR --approve-build-seal-sha256 HEX`).
# The key stays on that Mac and only package_sign.py of this commit reads it.
# build_seal.py holds the checks; sealed-provision-cli.sh confines the
# transferred aegis-provision, which verifies packages and runs the release gate.
SEAL_TOOL=(python3 -I -B "$PACKAGING/build_seal.py")
SEAL_OUTPUT='' SEALED_BUILD='' APPROVED_SEAL_SHA='' SEAL_JSON=''
SEAL_X86='' SEAL_ARM=''
SEALED_CLI="$PACKAGING/sealed-provision-cli.sh"
SEAL_PACKER=(python3 -I -B "$PACKAGING/package_sign.py" pack --root "$ROOT")

seal_option_checks() {
    if [ -n "$SEAL_OUTPUT" ]; then
        case "$SEAL_OUTPUT" in /*) ;; *) die 'absolute --seal-output required' ;; esac
        [ "$STAGES" = build ] || die '--seal-output runs the build stage alone'
        [ ! -e "$SEAL_OUTPUT" ] && [ ! -L "$SEAL_OUTPUT" ] || die '--seal-output already exists; seals are never overwritten'
        [ -z "$PACK_KEY$PACK_PUB$OWN_SERVER_BUILD_NUMBER$OWN_X86$OWN_ARM$OWN_PUB$VERSION$RUN_DIR" ] \
            || die '--seal-output takes no package key, package, version or run'
        [ -n "$SERVER_X86" ] && [ -n "$SERVER_ARM" ] \
            || die '--seal-output requires --server-x86_64 and --server-aarch64'
        SEAL_X86=$SERVER_X86 SEAL_ARM=$SERVER_ARM SERVER_X86='' SERVER_ARM=''
    fi
    [ -n "$SEALED_BUILD$APPROVED_SEAL_SHA" ] || return 0
    [ -z "$SEAL_OUTPUT" ] || die '--seal-output and --sealed-build are mutually exclusive'
    case "$SEALED_BUILD" in /*) ;; *) die 'absolute --sealed-build required' ;; esac
    selected assemble && ! selected build || die '--sealed-build replaces the build stage of assemble'
    [ -n "$APPROVED_SEAL_SHA" ] || die '--sealed-build requires --approve-build-seal-sha256'
    [ -z "$HOST_BIN$PROVIDER_BIN$PROVISION_DYLIB$PROVISION_CLI$SERVER_X86$SERVER_ARM$OWN_X86$OWN_ARM$OWN_PUB" ] \
        || die '--sealed-build supplies every binary; no other binary or package is accepted'
    [ -n "$PACK_KEY" ] && [ -n "$PACK_PUB" ] || die '--sealed-build requires --pack-key and --pack-pub'
    seal_paths "$SEALED_BUILD"
}

seal_paths() {
    HOST_BIN="$1/aegis-ne-host" PROVIDER_BIN="$1/aegis-ne-provider"
    PROVISION_DYLIB="$1/$PROVISION_DYLIB_NAME" PROVISION_CLI="$1/aegis-provision"
    SERVER_X86="$1/aegis-server-x86_64" SERVER_ARM="$1/aegis-server-aarch64"
}

seal_get() { printf '%s' "$SEAL_JSON" | "${SEAL_TOOL[@]}" get --key "$1"; }

# Before any stage: both halves work only from clean committed source, and the
# transferred seal is refused before a version is reserved.
seal_source_checks() {
    [ -n "$SEAL_OUTPUT$SEALED_BUILD" ] || return 0
    [ "$DIRTY" = false ] || die 'a sealed build requires clean committed source'
    if [ -n "$SEAL_OUTPUT" ]; then
        outside_git '--seal-output' "$SEAL_OUTPUT"
        return 0
    fi
    outside_git '--sealed-build' "$SEALED_BUILD"
    SEAL_JSON=$("${SEAL_TOOL[@]}" check --dir "$SEALED_BUILD" --approve "$APPROVED_SEAL_SHA" \
        --commit "$COMMIT" --root "$ROOT") || die 'sealed build refused'
    BUILD_FEATURES=$(seal_get build_features)
    NATIVE_VP8_PROOF=$(seal_get native_vp8); NATIVE_VP8_PROOF=${NATIVE_VP8_PROOF:-null}
    BINARIES_SOURCE=sealed-build
    local has_gateway=0
    [ -z "$(seal_get "files/$GATEWAY_EXE")" ] || has_gateway=1
    [ "$has_gateway" = "$GATEWAY" ] || die '--gateway-helper does not match the sealed build'
    [ "$GATEWAY" = 0 ] || GATEWAY_BIN="$SEALED_BUILD/$GATEWAY_EXE"
}

seal_begin() {
    RUN_ID="build-$(utc)-${COMMIT:0:12}"
    RUN_DIR=$SEAL_OUTPUT LOGS="$SEAL_OUTPUT/logs" RECEIPT="$SEAL_OUTPUT/build-receipt.json"
    local elf
    for elf in "$SEAL_X86" "$SEAL_ARM"; do
        absolute_regular 'server ELF' "$elf"
        [ "$DRY_RUN" = 1 ] || "${PIPELINE[@]}" check-glibc --binary "$elf" --ceiling 2.35 >/dev/null \
            || die "server exceeds GLIBC 2.35: $elf"
        [ "$DRY_RUN" = 1 ] || refuse_host_paths "$elf"
    done
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ seal to $(quote "$SEAL_OUTPUT/sealed")"
        return 0
    fi
    mkdir "$SEAL_OUTPUT" "$LOGS"
    "${PIPELINE[@]}" receipt --receipt "$RECEIPT" --create --set run_id="$RUN_ID" \
        --set commit="$COMMIT" --set-json source_dirty="$DIRTY" --set build_features="$BUILD_FEATURES"
}

seal_finish() {
    [ "$DRY_RUN" = 0 ] || return 0
    [ "$(git -C "$PKG" rev-parse HEAD)" = "$COMMIT" ] && [ "$(tree_dirty)" = false ] \
        || die 'HEAD or the tree changed during the build'
    local cmd=("${SEAL_TOOL[@]}" seal --out "$SEAL_OUTPUT/sealed" --root "$ROOT" --commit "$COMMIT"
        --native-vp8 "$NATIVE_VP8_PROOF" --fact build_features="$BUILD_FEATURES"
        --fact build_host="$(short_host)" --fact target="$TARGET" --fact toolchain="$TOOLCHAIN"
        --fact rustc="$(rustup run "$TOOLCHAIN" rustc --version)"
        --fact build_log_sha256="$(sha256 "$LOGS/build.log")"
        --fact build_provision_log_sha256="$(sha256 "$LOGS/build-provision.log")"
        --file aegis-ne-host="$HOST_BIN" --file aegis-ne-provider="$PROVIDER_BIN"
        --file "$PROVISION_DYLIB_NAME=$PROVISION_DYLIB" --file aegis-provision="$PROVISION_CLI"
        --file aegis-server-x86_64="$SEAL_X86" --file aegis-server-aarch64="$SEAL_ARM")
    [ "$GATEWAY" = 0 ] || cmd+=(--file "$GATEWAY_EXE=$GATEWAY_BIN")
    # Mac-only release: servers already signed at an earlier commit (build_seal.py
    # refuses unless only MAC_ONLY paths changed since then).
    [ -z "${AEGIS_SEAL_SERVER_COMMIT:-}" ] || cmd+=(--server-commit "$AEGIS_SEAL_SERVER_COMMIT")
    local seal
    seal=$("${cmd[@]}") || die 'build seal refused'
    receipt --set build_seal_sha256="$seal"
    echo "sealed build: $SEAL_OUTPUT/sealed"
    echo "build seal sha256: $seal"
}

# First act of assemble: verified bytes are copied into the run, and only the
# copies are packed, assembled and executed.
seal_open() {
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ open sealed build $(quote "$SEALED_BUILD") ($APPROVED_SEAL_SHA) into $(quote "$RUN_DIR/sealed-build")"
        PROVISION_CLI=$SEALED_CLI
        return 0
    fi
    SEAL_JSON=$("${SEAL_TOOL[@]}" open --dir "$SEALED_BUILD" --approve "$APPROVED_SEAL_SHA" \
        --commit "$COMMIT" --root "$ROOT" --out "$RUN_DIR/sealed-build") || die 'sealed build refused'
    seal_paths "$RUN_DIR/sealed-build"
    seal_confine
    [ "$GATEWAY" = 0 ] || GATEWAY_BIN="$RUN_DIR/sealed-build/$GATEWAY_EXE"
    receipt --set build_seal_sha256="$APPROVED_SEAL_SHA" --set build_host="$(seal_get build_host)" \
        --set build_log_sha256="$(seal_get build_log_sha256)" \
        --set build_provision_log_sha256="$(seal_get build_provision_log_sha256)" \
        --set build_rustc="$(seal_get rustc)" --set binaries_source=sealed-build \
        --set provision_cli_sha256="$(seal_get files/aegis-provision/sha256)" \
        --set own_server_build_number="$OWN_SERVER_BUILD_NUMBER" \
        --set server_x86_64_sha256="$(seal_get files/aegis-server-x86_64/sha256)" \
        --set server_aarch64_sha256="$(seal_get files/aegis-server-aarch64/sha256)" \
        --stage build --status ok --detail "sealed build $APPROVED_SEAL_SHA"
}

seal_confine() { export AEGIS_SEALED_RUN_DIR="$RUN_DIR"; PROVISION_CLI=$SEALED_CLI; }

# Every later stage of a sealed run uses the sealed aegis-provision copy of
# that run, confined, and that copy is checked again first.
seal_recheck() {
    [ "$(receipt_get binaries_source)" = sealed-build ] || return 0
    [ -z "$PROVISION_CLI" ] || [ "$PROVISION_CLI" = "$SEALED_CLI" ] \
        || die "$CURRENT_STAGE refused: a sealed run uses its own sealed aegis-provision"
    "${SEAL_TOOL[@]}" copied --dir "$RUN_DIR/sealed-build" --approve "$(receipt_get build_seal_sha256)" \
        --commit "$(receipt_get commit)" --root "$ROOT" || die "$CURRENT_STAGE refused: sealed build copy changed"
    seal_confine
}

# The unsigned bundle must be the sealed bytes: after assembly, and again as
# the last step before codesign, after every call of the transferred program.
# A repeated sign starts from the sealed bytes, not from a half-signed bundle.
seal_check_bundle() {
    [ "$(receipt_get binaries_source)" = sealed-build ] || return 0
    local cmd=("${SEAL_TOOL[@]}" bundle --dir "$RUN_DIR/sealed-build" --app "$APP" --root "$ROOT"
        --approve "$(receipt_get build_seal_sha256)" --commit "$(receipt_get commit)"
        --number "$(receipt_get own_server_build_number)")
    [ "$CURRENT_STAGE" != sign ] || [ -z "$(stage_status sign)" ] || cmd+=(--restore)
    if [ "$DRY_RUN" = 1 ]; then
        echo "+ $(quote "${cmd[@]}")"
        return 0
    fi
    "${cmd[@]}" || die "$CURRENT_STAGE refused: bundle differs from the sealed build"
}

binaries_admitted() {
    case "$(receipt_get binaries_source)" in
        build-stage) return 0 ;;
        sealed-build) [ -n "$(receipt_get build_seal_sha256)" ] && [ "$(stage_status build)" = ok ] ;;
        *) return 1 ;;
    esac
}
