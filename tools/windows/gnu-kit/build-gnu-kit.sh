#!/bin/bash
# Release build of the Windows x64 client, control tool and tray app from
# committed source: Rust x86_64-pc-windows-gnu, cross-linked by zig on a
# macOS build host (the same toolchain as the tested stand kits).
#
#   ZIG=/path/to/zig build-gnu-kit.sh --output DIR [--wintun DIR | --driver DIR] [--desktop DIR]
#
# Without --desktop it writes the three release executables and SHA256SUMS.
# With --desktop and one adapter it also assembles the desktop kit through
# `aegis-winctl package build-desktop`: --wintun takes the `wintun` folder of
# the unpacked wintun-0.14.1.zip (the default kit, schema 21), --driver the
# test-signed aegis-tun packages (the test-mode opt-in kit, schema 22). The
# driver, Wintun and the own-server bundles are external inputs.
set -euo pipefail
umask 022
out="" driver="" desktop="" wintun=""
while [ $# -gt 0 ]; do
  case "$1" in
    --output) out=$2; shift 2 ;;
    --driver) driver=$2; shift 2 ;;
    --wintun) wintun=$2; shift 2 ;;
    --desktop) desktop=$2; shift 2 ;;
    *) echo "build-gnu-kit: unknown argument $1" >&2; exit 64 ;;
  esac
done
[ -n "$out" ] || { echo "build-gnu-kit: --output is required" >&2; exit 64; }
[ ! -e "$out" ] || { echo "build-gnu-kit: $out already exists" >&2; exit 73; }
if [ -n "$driver" ] && [ -n "$wintun" ]; then
  echo "build-gnu-kit: one adapter per kit: --wintun or --driver" >&2; exit 64
fi
if [ -n "$driver$wintun$desktop" ] && { [ -z "$driver$wintun" ] || [ -z "$desktop" ]; }; then
  echo "build-gnu-kit: --desktop goes with exactly one of --wintun and --driver" >&2; exit 64
fi
[ "$(uname -s)" = Darwin ] || { echo "build-gnu-kit: macOS build host only" >&2; exit 69; }
: "${ZIG:?set ZIG to the zig executable}"
"$ZIG" version
root=$(git rev-parse --show-toplevel)
cd "$root"
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "build-gnu-kit: tracked files differ from the commit" >&2; exit 65; }
commit=$(git rev-parse HEAD)
target=x86_64-pc-windows-gnu
: "${CARGO_TARGET_DIR:=$root/target}"
export CARGO_TARGET_DIR CARGO_INCREMENTAL=0
tools="$CARGO_TARGET_DIR/windows-gnu-tools"
mkdir -p "$tools"
zigroot=$(cd "$(dirname "$ZIG")" && pwd)
export ZIG_GLOBAL_CACHE_DIR="$CARGO_TARGET_DIR/zig-cache" ZIG_LOCAL_CACHE_DIR="$CARGO_TARGET_DIR/zig-local"

# rustc passes GNU-ld style arguments; zig's lld front end needs a few renamed.
cat > "$tools/zig-cc" <<CC
#!/bin/bash
set -eu
args=()
for arg in "\$@"; do
  case "\$arg" in
    --target=x86_64-pc-windows-gnu) ;;
    -Wl,-Bstatic|-Wl,-Bdynamic) ;;
    -lmsvcrt) args+=("-lmsvcrt-os");;
    -l:libpthread.a) args+=("-lpthread");;
    -Wl,*.def) args+=("\${arg#-Wl,}");;
    *) args+=("\$arg");;
  esac
done
exec "$ZIG" cc -target x86_64-windows-gnu "\${args[@]}"
CC
cat > "$tools/zig-cxx" <<CC
#!/bin/bash
set -eu
args=()
for arg in "\$@"; do
  case "\$arg" in --target=x86_64-pc-windows-gnu) ;; *) args+=("\$arg");; esac
done
exec "$ZIG" c++ -target x86_64-windows-gnu "\${args[@]}"
CC
for tool in ar ranlib; do
  printf '#!/bin/bash\nexec "%s" %s "$@"\n' "$ZIG" "$tool" > "$tools/zig-$tool"
done
printf '#!/bin/bash\nexec "%s" dlltool "$@"\n' "$ZIG" > "$tools/x86_64-w64-mingw32-dlltool"
chmod 755 "$tools"/zig-* "$tools/x86_64-w64-mingw32-dlltool"
cat > "$tools/windows.cmake" <<CMAKE
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR AMD64)
set(CMAKE_C_COMPILER "$tools/zig-cc")
set(CMAKE_CXX_COMPILER "$tools/zig-cxx")
set(CMAKE_AR "$tools/zig-ar")
set(CMAKE_RANLIB "$tools/zig-ranlib")
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
CMAKE
export PATH="$tools:$PATH"
export CC_x86_64_pc_windows_gnu="$tools/zig-cc" CXX_x86_64_pc_windows_gnu="$tools/zig-cxx"
export AR_x86_64_pc_windows_gnu="$tools/zig-ar"
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER="$tools/zig-cc"
export CMAKE_TOOLCHAIN_FILE_x86_64_pc_windows_gnu="$tools/windows.cmake"
# aws-lc-sys refuses AWS_LC_SYS_NO_ASM in optimized builds; use its prebuilt NASM objects.
export AWS_LC_SYS_PREBUILT_NASM=1
libclang=""
for d in /Library/Developer/CommandLineTools/usr/lib \
         /Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib \
         /opt/homebrew/opt/llvm/lib; do
  [ -e "$d/libclang.dylib" ] && { libclang=$d; break; }
done
[ -n "$libclang" ] || { echo "build-gnu-kit: libclang.dylib not found" >&2; exit 69; }
export LIBCLANG_PATH=$libclang
zinc="$zigroot/lib/libc/include"
[ -d "$zinc/any-windows-any" ] || zinc="$(dirname "$zigroot")/lib/libc/include"
[ -d "$zinc/any-windows-any" ] || { echo "build-gnu-kit: zig mingw headers not found" >&2; exit 69; }
export BINDGEN_EXTRA_CLANG_ARGS_x86_64_pc_windows_gnu="--target=x86_64-w64-windows-gnu -isystem $zinc/x86_64-windows-gnu -isystem $zinc/generic-mingw -isystem $zinc/any-windows-any"

features=aegis-client/chrome-like-tls,aegis-client/chrome-like-quic,aegis-client/webrtc-carrier
# Build identity from the commit, not the wall clock, so a rebuild matches.
export AEGIS_BUILD_GIT_SHA=$commit
AEGIS_BUILD_TIMESTAMP=$(TZ=UTC git show -s --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd HEAD)
export AEGIS_BUILD_TIMESTAMP SOURCE_DATE_EPOCH=$(git show -s --format=%ct HEAD)
export AEGIS_CARGO_LOCK_SHA256=$(shasum -a 256 Cargo.lock | cut -d' ' -f1)
export AEGIS_BUILD_FEATURES=chrome-like-tls,chrome-like-quic,webrtc-carrier
cargo build --locked --release -p aegis-client --bin aegis-client --target $target --features $features
unset AEGIS_BUILD_FEATURES AEGIS_BUILD_GIT_SHA
cargo build --locked --release -p aegis-winctl --bin aegis-winctl --bin aegis-tray --target $target
rel="$CARGO_TARGET_DIR/$target/release"
for exe in aegis-client aegis-winctl aegis-tray; do
  # An optimized build has no overflow-check panic strings.
  if LC_ALL=C grep -q -a 'attempt to add with overflow' "$rel/$exe.exe"; then
    echo "build-gnu-kit: $exe.exe carries overflow checks: not a release build" >&2; exit 78
  fi
done

mkdir -p "$out"
if [ -n "$desktop" ]; then
  if [ -n "$wintun" ]; then adapter=(--wintun "$wintun"); else adapter=(--driver "$driver"); fi
  cargo build --locked --release -p aegis-winctl --bin aegis-winctl
  stage="$CARGO_TARGET_DIR/windows-gnu-desktop"
  rm -rf "${stage:?}"; mkdir -p "$stage"
  cp "$desktop"/own-server-x86_64.aegis "$desktop"/own-server-aarch64.aegis "$desktop"/own-server.pub "$stage/"
  cp "$rel/aegis-tray.exe" "$stage/"
  "$CARGO_TARGET_DIR/release/aegis-winctl" package build-desktop --client "$rel/aegis-client.exe" \
    --winctl "$rel/aegis-winctl.exe" --desktop "$stage" "${adapter[@]}" --gnu-runtime \
    --output "$out/kit" --source-commit "$commit"
fi
cp "$rel/aegis-client.exe" "$rel/aegis-winctl.exe" "$rel/aegis-tray.exe" "$out/"
printf '%s\n' "source_commit $commit" "target $target" "zig $("$ZIG" version)" \
  "rustc $(rustc --version)" "build_timestamp $AEGIS_BUILD_TIMESTAMP" > "$out/BUILD-INFO.txt"
(cd "$out" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs shasum -a 256 > SHA256SUMS)
cat "$out/SHA256SUMS"
