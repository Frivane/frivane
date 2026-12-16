#!/usr/bin/env bash
# Build and run the aegis-tun ring core host tests.
#
# The kernel driver compiles src/ring_core.c unchanged. Here the same file is
# built with a host compiler five ways; no WDK is needed:
#   sanitized    test hooks, AddressSanitizer + UBSan
#   optimized    test hooks, -O2
#   threads      test hooks, ThreadSanitizer (two-thread race tests)
#   shipped      no test hooks, -O2: the configuration the driver ships
#   kernel-form  no test hooks, -O2, AEGIS_TUN_KERNEL types and the real
#                src/atr_platform_km.c (KeMemoryBarrier from tests/km-shim):
#                the kernel's own memory-order primitives under the races
#
#   CC=clang tests/run-host-tests.sh
#   CC=gcc   tests/run-host-tests.sh
#   AEGIS_TUN_RACE_PACKETS=200000 CC=gcc tests/run-host-tests.sh
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="${here}/../src"
cc="${CC:-cc}"
race_packets="${AEGIS_TUN_RACE_PACKETS:-20000}"
out="$(mktemp -d "${TMPDIR:-/tmp}/aegis-tun-host-tests.XXXXXX")"
trap 'rm -rf "${out}"' EXIT

warnings=(-std=c11 -Wall -Wextra -Wpedantic -Werror -Wshadow -Wconversion
  -Wsign-conversion -Wcast-qual -Wstrict-prototypes -Wmissing-prototypes
  -Wvla -Wundef)

run() {
  local name="$1"
  echo "== ${name} (${cc})"
  "${out}/${name}"
}

build_and_run() {
  local name="$1"
  shift
  "${cc}" "${warnings[@]}" "$@" -DATR_TEST_HOOKS -pthread \
    -o "${out}/${name}" "${src}/ring_core.c" "${here}/ring_core_test.c"
  run "${name}"
}

"${cc}" --version | head -n 1
build_and_run sanitized -O1 -g -fno-omit-frame-pointer \
  -fsanitize=address,undefined -fno-sanitize-recover=all
build_and_run optimized -O2
# The two-thread lost-wakeup and ordering tests, checked for data races.
# gcc does not model atomic_thread_fence under TSan and warns (-Wtsan);
# TSan may then miss fence-ordered races, so clang's run is the stricter one.
tsan=(-fsanitize=thread)
if "${cc}" -Werror -Wno-tsan -E -x c /dev/null >/dev/null 2>&1; then
  tsan+=(-Wno-tsan)
fi
build_and_run threads -O1 -g "${tsan[@]}"

# Both data paths can publish a fault while the worker reads private flags.
"${cc}" "${warnings[@]}" -O1 -g "${tsan[@]}" -pthread -I"${src}" \
  -o "${out}/lifecycle" "${src}/ring_core.c" "${here}/ring_lifecycle_test.c"
run lifecycle

# What the driver ships: no hooks. Every test that does not need a hook runs.
"${cc}" "${warnings[@]}" -O2 -pthread "-DRACE_PACKETS=${race_packets}u" \
  -o "${out}/shipped" "${src}/ring_core.c" "${here}/ring_core_test.c"
run shipped

# The kernel's types and its memory-order file, executed. MSVC's __intN
# types map to the host's fixed-width types for this build only.
"${cc}" "${warnings[@]}" -O2 -pthread "-DRACE_PACKETS=${race_packets}u" \
  -DAEGIS_TUN_KERNEL -D__int8=char -D__int16=short -D__int32=int \
  "-D__int64=long long" -I"${here}/km-shim" \
  -o "${out}/kernel-form" "${src}/ring_core.c" "${src}/atr_platform_km.c" \
  "${here}/ring_core_test.c"
run kernel-form
