#!/usr/bin/env bash
# Mutation check for the ring core: apply one textual mutation at a time to a
# copy of src/ring_core.c, build the host tests (ASan + UBSan, test hooks) and
# require the suite to fail. Mutants m01-m15 are the driver review's set of
# 11 November 2026 (review-aegis-tun-driver-20261111.md, probe P3).
#
#   CC=clang tests/run-mutants.sh     # exit 0 only if every mutant is killed
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="${here}/../src"
cc="${CC:-cc}"
work="$(mktemp -d "${TMPDIR:-/tmp}/aegis-tun-mutants.XXXXXX")"
trap 'rm -rf "${work}"' EXIT

python3 -I - "${src}" "${here}" "${work}" "${cc}" <<'PY'
import os
import subprocess
import sys

src, tests, work, cc = sys.argv[1:5]
core = open(os.path.join(src, "ring_core.c")).read()

MUTANTS = [
    ("m01_head_align", "(head & 7u) != 0u || distance > ring->capacity",
     "distance > ring->capacity"),
    ("m02_used_cap", "(head & 7u) != 0u || distance > ring->capacity",
     "(head & 7u) != 0u"),
    ("m03_pad_ge_used", "value != ring->capacity - position || value >= used",
     "value != ring->capacity - position"),
    ("m04_rec_end", "record > used - skip || record > ring->capacity - position",
     "record > used - skip"),
    ("m05_rec_used", "record > used - skip || record > ring->capacity - position",
     "record > ring->capacity - position"),
    ("m06_len_mtu", "value < ATR_MIN_PACKET || value > ring->mtu",
     "value < ATR_MIN_PACKET || value > ATR_MAX_MTU"),
    ("m07_tail_align", "if ((tail & 7u) != 0u || used > ring->capacity) {",
     "if (used > ring->capacity) {"),
    ("m08_wrap_free",
     "if (free_bytes < remaining || free_bytes - remaining < record) {",
     "if (free_bytes < record) {"),
    ("m09_nul_pad", "if (get16(b, 144) != 0u || get16(b, 146) != 0u) {",
     "if (0) {"),
    ("m10_arm_recheck",
     "    if (head != ring->send_tail) {\n"
     "        shared_release(ring, ATR_OFF_SEND_WAITING, 0u);\n"
     "        return 1;\n"
     "    }\n"
     "    return 0;",
     "    (void)head;\n    return 0;"),
    ("m11_recv_fence",
     "    atr_full_fence();\n"
     "    return shared_acquire(ring, ATR_OFF_RECV_WAITING) != 0u;",
     "    return shared_acquire(ring, ATR_OFF_RECV_WAITING) != 0u;"),
    ("m12_send_fence",
     "    shared_release(ring, ATR_OFF_SEND_WAITING, 1u);\n    atr_full_fence();",
     "    shared_release(ring, ATR_OFF_SEND_WAITING, 1u);"),
    ("m13_zero_tail", "    if (record > ATR_RECORD_HEADER + length) {",
     "    if (0) {"),
    ("m14_cancel_zero",
     "        memset(slot, 0, record);\n        return ATR_REJECTED;",
     "        return ATR_REJECTED;"),
    ("m15_double_fetch",
     "    record = record_bytes(value);\n    if (record > used - skip",
     "    value = shared_load(ring, send_data(ring, position) + 4u);\n"
     "    if (value > ring->mtu) value = ring->mtu;\n"
     "    record = record_bytes(value);\n"
     "    if (record > used - skip"),
]

survivors = []
for name, old, new in MUTANTS:
    count = core.count(old)
    if count != 1:
        print(f"{name} PATTERN-MISSING ({count} matches)")
        survivors.append(name)
        continue
    d = os.path.join(work, name)
    os.makedirs(d)
    path = os.path.join(d, "ring_core.c")
    open(path, "w").write(core.replace(old, new))
    exe = os.path.join(d, "t")
    build = subprocess.run(
        [cc, "-std=c11", "-O1", "-g", "-fsanitize=address,undefined",
         "-fno-sanitize-recover=all", "-pthread", "-DATR_TEST_HOOKS",
         "-DRACE_PACKETS=4000u", "-DRACE_WAIT_MS=300L", f"-I{src}",
         "-o", exe, path, os.path.join(tests, "ring_core_test.c")],
        capture_output=True, text=True)
    if build.returncode != 0:
        print(f"{name} BUILD-FAIL")
        survivors.append(name)
        continue
    run = subprocess.run([exe], capture_output=True, text=True, timeout=1200)
    fails = sum(1 for line in run.stderr.splitlines() if line.startswith("FAIL"))
    if run.returncode == 0:
        print(f"{name} SURVIVED")
        survivors.append(name)
    else:
        print(f"{name} KILLED ({fails} FAIL lines)")
print(f"{len(MUTANTS) - len(survivors)}/{len(MUTANTS)} killed")
sys.exit(1 if survivors else 0)
PY
