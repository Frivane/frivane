#!/usr/bin/env bash
# The portable release DEB links Ubuntu 22.04 glibc and keeps the ABI gate
# at 2.35. The unittest covers the signed-index helpers and the driver, and
# the ELF import gate (no GLIBC_PRIVATE, libm only through libm.so.6).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT}"
python3 -m unittest scripts/tests/test_portable_glibc_sysroot.py scripts/tests/test_linux_elf_imports.py
python3 -I -B scripts/tests/test_portable_cross_arm64.py
