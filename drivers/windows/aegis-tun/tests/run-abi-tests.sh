#!/usr/bin/env bash
# Run only on a build/test host: compiles C and Rust from this same tree.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="$(mktemp -d "${TMPDIR:-/tmp}/aegis-tun-abi.XXXXXX")"
trap 'rm -rf "${out}"' EXIT
rustc="${RUSTC:-$HOME/.cargo/bin/rustc}"
"${CC:-cc}" -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined \
  -fno-sanitize-recover=all -I"${here}/../src" "${here}/../src/ring_core.c" \
  "${here}/abi_fixture.c" -o "${out}/fixture"
"${rustc}" --edition=2021 "${here}/abi_check.rs" -o "${out}/check"
"${out}/check" request "${out}/request"
"${out}/fixture" "${out}/response" "${out}/request" > "${out}/layout"
"${out}/check" check "${out}/response" "${out}/layout"
