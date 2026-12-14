#!/usr/bin/env bash
# Тесты Chrome ClientHello и доли ML-KEM-768 в поставляемом rtc-dtls.
# Остальной набор rtc-dtls в CI не запускается (ci-test-suite-exceptions.json).
# Cargo не тестирует path-зависимость с dev-dependencies вне workspace, а
# своего Cargo.lock у rtc-dtls нет. Копия крейта собирается отдельно: таблица
# dev-dependencies снимается только в копии (тесты библиотеки её не используют),
# lock берётся из корневого Cargo.lock, разрешение идёт без сети, и каждый пакет,
# который использует сборка теста, должен совпасть с корневым lock по имени,
# версии, источнику и контрольной сумме.
set -euo pipefail
umask 022

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/aegis-rtc-dtls.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

# Same layout as the repository: the fixture test includes
# ../../../../aegis-webrtc/fixtures/chrome-157-dtls-clienthello.bin.
crate="$work/third_party/rtc-dtls"
mkdir -p "$work/third_party" "$work/aegis-webrtc/fixtures"
cp -R "$root/third_party/rtc-dtls" "$crate"
cp "$root/aegis-webrtc/fixtures/chrome-157-dtls-clienthello.bin" "$work/aegis-webrtc/fixtures/"
cp "$root/rust-toolchain.toml" "$crate/rust-toolchain.toml"
cp "$root/Cargo.lock" "$crate/Cargo.lock"
python3 -I - "$crate/Cargo.toml" <<'PY'
import pathlib, re, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
stripped, count = re.subn(r'(?ms)^\[dev-dependencies\]\n.*?(?=^\[|\Z)', '', text)
if count != 1:
    raise SystemExit('rtc-dtls manifest: expected one [dev-dependencies] table')
path.write_text(stripped)
PY

# The step may run before any workspace build: fetch what the root lock pins
# (checksums checked), so the copy resolves offline from the same registry.
cargo fetch --locked --manifest-path "$root/Cargo.toml"
manifest="$crate/Cargo.toml"
selector=flight::chrome_client_hello::test::
listed="$(cargo test --offline --manifest-path "$manifest" --lib "$selector" -- --list)"
# Cargo may also record unused optional entries in the copy's lock (untrusted
# 0.7.1 behind aws-lc-rs default features); they are reported, never built.
cargo tree --offline --locked --manifest-path "$manifest" --target all \
  -e normal,build --prefix none -f '{p}' > "$work/tree.txt"
python3 -I - "$root/Cargo.lock" "$crate/Cargo.lock" "$work/tree.txt" <<'PY'
import re, sys, tomllib
def packages(path):
    rows = tomllib.load(open(path, 'rb'))['package']
    return {(r['name'], r['version']): (r.get('source'), r.get('checksum')) for r in rows}
root, local = packages(sys.argv[1]), packages(sys.argv[2])
used = set()
for line in open(sys.argv[3]):
    match = re.match(r'^(\S+) v(\S+)', line)
    if match:
        used.add(match.groups())
if ('rtc-dtls', '0.21.0') not in used:
    raise SystemExit('rtc-dtls is missing from its own dependency tree')
used.discard(('rtc-dtls', '0.21.0'))
foreign = sorted(key for key in used if key not in local or local[key] != root.get(key))
if foreign or len(used) < 20:
    raise SystemExit('rtc-dtls test build leaves the root Cargo.lock: %r' % foreign[:10])
unused = sorted(key for key in local
                if key not in used and key not in root and key[0] != 'rtc-dtls')
print('rtc-dtls test build: %d packages, all pinned by the root Cargo.lock; '
      'unused lock-only entries: %r' % (len(used), unused))
PY
printf '%s\n' "$listed"
for name in \
  chrome_157_client_hello_matches_the_captured_fixture \
  hello_verify_request_resend_keeps_key_shares \
  hybrid_share_is_accepted_by_aws_lc_encapsulation \
  key_shares_are_fresh_per_handshake \
  mlkem768_key_passes_the_fips203_modulus_check; do
  grep -Fqx "$selector$name: test" <<< "$listed"
done
test "$(grep -c ': test$' <<< "$listed")" -eq 5
# --include-ignored: a test marked #[ignore] still runs; the summary must show all five passed.
result=$(cargo test --offline --locked --manifest-path "$manifest" --lib "$selector" \
  -- --include-ignored --test-threads=1)
printf '%s\n' "$result"
grep -Eq '^test result: ok\. 5 passed; 0 failed; 0 ignored;' <<< "$result"
