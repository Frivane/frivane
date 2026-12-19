#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aegis-opsec-gate.XXXXXX")"
trap 'rm -rf "${TMP_DIR}"' EXIT

printf 'ordinary release artifact\n' >"${TMP_DIR}/clean.bin"
printf 'artifact contains forbidden-region-word\n' >"${TMP_DIR}/dirty.bin"

if bash "${ROOT}/scripts/release-opsec-gate.sh" \
  --input "${TMP_DIR}/clean.bin" \
  --pattern forbidden-region-word \
  --output-json "${TMP_DIR}/missing-architecture.json"; then
  echo "expected a missing architecture to fail the opsec gate" >&2
  exit 1
fi

bash "${ROOT}/scripts/release-opsec-gate.sh" \
  --input "${TMP_DIR}/clean.bin" \
  --architecture x86_64 \
  --pattern forbidden-region-word \
  --output-json "${TMP_DIR}/clean.json"

if bash "${ROOT}/scripts/release-opsec-gate.sh" \
  --input "${TMP_DIR}/clean.bin" \
  --architecture powerpc \
  --pattern forbidden-region-word \
  --output-json "${TMP_DIR}/unknown-architecture.json"; then
  echo "expected an unknown architecture to fail the opsec gate" >&2
  exit 1
fi

if bash "${ROOT}/scripts/release-opsec-gate.sh" \
  --input "${TMP_DIR}/dirty.bin" \
  --architecture x86_64 \
  --pattern forbidden-region-word \
  --output-json "${TMP_DIR}/dirty.json"; then
  echo "expected dirty artifact to fail opsec gate" >&2
  exit 1
fi

grep -q '"event": "release_opsec_gate"' "${TMP_DIR}/clean.json"
grep -q '"status": "PASS"' "${TMP_DIR}/clean.json"
grep -Fq '"hits": [' "${TMP_DIR}/clean.json"
grep -q '"status": "FAIL"' "${TMP_DIR}/dirty.json"
grep -q '"pattern": "forbidden-region-word"' "${TMP_DIR}/dirty.json"

# Exercise the actual compressed public-artifact path; scanning only raw gzip
# bytes must not count as inspecting the embedded executable/configuration.
python3 - "${TMP_DIR}" <<'PY'
import gzip, io, tarfile, sys
from pathlib import Path
root=Path(sys.argv[1])
for name, member, body in [('clean','bin/client',b'ordinary release artifact\n'),
                           ('dirty','bin/client',b'forbidden-region-word\n'),
                           ('unsafe','../outside',b'ordinary release artifact\n')]:
    with tarfile.open(root/(name+'.tar.gz'),'w:gz') as archive:
        entry=tarfile.TarInfo(member); entry.size=len(body); archive.addfile(entry,io.BytesIO(body))
assert b'forbidden-region-word' not in (root/'dirty.tar.gz').read_bytes(), 'fixture must hide the marker under compression'
(root/'broken.tar.gz').write_bytes(b'not gzip')
(root/'empty').mkdir()
(root/'linked').symlink_to(root/'clean.bin')
# Reserved documentation literals are not fleet disclosures.
(root/'documentation.bin').write_text('192.0.2.1 198.51.100.42 203.0.113.7\n')
PY
bash "${ROOT}/scripts/release-opsec-gate.sh" --input "${TMP_DIR}/clean.tar.gz" --architecture x86_64 --pattern forbidden-region-word --output-json "${TMP_DIR}/archive-clean.json"
bash "${ROOT}/scripts/release-opsec-gate.sh" --input "${TMP_DIR}/documentation.bin" --architecture x86_64 --pattern forbidden-region-word --output-json "${TMP_DIR}/documentation.json"
for input in dirty.tar.gz unsafe.tar.gz broken.tar.gz empty linked; do
  if bash "${ROOT}/scripts/release-opsec-gate.sh" --input "${TMP_DIR}/${input}" --architecture x86_64 --pattern forbidden-region-word --output-json "${TMP_DIR}/rejected-${input}.json"; then
    echo "expected rejected opsec fixture: ${input}" >&2
    exit 1
  fi
done
grep -q '"source": "archive_bytes"' "${TMP_DIR}/rejected-dirty.tar.gz.json"

# Exercise the portable builder's all-class entry point with its real scanner.
# Earlier calls built the CLI already; ask Cargo for the executable path rather
# than assuming a target directory/profile or starting another release build.
if [[ -n "${AEGIS_MEASURE_BIN:-}" ]]; then
  fixture_scanner="${AEGIS_MEASURE_BIN}"
else
  fixture_scanner="$(cargo build --locked --manifest-path "${ROOT}/Cargo.toml" -q \
    -p aegis-measure --bin aegis-measure --message-format=json | python3 -c '
import json,sys
paths=[v["executable"] for line in sys.stdin if (v:=json.loads(line)).get("reason")=="compiler-artifact" and v.get("executable") and v["target"]["name"]=="aegis-measure"]
assert len(paths)==1
print(paths[0])')"
fi
portable="${TMP_DIR}/portable"
mkdir -p "${portable}/frivane-0.0.1-linux-x86_64/bin" "${TMP_DIR}/no-jq-bin"
cp "${fixture_scanner}" "${portable}/frivane-0.0.1-linux-x86_64/bin/aegis-measure"
for tool in python3 nm; do
  ln -s "$(command -v "${tool}")" "${TMP_DIR}/no-jq-bin/${tool}"
done
python3 - "${portable}" <<'PY_PORTABLE'
import json,sys
from pathlib import Path
p=Path(sys.argv[1])
(p/'release.manifest.json').write_text(json.dumps({'arch':'x86_64','version':'0.0.1'}))
(p/'client-release.manifest.json').write_text(json.dumps({'arch':'x86_64','artifacts':{'bundle':{'archive':{'path':'frivane-client-0.0.1-linux-x86_64.tar.gz'}}}}))
PY_PORTABLE
cp "${TMP_DIR}/clean.tar.gz" "${portable}/frivane-client-0.0.1-linux-x86_64.tar.gz"
PATH="${TMP_DIR}/no-jq-bin" /bin/bash "${ROOT}/scripts/release-opsec-gate.sh" \
  --delivery-dir "${portable}"
python3 - "${portable}/client-opsec.json" <<'PY_PORTABLE_PASS'
import json,sys
v=json.load(open(sys.argv[1]))
assert v['status']=='PASS' and not v['hits'] and not v['reviewed_place_errors']
PY_PORTABLE_PASS
# Both credential and non-credential classes remain mandatory in portable mode.
for class in disclosure_credential gfw; do
  python3 - "${portable}" "${class}" <<'PY_PORTABLE_DIRTY'
import io,sys,tarfile
from pathlib import Path
p=Path(sys.argv[1]);body=b'password: unreviewed' if sys.argv[2]=='disclosure_credential' else b'gfw'
with tarfile.open(p/'frivane-client-0.0.1-linux-x86_64.tar.gz','w:gz') as t:
    h=tarfile.TarInfo('bin/client');h.size=len(body);t.addfile(h,io.BytesIO(body))
PY_PORTABLE_DIRTY
  if PATH="${TMP_DIR}/no-jq-bin" /bin/bash "${ROOT}/scripts/release-opsec-gate.sh" \
      --delivery-dir "${portable}"; then
    echo "portable opsec accepted an unreviewed class" >&2; exit 1
  fi
  python3 - "${portable}/client-opsec.json" "${class}" <<'PY_PORTABLE_FAIL'
import json,sys
v=json.load(open(sys.argv[1]))
assert v['status']=='FAIL' and any(h['pattern']==sys.argv[2] for h in v['hits'])
PY_PORTABLE_FAIL
done

echo "PASS: release opsec gate contract"
