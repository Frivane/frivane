#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# A new path fork must participate in the dependency gate rather than inherit
# the false assurance of a clean registry-only audit.
grep -Fq 'bash ./scripts/audit-vendored-dependencies.sh' "$ROOT/.github/workflows/ci.yml"
grep -Fq '.source == null' "$ROOT/scripts/audit-vendored-dependencies.sh"
jq -e '
  .name == "h2" and .version == "0.4.16" and
  (.archive_sha256 | test("^[0-9a-f]{64}$")) and
  .local_modifications == ["src/frame/headers.rs", "src/client.rs",
    "src/frame/priority.rs", "Cargo.lock", "src/share.rs",
    "src/proto/streams/streams.rs", "src/proto/streams/recv.rs",
    "src/server.rs", "src/proto/mod.rs", "src/proto/connection.rs",
    "src/proto/streams/mod.rs", "src/proto/streams/prioritize.rs",
    "src/proto/streams/counts.rs"] and
  (.local_patches | keys == ["Cargo.lock", "src/client.rs", "src/frame/headers.rs",
    "src/frame/priority.rs", "src/proto/connection.rs", "src/proto/mod.rs",
    "src/proto/streams/counts.rs", "src/proto/streams/mod.rs",
    "src/proto/streams/prioritize.rs", "src/proto/streams/recv.rs",
    "src/proto/streams/streams.rs", "src/server.rs", "src/share.rs"])
' "$ROOT/third_party/h2/UPSTREAM.json" > /dev/null
grep -Fq 'version = "0.4.16"' "$ROOT/third_party/h2/Cargo.toml"
python3 -I - "$ROOT" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
specs = {
    "rtc-dtls": {
        "archive_sha256": "b05fe638f13e60cf3ef8e1608d0e8d36cfb740cce4514e8d6662887eb6c17ff9",
        "modifications": [
            "Cargo.toml",
            "src/cipher_suite/mod.rs",
            "src/conn/mod.rs",
            "src/extension/mod.rs",
            "src/flight/flight0.rs",
            "src/flight/flight1.rs",
            "src/flight/flight3.rs",
            "src/flight/mod.rs",
            "src/endpoint.rs",
            "src/handshake/handshake_message_hello_verify_request.rs",
            "src/handshake/handshake_message_hello_verify_request/handshake_message_hello_verify_request_test.rs",
            "src/handshake/mod.rs",
        ],
        "addition": "src/flight/chrome_client_hello.rs",
    },
    "rtc-ice": {
        "archive_sha256": "4f437cc58721fdb3f0a2ab8b90660d3c19ea2817bc4e2117b2d80f3f6cfba5f3",
        "modifications": [
            "Cargo.toml",
            "src/agent/agent_config.rs",
            "src/agent/agent_selector.rs",
            "src/attributes/mod.rs",
            "src/rand/mod.rs",
        ],
        "addition": "src/attributes/chrome_network_info.rs",
    },
}
licenses = {
    "LICENSE-MIT": "56cc6c08157f4faf70d351b3a7ceac143399d5359a78c180e06dcd0390784f4d",
    "LICENSE-APACHE": "a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2",
}
supply = (root / "scripts/security/check-supply-chain.sh").read_text()
sbom = (root / "scripts/security/generate-sbom.sh").read_text()
for name, spec in specs.items():
    if f"third_party/{name}'" not in supply and f'third_party/{name}"' not in supply and f"third_party/{name}" not in supply:
        raise SystemExit(f"{name} is not a reviewed local dependency")
    if f"third_party/{name}/Cargo.toml" not in sbom:
        raise SystemExit(f"{name} manifest is not an SBOM input")
    vendor = root / "third_party" / name
    proof = json.loads((vendor / "UPSTREAM.json").read_text())
    if (proof.get("name") != name or proof.get("version") != "0.21.0" or
            proof.get("registry") != "https://github.com/rust-lang/crates.io-index" or
            proof.get("archive_sha256") != spec["archive_sha256"] or
            proof.get("local_modifications") != spec["modifications"] or
            set(proof.get("local_patches", {})) != set(spec["modifications"]) or
            list(proof.get("local_additions", {})) != [spec["addition"]]):
        raise SystemExit(f"{name} provenance does not match the reviewed crate")
    for patch in proof["local_patches"].values():
        if patch.get("documentation") != "AEGIS-PATCH.md":
            raise SystemExit(f"{name} patch is not tied to AEGIS-PATCH.md")
    if 'version = "0.21.0"' not in (vendor / "Cargo.toml").read_text():
        raise SystemExit(f"{name} manifest version drifted")
    for license_name, digest in licenses.items():
        data = (vendor / license_name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest or proof["local_metadata_sha256"].get(license_name) != digest:
            raise SystemExit(f"{name} {license_name} is not the reviewed rtc 0.21.0 text")
    addition = vendor / spec["addition"]
    addition_hash = hashlib.sha256(addition.read_bytes()).hexdigest()
    if proof["local_additions"][spec["addition"]] != addition_hash:
        raise SystemExit(f"{name} local addition hash drifted")
    document = (vendor / "AEGIS-PATCH.md").read_bytes()
    if proof["local_metadata_sha256"].get("AEGIS-PATCH.md") != hashlib.sha256(document).hexdigest():
        raise SystemExit(f"{name} AEGIS-PATCH.md hash drifted")
# The AWS-LC fork for the Chrome 157 TCP ClientHello: exactly three patched
# ssl files plus the source-only build script, no additions, the crate's own
# license text.
name = "aws-lc-sys"
vendor = root / "third_party" / name
if f"third_party/{name}" not in supply:
    raise SystemExit(f"{name} is not a reviewed local dependency")
if f"third_party/{name}/Cargo.toml" not in sbom:
    raise SystemExit(f"{name} manifest is not an SBOM input")
proof = json.loads((vendor / "UPSTREAM.json").read_text())
modifications = ["aws-lc/ssl/internal.h", "aws-lc/ssl/extensions.cc",
                 "aws-lc/ssl/custom_extensions.cc", "builder/main.rs"]
license_digest = "728536b4160e051f86d7c9c388f704866b3d512cd7df97ac3516c65279523c4e"
if (proof.get("name") != name or proof.get("version") != "0.44.0" or
        proof.get("registry") != "https://github.com/rust-lang/crates.io-index" or
        proof.get("archive_sha256") !=
        "f09fae7be8bb3174e05c6afdb34199e6dc0c7c04ba9fa237b1967adfbde27483" or
        proof.get("local_modifications") != modifications or
        set(proof.get("local_patches", {})) != set(modifications) or
        proof.get("local_additions", {}) != {} or
        set(proof.get("local_metadata_sha256", {})) != {"AEGIS-PATCH.md"}):
    raise SystemExit(f"{name} provenance does not match the reviewed crate")
for patch in proof["local_patches"].values():
    if patch.get("documentation") != "AEGIS-PATCH.md":
        raise SystemExit(f"{name} patch is not tied to AEGIS-PATCH.md")
if 'version = "0.44.0"' not in (vendor / "Cargo.toml").read_text():
    raise SystemExit(f"{name} manifest version drifted")
if (proof["upstream_files_sha256"].get("LICENSE") != license_digest or
        hashlib.sha256((vendor / "LICENSE").read_bytes()).hexdigest() != license_digest):
    raise SystemExit(f"{name} LICENSE is not the upstream aws-lc-sys 0.44.0 text")
document = (vendor / "AEGIS-PATCH.md").read_bytes()
if proof["local_metadata_sha256"]["AEGIS-PATCH.md"] != hashlib.sha256(document).hexdigest():
    raise SystemExit(f"{name} AEGIS-PATCH.md hash drifted")
PY
echo 'vendored advisory coverage contract: PASS'
