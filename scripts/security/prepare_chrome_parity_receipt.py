#!/usr/bin/env python3
"""Prepare, never sign, the Chrome comparison receipt of one release.

Writes an UNSIGNED receipt only when everything in it holds; the release gate
(scripts/security/verify_private_chrome_parity_release.py) recomputes all of it and an
independent human reviewer signs it or not.

  prepare_chrome_parity_receipt.py --source-sha H --release-dir DIR \
    --reference CHROME.raw --client x86_64=HELLO.raw,RECORD.json \
    --client aarch64=HELLO.raw,RECORD.json --tshark /abs/tshark --output NEWDIR

CHROME.raw is the first record of the private Chrome capture: opening a name if the clients
sent one, opening an IP address if their relay has no name. DIR holds the four manifests and the four archives they name. HELLO.raw and
RECORD.json come from scripts/security/capture_release_client_hello.py on a disposable guest.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/lib"))
import chrome_parity_receipt as receipts

SPEC = importlib.util.spec_from_file_location(
    "verify_private_chrome_parity_release", ROOT / "scripts/security/verify_private_chrome_parity_release.py")
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)
need, Refused = receipts.need, receipts.Refused
CAPTURE_SCHEMA = "aegis_client_hello_capture_v1"


def client(arch, spec, archives, names, release_dir):
    parts = spec.split(",")
    need(len(parts) == 2, "client_argument_invalid")
    data = receipts.hello(receipts.held(parts[0], receipts.MAX_HELLO))
    record = GATE.parse_json(receipts.held(parts[1], 4096), 4096)
    manifest = receipts.CLIENT_MANIFESTS[arch]
    program = receipts.archive_program(Path(release_dir) / names[manifest], archives[manifest])
    need(type(record) is dict and record.get("schema") == CAPTURE_SCHEMA and record.get("arch") == arch and
         record.get("archive_sha256") == archives[manifest] and
         record.get("program_sha256") == receipts.sha(program) and
         record.get("hello_sha256") == receipts.sha(data) and isinstance(record.get("capture_sha256"), str),
         "hello_is_not_from_the_release_program")
    return receipts.client_entry(program, archives[manifest], data, record["capture_sha256"]), data


def prepare(source_sha, release_dir, reference_path, clients, tshark):
    need(set(clients) == set(receipts.CLIENT_MANIFESTS), "both_architectures_required")
    archives, manifests, names = GATE.manifest_claims(release_dir, source_sha)
    reference = receipts.hello(receipts.held(reference_path, receipts.MAX_HELLO))
    canonical, ja4 = receipts.member_of_family(reference, "reference_is_not_the_committed_chrome_family")
    entries, records = {}, [reference]
    for arch, spec in sorted(clients.items()):
        entries[arch], data = client(arch, spec, archives, names, release_dir)
        records.append(data)
    receipts.check_reference({"sha256": receipts.sha(reference), "canonical_sha256": canonical, "ja4": ja4}, entries, reference)
    receipt = {
        "schema": receipts.SCHEMA, "status": "PASS", "comparison": "equal", "source_sha": source_sha,
        "profile_id": GATE.ACTIVE_PROFILE_ID, "ja4_rule": receipts.JA4_RULE,
        "bundle_archives": archives, "linux_manifests": manifests,
        "reference": {"sha256": receipts.sha(reference), "canonical_sha256": canonical, "ja4": ja4},
        "clients": entries, "recipe_sha256": receipts.recipe_sha256(),
        "second_reader": receipts.second_reading(records, tshark),
    }
    raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode()
    GATE.check_claims(raw, source_sha, release_dir, release_dir, reference, tshark)
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("source-sha", "release-dir", "reference", "tshark", "output"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--client", action="append", required=True)
    args = parser.parse_args()
    try:
        clients = {}
        for item in args.client:
            arch, separator, spec = item.partition("=")
            need(separator and arch not in clients, "client_argument_invalid")
            clients[arch] = spec
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=False)
        dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], capture_output=True, text=True, check=False)
        need(head.stdout.strip() == args.source_sha and dirty.returncode == 0 and not dirty.stdout.strip(),
             "recipe_is_not_the_clean_release_source")
        raw = prepare(args.source_sha, args.release_dir, args.reference, clients, args.tshark)
        os.mkdir(args.output, 0o700)
        with os.fdopen(os.open(Path(args.output) / "receipt.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
            out.write(raw)
    except (Refused, OSError, subprocess.TimeoutExpired, tarfile.TarError, zlib.error, EOFError, KeyError) as error:
        reason = str(error) if isinstance(error, Refused) else "receipt_input_invalid"
        print(f"chrome-parity-receipt: REFUSED {reason}", file=sys.stderr)
        return 1
    print(f"UNSIGNED receipt {receipts.sha(raw)}; an independent human reviewer signs it or not")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
