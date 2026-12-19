#!/usr/bin/env python3
"""Refuse release signing without an independent, source-bound Chrome comparison.

A reviewer signs the exact receipt bytes. The signature says who looked; what the
receipt claims is recomputed here from the bytes it carries, this source tree, the
manifests and, where they are given, the archives, the private reference capture and
tshark (scripts/lib/chrome_parity_receipt.py). The browser is not recaptured and
nothing beyond the first TLS record is claimed: QUIC, HTTP/2 and behaviour on a real
network are separate evidence.
"""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import chrome_parity_receipt as receipts
import release_policy_manifest as release_policy

SCHEMA = receipts.SCHEMA
ACTIVE_PROFILE_ID = (
    "chrome-157.0.8103.38-65346153a95738beffbae2032c42ee63c7c316e8c6df85cf3021a08ed914c9f9"
)
# The project owner reviews the Chrome comparison and holds this key; the pin is
# the SHA-256 of the public file. It says "reviewed by the project owner", not an
# external audit. Replace it only through reviewed source. No environment override exists.
TRUSTED_REVIEWER_KEY_SHA256 = "61cf2f52fa6e83954198a86cfdf186ea988b3d94b280662d6d7f4a9db8d51837"
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
EXPECTED_MANIFESTS = {
    "release.manifest.json": ("x86_64", "private_administrative_operator", "frivane"),
    "release.manifest-aarch64.json": ("aarch64", "private_administrative_operator", "frivane"),
    "client-release.manifest.json": ("x86_64", "public_client", "frivane-client"),
    "client-release.manifest-aarch64.json": ("aarch64", "public_client", "frivane-client"),
}


Refused = receipts.Refused
need = receipts.need
MAX_RECEIPT = 32768


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate_json_key")
        result[key] = value
    return result


def parse_json(raw, limit):
    need(isinstance(raw, bytes) and 0 < len(raw) <= limit, "bounded_json_required")
    try:
        return json.loads(raw, object_pairs_hook=unique)
    except (UnicodeError, ValueError, TypeError) as error:
        raise Refused("malformed_json") from error


def decode_env(name, limit):
    value = os.environ.get(name, "")
    need(value and len(value) <= 4 * limit // 3 + 8, "private_parity_input_missing_or_large")
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as error:
        raise Refused("private_parity_input_encoding_invalid") from error
    need(0 < len(raw) <= limit, "private_parity_input_size_invalid")
    return raw


def held_manifest(directory_fd, name):
    # The downloaded manifests are public, but must remain the exact bounded
    # regular file we examined; a symlink or concurrent replacement refuses.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(name, flags, dir_fd=directory_fd)
    try:
        before = os.fstat(fd)
        named = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
             (before.st_dev, before.st_ino) == (named.st_dev, named.st_ino) and
             0 < before.st_size <= 65536, "manifest_custody_invalid")
        raw = os.read(fd, 65537)
        after = os.fstat(fd)
        named_after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        need(len(raw) == before.st_size and
             (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) ==
             (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) and
             (after.st_dev, after.st_ino) == (named_after.st_dev, named_after.st_ino),
             "manifest_changed_during_read")
        return parse_json(raw, 65536), hashlib.sha256(raw).hexdigest()
    finally:
        os.close(fd)


def manifest_claims(directory, source_sha):
    need(HEX40.fullmatch(source_sha) is not None, "source_sha_invalid")
    root = Path(directory)
    directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(directory_fd)
        named = os.stat(root, follow_symlinks=False)
        need(stat.S_ISDIR(before.st_mode) and
             (before.st_dev, before.st_ino) == (named.st_dev, named.st_ino) and
             before.st_uid in (0, os.geteuid()) and
             stat.S_IMODE(before.st_mode) & 0o022 == 0,
             "manifest_directory_invalid")
        values, manifest_hashes, names = {}, {}, {}
        for filename, (arch, distribution, prefix) in EXPECTED_MANIFESTS.items():
            item, manifest_hashes[filename] = held_manifest(directory_fd, filename)
            need(type(item) is dict and item.get("schema") == "aegis_linux_release_manifest_v1" and
                 item.get("distribution") == distribution and item.get("platform") == "linux" and
                 item.get("git_sha") == source_sha and item.get("arch") == arch and
                 item.get("target_triple") == f"{arch}-unknown-linux-gnu",
                 "linux_manifest_identity_invalid")
            archive = item.get("artifacts", {}).get("bundle", {}).get("archive", {})
            archive_name = archive.get("path")
            digest = archive.get("sha256")
            need(isinstance(archive_name, str) and
                 re.fullmatch(rf"{prefix}-[0-9]+\.[0-9]+\.[0-9]+-linux-{arch}\.tar\.gz", archive_name) and
                 isinstance(digest, str) and HEX64.fullmatch(digest) is not None,
                 "linux_archive_identity_invalid")
            values[filename], names[filename] = digest, archive_name
        after = os.fstat(directory_fd)
        named_after = os.stat(root, follow_symlinks=False)
        need((before.st_dev, before.st_ino) == (after.st_dev, after.st_ino) ==
             (named_after.st_dev, named_after.st_ino), "manifest_directory_changed")
        return values, manifest_hashes, names
    finally:
        os.close(directory_fd)


def ed25519_openssl():
    """The first fixed OpenSSL of this system that can verify Ed25519 over raw bytes.

    macOS ships LibreSSL without it, so the owner's Mac uses the fixed Homebrew
    OpenSSL 3. Neither PATH nor the environment chooses the program.
    """
    candidates = ["/usr/bin/openssl"]
    if sys.platform == "darwin":
        candidates += ["/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"]
    for path in candidates:
        if Path(path).is_file():
            done = subprocess.run([path, "pkeyutl", "-help"], stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=10, check=False)
            if b"-rawin" in done.stdout + done.stderr:
                return path
    return None


def verify_signature(receipt, signature, public_key, openssl_bin):
    need(len(signature) == 64 and 40 <= len(public_key) <= 512,
         "review_signature_or_key_invalid")
    with tempfile.TemporaryDirectory(prefix="aegis-chrome-parity-release-") as temp:
        os.chmod(temp, 0o700)
        paths = [Path(temp) / name for name in ("receipt.json", "signature.bin", "reviewer.pem")]
        for path, raw in zip(paths, (receipt, signature, public_key)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                view = memoryview(raw)
                while view:
                    count = os.write(fd, view)
                    need(count > 0, "private_parity_copy_failed")
                    view = view[count:]
                os.fsync(fd)
            finally:
                os.close(fd)
        completed = subprocess.run(
            [openssl_bin, "pkeyutl", "-verify", "-pubin", "-inkey", str(paths[2]),
             "-rawin", "-in", str(paths[0]), "-sigfile", str(paths[1])],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=10, check=False)
        need(completed.returncode == 0, "independent_review_signature_invalid")


def reviewed_raw(manifest_dir, name, expected_sha256):
    """The exact bytes of one reviewed manifest, bound to the receipt's digest."""
    directory_fd = os.open(manifest_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory_fd)
        try:
            raw = os.read(fd, 65537)
        finally:
            os.close(fd)
    finally:
        os.close(directory_fd)
    need(hashlib.sha256(raw).hexdigest() == expected_sha256, "manifest_changed_during_read")
    return raw


def policy_bearing_names(manifest_dir, manifests, raw, target):
    """Reviewed manifests of which ``raw`` is the release.yml policy-bearing form.

    Hybrid signing: the receipt reviews the unsigned manifests; release.yml then
    adds only its trusted release_policy. Accept exactly that, byte for byte.
    """
    if type(target) is not dict or "release_policy" not in target:
        return []
    matched = []
    for name, expected in manifests.items():
        try:
            release_policy.derived_from(reviewed_raw(manifest_dir, name, expected), raw)
        except release_policy.PolicyError:
            continue
        matched.append(name)
    return matched


def check_claims(receipt, source_sha, manifest_dir, archive_dir=None, reference=None, tshark=None):
    """Everything the receipt says, recomputed; a signature alone proves none of it."""
    record = parse_json(receipt, MAX_RECEIPT)
    need(type(record) is dict and set(record) == {
        "schema", "status", "source_sha", "profile_id", "ja4_rule", "bundle_archives", "linux_manifests",
        "reference", "clients", "recipe_sha256", "second_reader", "comparison",
    }, "private_parity_receipt_schema_invalid")
    profile = (receipts.ROOT / "aegis-chrome-profile/chrome-stable.toml").read_bytes()
    need(record["schema"] == SCHEMA and record["status"] == "PASS" and
         record["comparison"] == "equal" and record["source_sha"] == source_sha and
         record["ja4_rule"] == receipts.JA4_RULE and record["profile_id"] == ACTIVE_PROFILE_ID and
         ACTIVE_PROFILE_ID.endswith("-" + receipts.sha(profile)),
         "private_parity_claim_invalid")
    need(record["recipe_sha256"] == receipts.recipe_sha256(), "private_parity_recipe_differs")
    archives, manifests, names = manifest_claims(manifest_dir, source_sha)
    need(type(record["bundle_archives"]) is dict and
         record["bundle_archives"] == archives and
         type(record["linux_manifests"]) is dict and
         record["linux_manifests"] == manifests,
         "private_parity_artifact_mismatch")
    hellos = receipts.check_clients(record["clients"], archives)
    receipts.check_reference(record["reference"], record["clients"], reference)
    receipts.check_second_reader(record["second_reader"],
                                 [*hellos.values(), *([reference] if reference is not None else ())],
                                 record["reference"]["ja4"], tshark)
    if archive_dir is not None:
        receipts.check_archives(record["clients"], archives, names, archive_dir)
    return archives, manifests


def verify(receipt, signature, public_key, source_sha, manifest_dir,
           trusted_key_sha256=TRUSTED_REVIEWER_KEY_SHA256, openssl_bin=None,
           signed_manifest=None, archive_dir=None, reference=None, tshark=None):
    need(HEX64.fullmatch(trusted_key_sha256) is not None and
         trusted_key_sha256 != "0" * 64,
         "independent_reviewer_key_unprovisioned")
    need(hashlib.sha256(public_key).hexdigest() == trusted_key_sha256,
         "independent_reviewer_key_mismatch")
    need(openssl_bin is not None and os.path.isabs(openssl_bin),
         "openssl_path_unavailable")
    verify_signature(receipt, signature, public_key, openssl_bin)
    archives, manifests = check_claims(receipt, source_sha, manifest_dir, archive_dir, reference, tshark)
    if signed_manifest is not None:
        # Sign only a frozen snapshot of one exact, privately reviewed manifest.
        # A valid receipt for the same source must never authorize arbitrary JSON.
        with open(signed_manifest, "rb") as stream:
            raw = stream.read(65537)
        need(0 < len(raw) <= 65536, "signed_manifest_size_invalid")
        target = parse_json(raw, 65536)
        digest = hashlib.sha256(raw).hexdigest()
        matched = [name for name, expected in manifests.items() if expected == digest]
        if not matched:
            matched = policy_bearing_names(manifest_dir, manifests, raw, target)
        need(len(matched) == 1 and type(target) is dict and
             target.get("arch") == EXPECTED_MANIFESTS[matched[0]][0] and
             target.get("distribution") == EXPECTED_MANIFESTS[matched[0]][1],
             "signed_manifest_not_in_reviewed_set")
    return {"schema": SCHEMA, "status": "PASS", "source_sha": source_sha,
            "profile_id": ACTIVE_PROFILE_ID, "independent_receipt_sha256": hashlib.sha256(receipt).hexdigest(),
            "linux_manifests": manifests, "bundle_archives": archives}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--manifest-dir", required=True)
    parser.add_argument("--signed-manifest")
    parser.add_argument("--archive-dir", help="measure all four archives; the local signer requires it")
    parser.add_argument("--reference", help="private Chrome capture, checked against the receipt")
    parser.add_argument("--tshark", help="absolute path; repeat the second reading")
    parser.add_argument("--github-output")
    args = parser.parse_args()
    try:
        receipt = decode_env("AEGIS_CHROME_PARITY_RECEIPT_B64", MAX_RECEIPT)
        signature = decode_env("AEGIS_CHROME_PARITY_SIGNATURE_B64", 64)
        public_key = decode_env("AEGIS_CHROME_PARITY_REVIEW_PUBKEY_B64", 512)
        openssl_bin = ed25519_openssl()
        report = verify(receipt, signature, public_key, args.source_sha,
                        args.manifest_dir, openssl_bin=openssl_bin,
                        signed_manifest=args.signed_manifest, archive_dir=args.archive_dir,
                        reference=receipts.held(args.reference, receipts.MAX_HELLO) if args.reference else None,
                        tshark=args.tshark)
        if args.github_output:
            names = {
                "release.manifest.json": "unsigned_operator_x86_64",
                "release.manifest-aarch64.json": "unsigned_operator_aarch64",
                "client-release.manifest.json": "unsigned_client_x86_64",
                "client-release.manifest-aarch64.json": "unsigned_client_aarch64",
            }
            lines = "".join(f"{output}={report['linux_manifests'][name]}\n"
                            for name, output in names.items()).encode()
            fd = os.open(args.github_output, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                need(os.write(fd, lines) == len(lines), "github_output_write_incomplete")
            finally:
                os.close(fd)
    except (Refused, OSError, subprocess.TimeoutExpired, TypeError, KeyError, EOFError,
            tarfile.TarError, zlib.error) as error:
        reason = str(error) if isinstance(error, Refused) else "private_parity_input_invalid"
        print(f"private-chrome-parity-release: BLOCKED reason={reason}", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
