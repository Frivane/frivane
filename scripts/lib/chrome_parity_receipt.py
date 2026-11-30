"""Schema v3 of the Chrome comparison receipt: every hash has a preimage that is measured here.

What is compared is the first TLS record of the enrolled carrier, sent by the
`bin/aegis-client` of a release archive, with the committed live Chrome 157 capture:
the whole canonical ClientHello (chrome157_hello_contract.py) and its JA4.

JA4 rule `without-grease`: GREASE is removed everywhere before hashing, including the
value Chrome draws at the head of signature_algorithms. tshark keeps that one, so its
printed JA4 of Chrome itself changes per connection; tshark is the second reader of the
bytes through its `ja4_r` field, under the same rule.

The server name belongs to the caller: the whole server_name extension is replaced by the
captured one before the comparison. Chrome sends none to an IP address, and neither does a
client of an own server that has no name; such a hello is compared with the committed
captures of Chrome opening an IP address, never with the named ones. Of the rest, the random, the bytes of the session id
and the key shares are drawn per connection and only their lengths are compared.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import chrome157_hello_contract as contract

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "aegis_private_chrome_canonical_ja4_release_v3"
JA4_RULE = "without-grease"
CLIENT_MANIFESTS = {"x86_64": "client-release.manifest.json", "aarch64": "client-release.manifest-aarch64.json"}
OPERATOR_MANIFESTS = {"x86_64": "release.manifest.json", "aarch64": "release.manifest-aarch64.json"}
RECIPE = ("scripts/lib/chrome_parity_receipt.py", "scripts/lib/chrome157_hello_contract.py",
          "scripts/security/capture_release_client_hello.py", "scripts/security/extract_client_hello.py",
          "scripts/security/prepare_chrome_parity_receipt.py",
          # The gate itself, with the pinned reviewer in it: the pin comes before the receipt.
          "scripts/security/verify_private_chrome_parity_release.py", "scripts/lib/release_policy_manifest.py",
          "aegis-chrome-profile/chrome-stable.toml",
          "aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos-sni.hex",
          "aegis-chrome-profile/fixtures/chrome-157-tcp-clienthellos.hex")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
MAX_HELLO, MAX_PROGRAM, MAX_ARCHIVE = 16384, 256 << 20, 512 << 20
CLIENT_FIELDS = {"archive_sha256", "program_sha256", "hello_b64", "hello_sha256", "canonical_sha256", "ja4",
                 "capture_sha256"}


class Refused(Exception):
    pass


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def held(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK), "rb") as stream:
        data = stream.read(limit + 1)
    need(0 < len(data) <= limit, "input_size_invalid")
    return data


def canonical_sha256(record):
    return sha(json.dumps(contract.canonical(record), sort_keys=True, separators=(",", ":")).encode())


def hello(data):
    """One whole TLS record holding one whole ClientHello."""
    try:
        need(0 < len(data) <= MAX_HELLO, "client_hello_invalid")
        contract.canonical(data)
        contract.ja4(data)
    except (contract.Mismatch, IndexError, ValueError, UnicodeError) as error:
        raise Refused("client_hello_invalid") from error
    return data


def named(data):
    """The hello with the server name of the committed capture."""
    parsed = contract.parse(data)
    need([kind for kind, _ in parsed.extensions].count(0) == 1, "client_hello_has_no_single_server_name")
    label = contract.SERVER_NAME.encode()
    body = (len(label) + 3).to_bytes(2, "big") + b"\0" + len(label).to_bytes(2, "big") + label
    return contract.build(parsed._replace(extensions=tuple(
        (kind, body if kind == 0 else value) for kind, value in parsed.extensions)))


def has_name(data):
    count = [kind for kind, _ in contract.parse(data).extensions].count(0)
    need(count in (0, 1), "client_hello_has_several_server_names")
    return count == 1


def family(with_name=True):
    """(canonical digest, JA4) of the one family every committed capture of this kind belongs to."""
    try:
        records = contract.captures()
        if not with_name:
            records = contract.records(contract.IP_CAPTURE)
    except contract.Mismatch as error:
        raise Refused("committed_capture_invalid") from error
    found = {(canonical_sha256(named(record) if with_name else record), contract.ja4(record)) for record in records}
    need(len(found) == 1, "committed_captures_are_not_one_family")
    return found.pop()


def member_of_family(data, reason):
    """The full comparison; a JA4 alone is never enough."""
    hello(data)
    with_name = has_name(data)
    try:
        if with_name:
            contract.compare("enrolled", named(data))
        else:
            # The contract itself binds these captures to the named ones without the name.
            for record in contract.records(contract.IP_CAPTURE):
                contract.require(contract.canonical(data) == contract.canonical(record), "not Chrome opening an IP address")
                contract.require(contract.set_hashes(data) == contract.set_hashes(record), "set hashes")
    except contract.Mismatch as error:
        raise Refused(f"{reason}: {error}"[:300]) from error
    found = (canonical_sha256(named(data) if with_name else data), contract.ja4(data))
    need(found == family(with_name), reason)
    return found


def recipe_sha256(root=ROOT):
    return sha(json.dumps({name: sha((root / name).read_bytes()) for name in RECIPE}, sort_keys=True).encode())


def archive_program(archive, expected_sha):
    """SHA-256 of the one bin/aegis-client in the archive a manifest names."""
    with os.fdopen(os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK), "rb") as stream:
        need(os.fstat(stream.fileno()).st_size <= MAX_ARCHIVE, "archive_too_large")
        digest = hashlib.sha256()  # no hashlib.file_digest: the signer's python3 may be the 3.9 of macOS
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
        need(digest.hexdigest() == expected_sha, "archive_digest_mismatch")
        stream.seek(0)
        found, total = [], 0
        with tarfile.open(fileobj=stream, mode="r|gz") as tar:
            for item in tar:
                total += item.size
                need(total <= 4 * MAX_ARCHIVE, "archive_too_large")
                if re.fullmatch(r"(\./)?[^/]+/bin/aegis-client", item.name):
                    need(item.isreg() and item.size <= MAX_PROGRAM, "client_program_invalid")
                    found.append(tar.extractfile(item).read())
    need(len(found) == 1, "client_program_not_unique")
    return found[0]


def without_grease(values):
    return [v for v in values if not contract.is_grease(int(v, 16))]


def tshark_ja4(record, tshark):
    """The same JA4 from tshark's own reading of the bytes."""
    # A classic pcap with one Ethernet/IPv4/TCP packet; checksums are not looked at.
    tcp = bytes.fromhex("adcf01bb000000010000000150182000" "00000000") + record
    ip = bytes([0x45, 0]) + (20 + len(tcp)).to_bytes(2, "big") + bytes.fromhex("0001000040060000" "7f0000017f000001")
    frame = bytes(12) + b"\x08\x00" + ip + tcp
    pcap = (bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000") + bytes(8)
            + len(frame).to_bytes(4, "little") * 2 + frame)
    with tempfile.TemporaryDirectory(prefix="aegis-chrome-receipt-") as scratch:
        path = Path(scratch) / "hello.pcap"
        path.write_bytes(pcap)
        done = subprocess.run([tshark, "-n", "-r", str(path), "-Y", "tls.handshake.type==1", "-T", "fields",
                               "-e", "tls.handshake.ja4_r"], capture_output=True, text=True, timeout=60, check=False)
    raw = done.stdout.strip()
    need(done.returncode == 0 and re.fullmatch(r"t\d\d[di]\d{4}[0-9a-z]{2}(_[0-9a-f]{4}(,[0-9a-f]{4})*){3}", raw),
         "second_reader_unavailable")
    head, ciphers, kinds, schemes = raw.split("_")
    tail = ",".join(without_grease(schemes.split(",")))
    return "_".join((head, sha(ciphers.encode())[:12], sha(f"{kinds}_{tail}".encode())[:12]))


def second_reading(records, tshark):
    """What the receipt says about tshark; refuses if it reads any record differently."""
    need(os.path.isabs(tshark), "second_reader_path_must_be_absolute")
    read = {tshark_ja4(record, tshark) for record in records}
    need(read == {family(has_name(record))[1] for record in records} and len(read) == 1, "second_reader_disagrees")
    return {"name": "tshark", "sha256": sha(held(os.path.realpath(tshark), MAX_PROGRAM)), "ja4": read.pop()}


def client_entry(program, archive_sha, data, capture_sha):
    canonical, ja4 = member_of_family(data, "client_hello_differs")
    return {"archive_sha256": archive_sha, "program_sha256": sha(program),
            "hello_b64": base64.b64encode(data).decode(), "hello_sha256": sha(data),
            "canonical_sha256": canonical, "ja4": ja4, "capture_sha256": capture_sha}


def check_clients(clients, archives):
    """Recompute every field of the client entries from the bytes they carry."""
    need(type(clients) is dict and set(clients) == set(CLIENT_MANIFESTS), "both_architectures_required")
    records = {}
    for arch, entry in clients.items():
        need(type(entry) is dict and set(entry) == CLIENT_FIELDS and
             all(isinstance(value, str) for value in entry.values()), "client_entry_invalid")
        try:
            data = base64.b64decode(entry["hello_b64"], validate=True)
        except ValueError as error:
            raise Refused("client_entry_invalid") from error
        for field in ("program_sha256", "capture_sha256"):
            need(HEX64.fullmatch(entry[field]) is not None, "client_entry_invalid")
        canonical, ja4 = member_of_family(data, "client_hello_differs")
        need((entry["hello_sha256"], entry["canonical_sha256"], entry["ja4"], entry["archive_sha256"]) ==
             (sha(data), canonical, ja4, archives[CLIENT_MANIFESTS[arch]]), "client_entry_does_not_match_its_hello")
        records[arch] = data
    return records


def check_archives(clients, archives, names, directory):
    """The reviewer measures the archives: all four, and both hold the program that sent the hello."""
    for arch, entry in clients.items():
        for manifest in (CLIENT_MANIFESTS[arch], OPERATOR_MANIFESTS[arch]):
            program = archive_program(Path(directory) / names[manifest], archives[manifest])
            need(sha(program) == entry["program_sha256"], "archive_holds_another_program")


def check_reference(entry, clients, data=None):
    """The reference is Chrome doing what the clients did: opening a name, or an IP address."""
    need(type(entry) is dict and set(entry) == {"sha256", "canonical_sha256", "ja4"} and
         isinstance(entry["sha256"], str) and HEX64.fullmatch(entry["sha256"]) is not None, "reference_entry_invalid")
    claimed = (entry["canonical_sha256"], entry["ja4"])
    need(claimed in (family(True), family(False)), "reference_is_not_the_committed_chrome_family")
    need(all((client["canonical_sha256"], client["ja4"]) == claimed for client in clients.values()),
         "reference_is_chrome_opening_something_else")
    if data is not None:
        need(sha(data) == entry["sha256"], "reference_bytes_differ")
        need(member_of_family(data, "reference_is_not_the_committed_chrome_family") == claimed, "reference_bytes_differ")


def check_second_reader(entry, records, ja4, tshark=None):
    need(type(entry) is dict and set(entry) == {"name", "sha256", "ja4"} and entry["name"] == "tshark" and
         isinstance(entry["sha256"], str) and HEX64.fullmatch(entry["sha256"]) is not None and
         entry["ja4"] == ja4, "second_reader_entry_invalid")
    if tshark is not None:
        need(second_reading(records, tshark) == entry, "second_reader_differs")


def main(arguments):
    """chrome_parity_receipt.py REFERENCE.raw HELLO.raw TSHARK : both are the committed Chrome family."""
    if len(arguments) != 3:
        print("usage: chrome_parity_receipt.py REFERENCE.raw HELLO.raw /abs/tshark", file=sys.stderr)
        return 2
    try:
        records = [hello(held(path, MAX_HELLO)) for path in arguments[:2]]
        found = {member_of_family(record, "differs_from_chrome") for record in records}
        second_reading(records, arguments[2])
        need(len(found) == 1, "differs_from_chrome")
    except (Refused, OSError, subprocess.TimeoutExpired) as error:
        print(f"chrome comparison: REFUSED {error}", file=sys.stderr)
        return 1
    print(f"equal: {found.pop()[1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
