"""A synthetic release (four manifests, four archives) and an honest receipt for it; used by tests only."""
import io
import json
from pathlib import Path
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/lib"))
sys.path.insert(0, str(ROOT / "scripts/security"))
import chrome_parity_receipt as receipts
import verify_private_chrome_parity_release as GATE

# Reads the packet the receipt code wrote and prints tshark's field, GREASE included, as tshark 4.6 does.
FAKE_TSHARK = """#!{python}
import sys; sys.path.insert(0, {lib!r}); sys.dont_write_bytecode = True
import chrome157_hello_contract as c
data = open(sys.argv[sys.argv.index("-r") + 1], "rb").read()[24 + 16 + 14 + 40:]
h = c.parse(data); rows = dict(h.extensions)
hexes = lambda values: ",".join("%04x" % v for v in values)
kinds = sorted(k for k, _ in h.extensions if not c.is_grease(k))
print("_".join((c.ja4(data).split("_")[0], hexes(sorted(v for v in h.ciphers if not c.is_grease(v))),
                hexes(k for k in kinds if k not in (0, 16)), hexes(c.u16s(rows[13][2:])))))
"""


def archive(path, program, extra=()):
    with tarfile.open(path, "w:gz") as tar:
        for name, data in (("x/bin/aegis-client", program), *extra):
            item = tarfile.TarInfo(name)
            item.size = len(data)
            tar.addfile(item, io.BytesIO(data))


class Release:
    """base/release holds everything; hellos are committed Chrome captures."""

    def __init__(self, base, source):
        self.base, self.source = Path(base), source
        self.directory = self.base / "release"
        self.directory.mkdir(mode=0o755)
        self.chrome = receipts.contract.captures()
        self.programs = {arch: f"program {arch}".encode() for arch in receipts.CLIENT_MANIFESTS}
        self.hellos = {arch: self.chrome[1] for arch in receipts.CLIENT_MANIFESTS}
        self.unnamed = receipts.contract.records(receipts.contract.IP_CAPTURE)
        self.reference = self.chrome[0]
        self.tshark = self.base / "tshark"
        self.tshark.write_text(FAKE_TSHARK.format(python=sys.executable, lib=str(ROOT / "scripts/lib")))
        self.tshark.chmod(0o755)
        self.write()

    def write(self):
        self.archives, self.manifests, self.names = {}, {}, {}
        for name, (arch, distribution, prefix) in GATE.EXPECTED_MANIFESTS.items():
            self.names[name] = f"{prefix}-0.0.1-linux-{arch}.tar.gz"
            path = self.directory / self.names[name]
            if not path.exists():
                archive(path, self.programs[arch], ((f"x/{name}", b"distinct"),))
            self.archives[name] = receipts.sha(path.read_bytes())
            raw = json.dumps({
                "schema": "aegis_linux_release_manifest_v1", "distribution": distribution, "platform": "linux",
                "git_sha": self.source, "arch": arch, "target_triple": f"{arch}-unknown-linux-gnu",
                "artifacts": {"bundle": {"archive": {"path": path.name, "sha256": self.archives[name]}}}}).encode()
            (self.directory / name).write_bytes(raw)
            self.manifests[name] = receipts.sha(raw)

    def record(self):
        clients = {arch: receipts.client_entry(self.programs[arch], self.archives[receipts.CLIENT_MANIFESTS[arch]],
                                               self.hellos[arch], "c" * 64) for arch in receipts.CLIENT_MANIFESTS}
        canonical, ja4 = receipts.family(receipts.has_name(self.reference))
        return {
            "schema": receipts.SCHEMA, "status": "PASS", "comparison": "equal", "source_sha": self.source,
            "profile_id": GATE.ACTIVE_PROFILE_ID, "ja4_rule": receipts.JA4_RULE,
            "bundle_archives": self.archives, "linux_manifests": self.manifests,
            "reference": {"sha256": receipts.sha(self.reference), "canonical_sha256": canonical, "ja4": ja4},
            "clients": clients, "recipe_sha256": receipts.recipe_sha256(),
            "second_reader": receipts.second_reading([self.reference, *self.hellos.values()], str(self.tshark)),
        }


def without(record, kind):
    return receipts.contract.without(record, kind)


def replaced(record, change):
    parsed = receipts.contract.parse(record)
    return receipts.contract.build(parsed._replace(extensions=tuple(change(parsed.extensions))))
