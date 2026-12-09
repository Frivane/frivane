"""Own Server in the signed product bundle.

A product bundle without the provision dylib and the two sealed server
packages is refused. The same bundle with them, placed where the Own Server
window loads them, is accepted. Packing reads GLIBC from the ELF version
requirement, and the dylib is signed before the host.
"""
import datetime
import hashlib
import json
import os
import pathlib
import plistlib
import subprocess
import sys
import tempfile
import unittest


PACKAGE = pathlib.Path(__file__).resolve().parents[1]
ROOT = PACKAGE.parents[2]
SCRIPT = PACKAGE / "assemble-unsigned.py"
PIPELINE = PACKAGE / "packaging" / "pipeline.py"
PIPELINE_SH = PACKAGE / "packaging" / "build-sign-notarize.sh"
INSTALLER = ROOT / "aegis-provision" / "installer" / "install-own-server.py"
TEAM = "ABCDE12345"
APP = "dev.aegis.macos"
PROVIDER = APP + ".PacketTunnel"
GROUP = "group." + TEAM + ".dev.aegis.macos"
PUB = "ab" * 32
SHT_GNU_VERNEED = 0x6FFFFFFE


def isolated_env(root):
    env = dict(os.environ)
    env["AEGIS_PACKAGING_LEDGER"] = str(pathlib.Path(root) / "ledger")
    env["AEGIS_INSTALLED_APP"] = str(pathlib.Path(root) / "Applications" / "Frivane.app")
    for key in ("AEGIS_SIGN_IDENTITY", "AEGIS_PACKAGING_ARTIFACTS", "AEGIS_CAPTURE_WINDOW"):
        env.pop(key, None)
    return env


def pipeline(*args):
    return subprocess.run([sys.executable, "-I", "-B", str(PIPELINE), *map(str, args)],
                          check=False, capture_output=True, text=True)


def sha256_file(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def macho(path):
    path.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 32)


def elf64(versions, decoy=b""):
    """Little-endian ELF64 whose only GLIBC requirements are `versions`.

    `decoy` is stored in the string table and again after the section
    headers. Nothing in SHT_GNU_verneed points at it.
    """
    dynstr = bytearray(b"\0")

    def add(text):
        offset = len(dynstr)
        dynstr.extend(text.encode("ascii") + b"\0")
        return offset

    add("libc.so.6")
    names = [add("GLIBC_" + version) for version in versions]
    if decoy:
        dynstr.extend(decoy)
    blob = bytearray(16 + 16 * len(names))
    blob[0:2] = (1).to_bytes(2, "little")
    blob[2:4] = len(names).to_bytes(2, "little")
    blob[4:8] = (1).to_bytes(4, "little")
    blob[8:12] = (16).to_bytes(4, "little")
    for index, name in enumerate(names):
        at = 16 + index * 16
        blob[at + 8:at + 12] = name.to_bytes(4, "little")
        step = 16 if index + 1 < len(names) else 0
        blob[at + 12:at + 16] = step.to_bytes(4, "little")
    dyn_off = 64
    ver_off = dyn_off + len(dynstr)
    shoff = ver_off + len(blob)

    def shdr(sh_type, offset, size, link=0):
        raw = bytearray(64)
        raw[4:8] = sh_type.to_bytes(4, "little")
        raw[24:32] = offset.to_bytes(8, "little")
        raw[32:40] = size.to_bytes(8, "little")
        raw[40:44] = link.to_bytes(4, "little")
        return raw

    sections = b"".join((
        shdr(0, 0, 0),
        shdr(3, dyn_off, len(dynstr)),
        shdr(SHT_GNU_VERNEED, ver_off, len(blob), link=1),
    ))
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1
    header[6] = 1
    header[16:18] = (3).to_bytes(2, "little")
    header[18:20] = (62).to_bytes(2, "little")
    header[20:24] = (1).to_bytes(4, "little")
    header[40:48] = shoff.to_bytes(8, "little")
    header[52:54] = (64).to_bytes(2, "little")
    header[58:60] = (64).to_bytes(2, "little")
    header[60:62] = (3).to_bytes(2, "little")
    return bytes(header) + bytes(dynstr) + bytes(blob) + sections + b"GLIBC_2.99\0"


def elf64_without_verneed():
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2
    header[5] = 1
    header[40:48] = (64).to_bytes(8, "little")
    header[52:54] = (64).to_bytes(2, "little")
    header[58:60] = (64).to_bytes(2, "little")
    header[60:62] = (1).to_bytes(2, "little")
    return bytes(header) + bytes(64)


class GlibcCeilingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-own-glibc-")
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)

    def check(self, blob, ceiling="2.35"):
        path = self.root / "server"
        path.write_bytes(blob)
        return pipeline("check-glibc", "--binary", path, "--ceiling", ceiling)

    def test_requirement_at_the_ceiling_passes_and_a_higher_string_does_not_count(self):
        allowed = self.check(elf64(["2.35"], decoy=b"GLIBC_2.38\0"))
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertEqual(allowed.stdout.strip(), "2.35")
        refused = self.check(elf64(["2.17", "2.36"]))
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("GLIBC_2.36 exceeds 2.35", refused.stderr)

    def test_no_version_requirement_is_none_and_a_non_elf_is_refused(self):
        none = self.check(elf64_without_verneed())
        self.assertEqual(none.returncode, 0, none.stderr)
        self.assertEqual(none.stdout.strip(), "none")
        big = bytearray(elf64(["2.17"]))
        big[5] = 2
        endian = self.check(bytes(big))
        self.assertNotEqual(endian.returncode, 0)
        self.assertIn("not little-endian", endian.stderr)
        other = self.check(b"not an elf")
        self.assertNotEqual(other.returncode, 0)
        self.assertIn("not an ELF", other.stderr)
        short = self.check(b"\x7fELF\x02\x01" + b"\x00" * 20)
        self.assertNotEqual(short.returncode, 0)
        self.assertIn("truncated", short.stderr)


class BundlePlacementTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-own-place-")
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.host = self.root / "host"
        self.provider = self.root / "provider"
        macho(self.host)
        macho(self.provider)

    def assemble(self, output, extra):
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--output", str(output),
             "--host-binary", str(self.host), "--provider-binary", str(self.provider),
             "--app-id", APP, "--provider-id", PROVIDER, "--app-group", GROUP,
             "--team-id", TEAM, "--product", "--bundle-version", "7",
             "--short-version", "0.2.0", *extra],
            check=False, capture_output=True, text=True)

    def test_product_bundle_without_the_dylib_is_refused_and_with_it_is_sealed(self):
        bare = self.root / "bare"
        refused_assemble = self.assemble(bare, [])
        self.assertEqual(refused_assemble.returncode, 0, refused_assemble.stderr)
        app = bare / "Frivane.app"
        refused = pipeline("check-own-server", "--bundle", app)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("missing Contents/Frameworks/libaegis_provision.dylib", refused.stderr)
        self.assertFalse((app / "Contents/Frameworks/libaegis_provision.dylib").exists())

        dylib = self.root / "libaegis_provision.dylib"
        macho(dylib)
        packages = []
        for name in ("own-server-x86_64.aegis", "own-server-aarch64.aegis"):
            path = self.root / name
            path.write_bytes(b"AEGISOWN1\n" + name.encode())
            packages.append(path)
        pub = self.root / "own-server.pub"
        pub.write_text(PUB + "\n")
        sealed = self.root / "sealed"
        accepted_assemble = self.assemble(sealed, [
            "--provision-dylib", str(dylib),
            "--own-server-x86_64", str(packages[0]),
            "--own-server-aarch64", str(packages[1]),
            "--own-server-pub", str(pub),
        ])
        self.assertEqual(accepted_assemble.returncode, 0, accepted_assemble.stderr)
        app = sealed / "Frivane.app"
        missing_cli = pipeline("check-own-server", "--bundle", app)
        self.assertNotEqual(missing_cli.returncode, 0)
        self.assertIn("requires --provision-cli", missing_cli.stderr)
        cli = self.root / "provision-cli"
        cli.write_text("#!/bin/sh\nexit 0\n")
        cli.chmod(0o755)
        accepted = pipeline("check-own-server", "--bundle", app, "--provision-cli", cli)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertIn("signatures", accepted.stdout)
        bad = self.root / "bad-provision-cli"
        bad.write_text("#!/bin/sh\necho refused >&2\nexit 1\n")
        bad.chmod(0o755)
        unsigned = pipeline("check-own-server", "--bundle", app, "--provision-cli", bad)
        self.assertNotEqual(unsigned.returncode, 0)
        self.assertIn("unsigned", unsigned.stderr)
        placed = app / "Contents/Frameworks/libaegis_provision.dylib"
        self.assertEqual(placed.read_bytes()[:4], b"\xcf\xfa\xed\xfe")
        self.assertFalse((app / "Contents/MacOS/libaegis_provision.dylib").exists())
        for name in ("own-server-x86_64.aegis", "own-server-aarch64.aegis"):
            self.assertTrue((app / "Contents/Resources" / name).read_bytes().startswith(b"AEGISOWN1\n"))
        self.assertEqual((app / "Contents/Resources/own-server.pub").read_bytes().strip().decode(), PUB)
        manifest = json.loads((sealed / "assembly.json").read_text())
        self.assertEqual(manifest["provision_dylib"], "Contents/Frameworks/libaegis_provision.dylib")
        self.assertEqual(manifest["own_server_pub"], PUB)
        loader = (PACKAGE / "src/own_server_load.rs").read_text()
        self.assertIn('"Contents/MacOS/libaegis_provision.dylib"', loader)
        self.assertIn('"Contents/Frameworks/libaegis_provision.dylib"', loader)
        self.assertIn('"own-server-x86_64.aegis"', loader)
        self.assertIn('"own-server-aarch64.aegis"', loader)


@unittest.skipUnless(sys.platform == 'darwin', 'macOS packaging shell required')
class ShellOwnServerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-own-shell-")
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.artifacts = self.root / "artifacts"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.cert = b"developer-id-leaf-for-own-server"
        self.signer = hashlib.sha1(self.cert).hexdigest().upper()
        (self.bin / "security").write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = find-identity ]; then\n"
            f"  printf '  1) {self.signer} \"Developer ID Application: Test ({TEAM})\"\\n'\n"
            "  printf '     1 valid identities found\\n'\n"
            "  exit 0\n"
            "fi\n"
            "if [ \"$1\" = cms ] && [ \"$2\" = -D ] && [ \"$3\" = -i ]; then\n"
            "  cat \"$4\"\n"
            "  exit 0\n"
            "fi\n"
            "echo \"unexpected security invocation: $*\" >&2\n"
            "exit 97\n"
        )
        os.chmod(self.bin / "security", 0o755)
        self.host_profile = self.profile("host")
        self.provider_profile = self.profile("provider")
        self.host = self.root / "host"
        self.provider = self.root / "provider"
        macho(self.host)
        macho(self.provider)
        self.dylib = self.root / "libaegis_provision.dylib"
        macho(self.dylib)
        self.packages = []
        for name in ("own-server-x86_64.aegis", "own-server-aarch64.aegis"):
            path = self.root / name
            path.write_bytes(b"AEGISOWN1\n" + name.encode())
            self.packages.append(path)
        self.pub = self.root / "own-server.pub"
        self.pub.write_text(PUB + "\n")

    def profile(self, role):
        ident = APP if role == "host" else PROVIDER
        entitlements = {
            "com.apple.application-identifier": TEAM + "." + ident,
            "com.apple.developer.team-identifier": TEAM,
            "com.apple.developer.networking.networkextension": [
                "content-filter-provider-systemextension",
                "packet-tunnel-provider-systemextension",
            ],
            "com.apple.security.application-groups": [GROUP],
        }
        if role == "host":
            entitlements["com.apple.developer.system-extension.install"] = True
        path = self.root / f"{role}.plist"
        path.write_bytes(plistlib.dumps({
            "Entitlements": entitlements, "TeamIdentifier": [TEAM], "Platform": ["OSX"],
            "ProvisionsAllDevices": True, "UUID": "00000000-0000-0000-0000-000000000001",
            "Name": "own-server-fixture", "ExpirationDate": datetime.datetime(2044, 10, 8),
            "DeveloperCertificates": [self.cert],
        }))
        return path

    def env(self):
        env = isolated_env(self.root)
        env["PATH"] = str(self.bin) + os.pathsep + env["PATH"]
        return env

    def script(self, *args, env=None):
        return subprocess.run(["/bin/bash", str(PIPELINE_SH), *map(str, args)],
                              check=False, capture_output=True, text=True, env=env or self.env())

    def assemble(self, version, *extra, env=None):
        return self.script(
            "--stages", "assemble", "--version", version,
            "--artifacts-dir", self.artifacts,
            "--own-server-build-number", "1",
            "--host-profile", self.host_profile, "--provider-profile", self.provider_profile,
            "--identity", self.signer,
            "--host-binary", self.host, "--provider-binary", self.provider, *extra, env=env)

    def receipt(self):
        found = list((self.artifacts / "receipts").glob("*.json"))
        self.assertEqual(len(found), 1)
        return json.loads(found[0].read_text())

    def test_real_assemble_refuses_without_the_dylib_and_seals_it_when_present(self):
        refused = self.assemble("90")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("product assemble requires --provision-dylib", refused.stderr)
        bare_packages = self.assemble(
            "90b", "--provision-dylib", self.dylib,
            "--own-server-x86_64", self.packages[0],
            "--own-server-aarch64", self.packages[1],
            "--own-server-pub", self.pub)
        self.assertNotEqual(bare_packages.returncode, 0)
        self.assertIn("AEGIS_ALLOW_PREPACKED_OWN_SERVER", bare_packages.stderr)
        self.artifacts = self.root / "artifacts-no-cli"
        allowed = self.env()
        allowed["AEGIS_ALLOW_PREPACKED_OWN_SERVER"] = "1"
        no_cli = self.assemble(
            "91", "--provision-dylib", self.dylib,
            "--own-server-x86_64", self.packages[0],
            "--own-server-aarch64", self.packages[1],
            "--own-server-pub", self.pub, env=allowed)
        self.assertNotEqual(no_cli.returncode, 0)
        self.assertIn("requires the aegis-provision binary", no_cli.stderr)
        cli = self.root / "aegis-provision"
        cli.write_text("#!/bin/sh\nexit 0\n")
        cli.chmod(0o755)
        self.artifacts = self.root / "artifacts-sealed"
        sealed = self.assemble(
            "92", "--provision-dylib", self.dylib, "--provision-cli", cli,
            "--own-server-x86_64", self.packages[0],
            "--own-server-aarch64", self.packages[1],
            "--own-server-pub", self.pub, env=allowed)
        self.assertEqual(sealed.returncode, 0, sealed.stderr + sealed.stdout)
        data = self.receipt()
        self.assertEqual(data["own_server_pub"], PUB)
        self.assertEqual(data["own_server_packages"], "prepacked")
        self.assertEqual(len(data["own_server_x86_64_sha256"]), 64)
        self.assertEqual(len(data["own_server_aarch64_sha256"]), 64)
        self.assertEqual(len(data["provision_dylib_sha256"]), 64)
        app = pathlib.Path(data["run_dir"]) / "bundle/Frivane.app"
        self.assertTrue((app / "Contents/Frameworks/libaegis_provision.dylib").is_file())
        signed = self.script("--stages", "sign", "--dry-run", "--run-dir", data["run_dir"],
                             "--identity", self.signer, "--provision-cli", cli)
        self.assertEqual(signed.returncode, 0, signed.stderr)
        text = signed.stdout
        dylib_at = text.index("libaegis_provision.dylib")
        provider_at = text.index("provider.entitlements")
        host_at = text.index("host.entitlements")
        self.assertLess(dylib_at, provider_at)
        self.assertLess(provider_at, host_at)
        dylib_line = next(line for line in text.splitlines() if "libaegis_provision.dylib" in line)
        self.assertIn("--options runtime", dylib_line)
        self.assertIn("--timestamp", dylib_line)
        self.assertIn("dev.aegis.macos.provision", dylib_line)
        notarize = self.script("--stages", "notarize", "--run-dir", data["run_dir"], env=allowed)
        self.assertNotEqual(notarize.returncode, 0)
        self.assertIn("prepacked own-server packages", notarize.stderr)

    def test_build_dry_run_keeps_the_host_cargo_line_and_adds_an_offline_provision_build(self):
        dry = self.script("--stages", "build", "--dry-run", "--artifacts-dir", self.artifacts)
        self.assertEqual(dry.returncode, 0, dry.stderr)
        cargo = [line for line in dry.stdout.splitlines() if " cargo build " in line]
        self.assertEqual(len(cargo), 2, dry.stdout)
        host, provision = cargo
        self.assertIn("--bin aegis-ne-host --bin aegis-ne-provider", host)
        self.assertNotIn("--offline", host)
        self.assertIn("nice -n 10 rustup run 1.97.1 cargo build --locked --release -j 4", host)
        self.assertIn("--offline --locked", provision)
        self.assertIn("-p aegis-provision", provision)
        self.assertIn(str(ROOT / "Cargo.toml"), provision)
        self.assertIn(str(PACKAGE / "target"), provision)

    def pack_cli(self, marker, verify=True):
        path = self.root / "aegis-provision"
        path.write_text(
            "#!" + sys.executable + "\n"
            "import pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "def flag(name):\n"
            "    return args[args.index(name) + 1]\n"
            "cmd = args[0] if args else ''\n"
            "if cmd == 'pack':\n"
            "    if pathlib.Path(flag('--key')).read_bytes() == b'mismatch':\n"
            "        raise SystemExit('pub does not match key')\n"
            "    flag('--pub')\n"
            "    arch = flag('--arch')\n"
            "    out = pathlib.Path(flag('--output'))\n"
            "    out.write_bytes(b'AEGISOWN1\\n' + arch.encode() + b'\\n')\n"
            f"    pathlib.Path({str(marker)!r}).open('a').write(arch + '\\n')\n"
            "elif cmd == 'verify':\n"
            f"    if not {verify}:\n"
            "        raise SystemExit('signature')\n"
            "    raw = pathlib.Path(flag('--package')).read_bytes()\n"
            "    if not raw.startswith(b'AEGISOWN1\\n') or not pathlib.Path(flag('--pub')).is_file():\n"
            "        raise SystemExit('signature')\n"
            "else:\n"
            "    raise SystemExit('expected pack or verify')\n"
        )
        path.chmod(0o755)
        return path

    def lab_key(self, body=b"lab-key-not-in-git"):
        key = self.root / "lab.key"
        key.write_bytes(body)
        key.chmod(0o600)
        return key

    def test_pack_uses_the_current_installer_and_records_glibc_and_the_pubkey(self):
        marker = self.root / "packed.log"
        cli = self.pack_cli(marker)
        key = self.lab_key()
        x86 = self.root / "server-x86"
        arm = self.root / "server-arm"
        x86.write_bytes(elf64(["2.35"], decoy=b"GLIBC_2.38\0"))
        arm.write_bytes(elf64(["2.34"]))
        packed = self.assemble(
            "92", "--provision-dylib", self.dylib, "--provision-cli", cli,
            "--pack-key", key, "--pack-pub", self.pub,
            "--server-x86_64", x86, "--server-aarch64", arm)
        self.assertEqual(packed.returncode, 0, packed.stderr + packed.stdout)
        data = self.receipt()
        self.assertEqual(data["own_server_pub"], PUB)
        self.assertEqual(data["own_server_packages"], "packed")
        self.assertEqual(data["server_x86_64_glibc"], "2.35")
        self.assertEqual(data["server_aarch64_glibc"], "2.34")
        self.assertEqual(data["installer_source_sha256"], sha256_file(INSTALLER))
        self.assertNotIn("lab.key", json.dumps(data))
        app = pathlib.Path(data["run_dir"]) / "bundle/Frivane.app"
        self.assertEqual((app / "Contents/Resources/own-server-x86_64.aegis").read_bytes(),
                         b"AEGISOWN1\nx86_64\n")
        self.assertEqual((app / "Contents/Resources/own-server-aarch64.aegis").read_bytes(),
                         b"AEGISOWN1\naarch64\n")
        self.assertEqual(marker.read_text().split(), ["x86_64", "aarch64"])
        self.assertNotEqual((app / "Contents/Resources/own-server-x86_64.aegis").read_bytes(),
                            x86.read_bytes())

    def test_a_key_inside_the_checkout_and_a_newer_glibc_are_refused_before_pack(self):
        marker = self.root / "must-not-pack.log"
        cli = self.pack_cli(marker)
        x86 = self.root / "server-x86"
        arm = self.root / "server-arm"
        x86.write_bytes(elf64(["2.35"]))
        arm.write_bytes(elf64(["2.34"]))
        inside = self.assemble(
            "93", "--provision-dylib", self.dylib, "--provision-cli", cli,
            "--pack-key", ROOT / "Cargo.toml", "--pack-pub", self.pub,
            "--server-x86_64", x86, "--server-aarch64", arm)
        self.assertNotEqual(inside.returncode, 0)
        self.assertIn("pack key must live outside the git checkout", inside.stderr)
        self.assertFalse(marker.exists())
        newer = self.root / "newer"
        newer.mkdir()
        key = newer / "lab.key"
        key.write_bytes(b"lab-key")
        key.chmod(0o600)
        x86.write_bytes(elf64(["2.36"]))
        refused = self.assemble(
            "94", "--provision-dylib", self.dylib, "--provision-cli", cli,
            "--pack-key", key, "--pack-pub", self.pub,
            "--server-x86_64", x86, "--server-aarch64", arm)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("GLIBC_2.36 exceeds 2.35", refused.stderr)
        self.assertIn("x86_64 server exceeds GLIBC 2.35", refused.stderr)
        self.assertFalse(marker.exists())

    def test_a_pack_key_other_than_0600_and_a_bad_signature_are_refused(self):
        marker = self.root / "must-not-pack.log"
        cli = self.pack_cli(marker)
        x86 = self.root / "server-x86"
        arm = self.root / "server-arm"
        x86.write_bytes(elf64(["2.35"]))
        arm.write_bytes(elf64(["2.34"]))
        loose = self.root / "loose.key"
        loose.write_bytes(b"lab-key")
        loose.chmod(0o644)
        mode = self.assemble(
            "95", "--provision-dylib", self.dylib, "--provision-cli", cli,
            "--pack-key", loose, "--pack-pub", self.pub,
            "--server-x86_64", x86, "--server-aarch64", arm)
        self.assertNotEqual(mode.returncode, 0)
        self.assertIn("mode 0600", mode.stderr)
        self.assertFalse(marker.exists())
        self.artifacts = self.root / "artifacts-mismatch"
        mismatch_key = self.lab_key(b"mismatch")
        mismatch = self.assemble(
            "96", "--provision-dylib", self.dylib, "--provision-cli", cli,
            "--pack-key", mismatch_key, "--pack-pub", self.pub,
            "--server-x86_64", x86, "--server-aarch64", arm)
        self.assertNotEqual(mismatch.returncode, 0)
        self.assertIn("pub does not match key", mismatch.stderr)
        self.assertFalse(marker.exists())
        self.artifacts = self.root / "artifacts-verify"
        cli = self.pack_cli(marker, verify=False)
        key = self.lab_key()
        unverified = self.assemble(
            "97", "--provision-dylib", self.dylib, "--provision-cli", cli,
            "--pack-key", key, "--pack-pub", self.pub,
            "--server-x86_64", x86, "--server-aarch64", arm)
        self.assertNotEqual(unverified.returncode, 0)
        self.assertIn("failed public-key verification", unverified.stderr)


class CheckBuiltTests(unittest.TestCase):
    def test_an_unchanged_hash_is_current_and_a_missing_file_is_not(self):
        with tempfile.TemporaryDirectory(prefix="aegis-built-") as temp:
            root = pathlib.Path(temp)
            binary = root / "aegis-provision"
            binary.write_bytes(b"already-current")
            os.utime(binary, (1_000, 1_000))
            before = hashlib.sha256(binary.read_bytes()).hexdigest()
            kept = pipeline("check-built", "--binary", str(binary), "--before", before)
            self.assertEqual(kept.returncode, 0, kept.stderr)
            self.assertTrue(kept.stdout.startswith("unchanged "))
            self.assertEqual(binary.stat().st_mtime, 1_000)
            binary.write_bytes(b"rewritten-by-cargo")
            rewritten = pipeline("check-built", "--binary", str(binary), "--before", before)
            self.assertEqual(rewritten.returncode, 0, rewritten.stderr)
            self.assertTrue(rewritten.stdout.startswith("rewritten "))
            created = pipeline(
                "check-built", "--binary", str(binary), "--before", "missing")
            self.assertEqual(created.returncode, 0, created.stderr)
            self.assertTrue(created.stdout.startswith("created "))
            missing = pipeline(
                "check-built", "--binary", str(root / "absent"), "--before", "missing")
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("did not produce a fresh", missing.stderr)
            link = root / "link"
            link.symlink_to(binary)
            linked = pipeline("check-built", "--binary", str(link), "--before", before)
            self.assertNotEqual(linked.returncode, 0)


if __name__ == "__main__":
    unittest.main()
