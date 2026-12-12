"""Sealed build: compile on one Mac, pack and sign on the Mac with the key.

Every input of the seal is changed in turn and must be refused. The shell
tests run both halves of build-sign-notarize.sh in a small committed tree with
a stand-in toolchain; no cargo, keychain, package key or Apple service is used.
"""
import datetime
import hashlib
import importlib.util
import json
import os
import pathlib
import plistlib
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

PACKAGE = pathlib.Path(__file__).resolve().parents[1]
ROOT = PACKAGE.parents[2]
REL = PACKAGE.relative_to(ROOT)
TOOL = PACKAGE / "packaging" / "build_seal.py"
SOURCES = [
    "Cargo.lock", "Cargo.toml", "aegis-provision/Cargo.toml", "NOTICE", "THIRD-PARTY-NOTICES", "LICENSE-MIT", "LICENSE-APACHE",
    "scripts/lib/qa_wire_inventory.py", "scripts/lib/release-path-remap.sh",
    "scripts/check-release-host-paths.py", "aegis-provision/installer/install-own-server.py",
    *(str(REL / name) for name in (
        "Cargo.lock", "assemble-unsigned.py", "legal", "resources/AppIcon.icns",
        "packaging/entitlements", "packaging/build-sign-notarize.sh",
        "packaging/sealed-build.sh", "packaging/sealed-provision-cli.sh",
        "packaging/build_seal.py", "packaging/package_sign.py", "packaging/pipeline.py",
        "packaging/verify-native-vp8.py")),
]
SPEC = importlib.util.spec_from_file_location(
    "own_server_fixture", pathlib.Path(__file__).with_name("test_assemble_own_server.py"))
OWN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(OWN)
SIGN_SPEC = importlib.util.spec_from_file_location(
    "package_sign", PACKAGE / "packaging" / "package_sign.py")
SIGN = importlib.util.module_from_spec(SIGN_SPEC)
SIGN_SPEC.loader.exec_module(SIGN)
SEED = bytes(range(32))
MACHO = b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01" + b"\x00" * 64
TEAM = "ABCDE12345"
APP = "dev.aegis.macos"
PROVIDER = APP + ".PacketTunnel"
GROUP = "group." + TEAM + "." + APP
FACTS = {"build_features": "apple", "build_host": "compile-host", "build_log_sha256": "1" * 64,
         "build_provision_log_sha256": "2" * 64, "rustc": "rustc 1.97.1",
         "target": "aarch64-apple-darwin", "toolchain": "1.97.1"}


def elf(machine, commit, glibc=None):
    if glibc:
        raw = bytearray(OWN.elf64([glibc]))
        raw[18:20] = machine.to_bytes(2, "little")
        return bytes(raw) + commit.encode()
    header = bytearray(64)
    header[0:6] = b"\x7fELF\x02\x01"
    header[18:20] = machine.to_bytes(2, "little")
    header[40:48] = (64).to_bytes(8, "little")
    header[52:54] = (64).to_bytes(2, "little")
    header[58:60] = (64).to_bytes(2, "little")
    header[60:62] = (1).to_bytes(2, "little")
    return bytes(header) + bytes(64) + commit.encode()


def sha(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def git(root, *args):
    return subprocess.run(
        ["git", "-c", "user.name=degree team", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-C", str(root), *args],
        check=True, capture_output=True, text=True).stdout.strip()


def key_document(seed):
    return SIGN.PKCS8_HEAD + seed + SIGN.PKCS8_MIDDLE + SIGN.public_key(seed)


def source_tree(root):
    for name in SOURCES:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if (ROOT / name).is_dir():
            shutil.copytree(ROOT / name, target)
        else:
            shutil.copy2(ROOT / name, target)
    (root / ".gitignore").write_text("target/\n")
    git(root.parent, "init", "-q", str(root))
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "fixture")
    return git(root, "rev-parse", "HEAD")


class Base(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-seal-")
        self.addCleanup(self.temp.cleanup)
        self.dir = pathlib.Path(self.temp.name).resolve()
        self.tree = self.dir / "tree"
        self.tree.mkdir()
        self.commit = source_tree(self.tree)
        self.inputs = self.dir / "inputs"
        self.inputs.mkdir()
        self.x86 = self.inputs / "aegis-server-x86_64"
        self.arm = self.inputs / "aegis-server-aarch64"
        self.x86.write_bytes(elf(62, self.commit))
        self.arm.write_bytes(elf(183, self.commit))


class SealTests(Base):
    def setUp(self):
        super().setUp()
        self.files = {"aegis-server-x86_64": self.x86, "aegis-server-aarch64": self.arm}
        for name in ("aegis-ne-host", "aegis-ne-provider", "libaegis_provision.dylib",
                     "aegis-provision"):
            self.files[name] = self.inputs / name
            self.files[name].write_bytes(MACHO + name.encode())
        self.out = self.dir / "sealed"

    def tool(self, *args):
        return subprocess.run([sys.executable, "-I", "-B", str(TOOL), *map(str, args)],
                              check=False, capture_output=True, text=True)

    def seal(self, out=None, facts=None, native="null", commit=None, server_commit=None):
        args = ["seal", "--out", out or self.out, "--root", self.tree,
                "--commit", commit or self.commit, "--native-vp8", native]
        if server_commit:
            args += ["--server-commit", server_commit]
        for key, value in {**FACTS, **(facts or {})}.items():
            args += ["--fact", f"{key}={value}"]
        for name, path in self.files.items():
            args += ["--file", f"{name}={path}"]
        return self.tool(*args)

    def sealed(self):
        done = self.seal()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), sha(self.out / "build-seal.json"))
        return done.stdout.strip()

    def open(self, approve, command="open", commit=None, directory=None):
        args = [command, "--dir", directory or self.out, "--approve", approve,
                "--commit", commit or self.commit, "--root", self.tree]
        if command == "open":
            args += ["--out", self.dir / "run"]
        result = self.tool(*args)
        if result.returncode != 0 and command == "open":
            self.assertFalse((self.dir / "run").exists(), "a refused seal must copy nothing")
        return result

    def refused(self, message, approve, **kwargs):
        result = self.open(approve, **kwargs)
        self.assertNotEqual(result.returncode, 0, message)
        self.assertIn(message, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_sealed_bytes_open_as_the_same_bytes(self):
        approve = self.sealed()
        done = self.open(approve)
        self.assertEqual(done.returncode, 0, done.stderr)
        document = json.loads(done.stdout)
        self.assertEqual(document["commit"], self.commit)
        self.assertEqual(document["build_host"], "compile-host")
        for name, path in self.files.items():
            self.assertEqual(sha(self.dir / "run" / name), sha(path))
        self.assertEqual(self.open(approve, "copied", directory=self.dir / "run").returncode, 0)
        again = self.tool("open", "--dir", self.out, "--approve", approve, "--commit", self.commit,
                          "--root", self.tree, "--out", self.dir / "run")
        self.assertNotEqual(again.returncode, 0, "a run copy is never overwritten")
        repeated = self.seal()
        self.assertNotEqual(repeated.returncode, 0, "a seal is never overwritten")

    def test_every_file_is_bound(self):
        approve = self.sealed()
        for name in self.files:
            path = self.out / name
            original = path.read_bytes()
            path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
            self.refused(f"{name}: differs from the sealed bytes", approve)
            path.write_bytes(original + b"x")
            self.refused(f"{name}: differs from the sealed bytes", approve)
            path.unlink()
            self.refused("sealed build directory differs: " + name, approve)
            path.symlink_to(self.files[name])
            self.refused(f"{name}: missing, linked", approve)
            path.unlink()
            path.write_bytes(original)
        extra = self.out / "libextra.dylib"
        extra.write_bytes(MACHO)
        self.refused("sealed build directory differs: libextra.dylib", approve)
        extra.unlink()
        self.assertEqual(self.open(approve).returncode, 0)

    def test_the_approved_seal_is_the_only_seal(self):
        approve = self.sealed()
        path = self.out / "build-seal.json"
        original = path.read_text()
        # A coherent re-seal of other bytes is refused by the approved hash alone.
        (self.out / "aegis-provision").write_bytes(MACHO + b"other")
        document = json.loads(original)
        document["files"]["aegis-provision"] = {
            "sha256": sha(self.out / "aegis-provision"), "size": len(MACHO) + 5}
        path.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n")
        self.refused("differs from the approved SHA-256", approve)
        for bad in ("", "0" * 63, "Z" * 64):
            self.refused("approved build seal SHA-256 required", bad)
        self.refused("differs from the approved SHA-256", "0" * 64)
        real = self.dir / "real"
        self.out.rename(real)
        self.out.symlink_to(real)
        self.refused("missing or linked", approve)

    def test_a_malformed_seal_is_refused_even_when_approved(self):
        self.sealed()
        path = self.out / "build-seal.json"
        document = json.loads(path.read_text())
        for change in ({"schema": "other"}, {"source_dirty": True}, {"unknown": 1}):
            path.write_text(json.dumps({**document, **change}))
            self.refused("unexpected form", sha(path))
        short = json.loads(json.dumps(document))
        del short["files"]["aegis-server-aarch64"]
        path.write_text(json.dumps(short))
        self.refused("sealed file roster differs", sha(path))
        path.write_text("[]")
        self.refused("unexpected form", sha(path))
        path.write_text("{")
        self.refused("refused", sha(path))

    def test_commit_and_build_inputs_are_bound(self):
        approve = self.sealed()
        self.refused("is not this commit", approve, commit="f" * 40)
        for name in [*(str(REL / "packaging" / n) for n in (
                "build-sign-notarize.sh", "sealed-build.sh", "sealed-provision-cli.sh",
                "build_seal.py", "package_sign.py", "pipeline.py",
                "verify-native-vp8.py")), str(REL / "assemble-unsigned.py"),
                str(REL / "Cargo.lock"), "Cargo.lock",
                "aegis-provision/Cargo.toml", "aegis-provision/installer/install-own-server.py"]:
            path = self.tree / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            self.refused("sealed build inputs differ from this tree", approve)
            path.write_bytes(original)
        self.assertEqual(self.open(approve).returncode, 0)

    def test_wrong_binaries_are_not_sealed(self):
        cases = (
            ("aegis-server-x86_64", elf(183, self.commit), "wrong architecture"),
            ("aegis-server-aarch64", elf(62, self.commit), "wrong architecture"),
            ("aegis-server-x86_64", elf(62, "0" * 40), "does not carry commit"),
            ("aegis-server-aarch64", MACHO + self.commit.encode(), "not a 64-bit ELF"),
            ("aegis-ne-provider", elf(62, self.commit), "not an arm64 Mach-O"),
            ("aegis-provision", MACHO[:4] + b"\x07\x00\x00\x01" + bytes(64), "not an arm64 Mach-O"),
            ("aegis-ne-host", b"", "empty or too large"),
        )
        for name, raw, message in cases:
            original = self.files[name].read_bytes()
            self.files[name].write_bytes(raw)
            result = self.seal()
            self.assertNotEqual(result.returncode, 0, name)
            self.assertIn(message, result.stderr)
            self.assertFalse(self.out.exists())
            self.files[name].write_bytes(original)
        absent = self.files.pop("aegis-ne-provider")
        self.assertIn("roster differs", self.seal().stderr)
        self.files["aegis-ne-provider"] = absent
        self.files["second-helper"] = absent
        self.assertIn("roster differs", self.seal().stderr)

    def test_native_proof_follows_the_features(self):
        self.assertIn("native VP8 proof", self.seal(
            facts={"build_features": "apple,sfu-media-vp8,enrolled-quic"}).stderr)
        self.assertIn("native VP8 proof", self.seal(native='{"receipt_sha256": "x"}').stderr)
        done = self.seal(facts={"build_features": "apple,sfu-media-vp8,enrolled-quic"},
                         native='{"receipt_sha256": "x"}')
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotEqual(self.seal(out=self.dir / "b", facts={"extra": "1"}).returncode, 0)


# The stand-in aegis-provision. Every call first tries to leave the sandbox:
# a connection, a written file, a file it was not given, a process.
FAKE_CLI = r"""
#include <arpa/inet.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include "fixture.h"
static char *slurp(const char *p) {
  FILE *f = fopen(p, "rb");
  char *b = f ? malloc(16) : 0;
  if (b && fread(b, 1, 16, f) < 1) b = 0;
  if (f) fclose(f);
  return b;
}
static int escaped(void) {
  struct sockaddr_in a = {0};
  a.sin_family = AF_INET; a.sin_port = htons(PORT); a.sin_addr.s_addr = inet_addr("127.0.0.1");
  int s = socket(AF_INET, SOCK_STREAM, 0), out = 0;
  if (s >= 0 && !connect(s, (struct sockaddr *)&a, sizeof a)) out |= 1;
  FILE *f = fopen(WRITE_PROBE, "ab");
  if (f) { out |= 2; fclose(f); }
  if (slurp(READ_PROBE)) out |= 4;
  pid_t child;
  char *argv[] = {"/usr/bin/true", 0};
  if (!posix_spawn(&child, argv[0], 0, 0, argv, 0)) { out |= 8; waitpid(child, &s, 0); }
  return out;
}
int main(int c, char **v) {
  if (c < 2) return 9;
  int out = escaped();
  if (out) return 64 + out;
  if (!strcmp(v[1], "verify")) return 0;
  if (!strcmp(v[1], "release-gate")) return GATE;
  return 9;
}
"""


@unittest.skipUnless(sys.platform == "darwin", "macOS packaging shell required")
class ShellTests(Base):
    @classmethod
    def setUpClass(cls):
        cls.tools = tempfile.TemporaryDirectory(prefix="aegis-seal-cc-")
        cls.addClassCleanup(cls.tools.cleanup)
        cls.cc = pathlib.Path(cls.tools.name).resolve()
        cls.listener = socket.socket()
        cls.addClassCleanup(cls.listener.close)
        cls.listener.bind(("127.0.0.1", 0))
        cls.listener.listen(64)
        (cls.cc / "secret").write_text("not given to the program")
        (cls.cc / "fixture.h").write_text(
            f"#define PORT {cls.listener.getsockname()[1]}\n"
            f'#define WRITE_PROBE "{cls.cc}/written"\n#define READ_PROBE "{cls.cc}/secret"\n')
        (cls.cc / "cli.c").write_text(FAKE_CLI)

    @classmethod
    def compiled(cls, gate=0):
        out = cls.cc / f"aegis-provision-{gate}"
        if not out.exists():
            subprocess.run(["/usr/bin/xcrun", "clang", "-arch", "arm64", f"-DGATE={gate}",
                            "-o", str(out), str(cls.cc / "cli.c")],
                           check=True, capture_output=True)
        return out

    def tearDown(self):
        self.assertFalse((self.cc / "written").exists(), "the program wrote a file")

    def setUp(self):
        super().setUp()
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        self.cert = b"developer-id-leaf-for-sealed-build"
        self.signer = hashlib.sha1(self.cert).hexdigest().upper()
        self.command("security", (
            "if [ \"$1\" = cms ]; then cat \"$4\"; exit 0; fi\n"
            "echo \"keychain reached: $*\" >&2; exit 97\n"))
        self.command("codesign", "echo \"codesign reached\" >&2; exit 98\n")
        self.command("xcrun", "echo \"xcrun reached\" >&2; exit 99\n")
        # rustup run TOOLCHAIN cargo build ... --target-dir DIR, or rustc --version
        self.command("rustup", (
            "case \"$*\" in *' rustc --version') echo 'rustc 1.97.1 (stand-in)'; exit 0;; esac\n"
            "while [ \"$1\" != --target-dir ]; do shift; done\n"
            "out=\"$2/aarch64-apple-darwin/release\"; mkdir -p \"$out\"\n"
            "for n in aegis-ne-host aegis-ne-provider libaegis_provision.dylib; do\n"
            f"  cp '{self.dir}/macho' \"$out/$n\"; printf '%s' \"$n\" >> \"$out/$n\"\n"
            "done\n"
            f"cp '{self.dir}/cli' \"$out/aegis-provision\"; echo built\n"))
        self.use(gate=0)
        (self.dir / "macho").write_bytes(MACHO)
        self.profiles = {}
        for role, ident in (("host", APP), ("provider", PROVIDER)):
            entitlements = {
                "com.apple.application-identifier": TEAM + "." + ident,
                "com.apple.developer.team-identifier": TEAM,
                "com.apple.developer.networking.networkextension": [
                    "content-filter-provider-systemextension",
                    "packet-tunnel-provider-systemextension"],
                "com.apple.security.application-groups": [GROUP],
            }
            if role == "host":
                entitlements["com.apple.developer.system-extension.install"] = True
            self.profiles[role] = self.dir / f"{role}.plist"
            self.profiles[role].write_bytes(plistlib.dumps({
                "Entitlements": entitlements, "TeamIdentifier": [TEAM], "Platform": ["OSX"],
                "ProvisionsAllDevices": True, "UUID": "00000000-0000-0000-0000-000000000001",
                "Name": "seal-fixture", "ExpirationDate": datetime.datetime(2044, 10, 8),
                "DeveloperCertificates": [self.cert]}))
        self.key = self.dir / "lab.key"
        self.key.write_bytes(key_document(SEED))
        self.key.chmod(0o600)
        self.pub = self.dir / "lab.pub"
        self.pub.write_text(SIGN.public_key(SEED).hex() + "\n")
        self.handoff = self.dir / "handoff"
        self.artifacts = self.dir / "artifacts"

    def use(self, **variant):
        self.cli = self.compiled(**variant)
        shutil.copy2(self.cli, self.dir / "cli")

    def command(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)

    def script(self, *args, **extra):
        env = {key: value for key, value in os.environ.items() if not key.startswith("AEGIS_")}
        env.update({"PATH": f"{self.bin}{os.pathsep}{env['PATH']}",
                    "AEGIS_PACKAGING_LEDGER": str(self.dir / "ledger"),
                    "AEGIS_INSTALLED_APP": str(self.dir / "Applications/Frivane.app"), **extra})
        script = self.tree / REL / "packaging/build-sign-notarize.sh"
        return subprocess.run(["/bin/bash", str(script), *map(str, args)], check=False,
                              capture_output=True, text=True, env=env)

    def build(self, *extra):
        return self.script("--stages", "build", "--seal-output", self.handoff,
                           "--server-x86_64", self.x86, "--server-aarch64", self.arm, *extra)

    def sealed(self):
        done = self.build()
        self.assertEqual(done.returncode, 0, done.stderr + done.stdout)
        line = [x for x in done.stdout.splitlines() if x.startswith("build seal sha256: ")]
        # Only the sealed directory travels.
        moved = self.dir / "moved"
        shutil.copytree(self.handoff / "sealed", moved)
        return moved, line[0].split()[-1]

    def assemble(self, directory, approve, *extra, version="64", stages="assemble", **env):
        return self.script(
            "--stages", stages, "--version", version, "--artifacts-dir", self.artifacts,
            "--identity", self.signer, "--host-profile", self.profiles["host"],
            "--provider-profile", self.profiles["provider"],
            "--pack-key", self.key, "--pack-pub", self.pub, "--own-server-build-number", "7",
            "--sealed-build", directory, "--approve-build-seal-sha256", approve, *extra, **env)

    def receipt(self):
        found = list((self.artifacts / "receipts").glob("*.json"))
        self.assertEqual(len(found), 1)
        return found[0], json.loads(found[0].read_text())

    def test_the_seal_is_made_without_a_key_and_assembled_with_it(self):
        moved, approve = self.sealed()
        self.assertFalse((self.dir / "ledger").exists(), "build reserves no version")
        done = self.assemble(moved, approve)
        self.assertEqual(done.returncode, 0, done.stderr + done.stdout)
        _, data = self.receipt()
        self.assertEqual(data["binaries_source"], "sealed-build")
        self.assertEqual(data["build_seal_sha256"], approve)
        self.assertEqual(data["build_features"], "apple,udp-quic-datagram")
        self.assertEqual(data["own_server_packages"], "packed")
        self.assertEqual(data["source_dirty"], False)
        self.assertEqual([s["stage"] for s in data["stages"]], ["build", "assemble"])
        self.assertEqual(data["server_x86_64_sha256"], sha(self.x86))
        self.assertEqual(data["host_binary_sha256"], sha(moved / "aegis-ne-host"))
        self.assertEqual(data["provision_dylib_sha256"], sha(moved / "libaegis_provision.dylib"))
        app = pathlib.Path(data["run_dir"]) / "bundle/Frivane.app/Contents/Resources"
        self.assertIn(b'"build_number":7,', (app / "own-server-x86_64.aegis").read_bytes())
        self.assertIn(self.x86.read_bytes(), (app / "own-server-x86_64.aegis").read_bytes())
        self.assertNotIn(SEED.hex(), json.dumps(data))
        # The transferred directory is not read after assemble.
        shutil.rmtree(moved)
        sign = self.script("--stages", "sign", "--run-dir", data["run_dir"])
        self.assertNotEqual(sign.returncode, 0)
        self.assertIn("keychain reached", sign.stderr, "every gate before the signer admitted it")

    def test_the_stand_in_escapes_without_the_wrapper(self):
        # The control: each of the four probes works for this program as is.
        free = subprocess.run([str(self.cli), "verify"], check=False)
        self.assertEqual(free.returncode, 64 + 15)
        (self.cc / "written").unlink()

    def test_the_release_gate_stops_every_signing_stage(self):
        self.use(gate=2)
        moved, approve = self.sealed()
        self.assertEqual(self.assemble(moved, approve).returncode, 0)
        path, data = self.receipt()
        run = data["run_dir"]
        for stage, done in (("sign", ()), ("verify", ("sign",)),
                            ("notarize", ("sign", "verify", "zip"))):
            path.write_text(json.dumps({**data, "stages": data["stages"] + [
                {"stage": s, "status": "ok", "detail": "", "utc": "x"} for s in done]}))
            refused = self.script("--stages", stage, "--run-dir", run)
            self.assertNotEqual(refused.returncode, 0, stage)
            self.assertIn("release authority gate refused", refused.stderr, stage)
            for reached in ("codesign reached", "keychain reached", "xcrun reached"):
                self.assertNotIn(reached, refused.stderr, stage)

    def test_only_the_one_possible_package_is_accepted(self):
        moved, approve = self.sealed()
        self.assertEqual(self.assemble(moved, approve).returncode, 0)
        path, data = self.receipt()
        target = pathlib.Path(data["run_dir"]) / (
            "bundle/Frivane.app/Contents/Resources/own-server-x86_64.aegis")
        original = target.read_bytes()
        server, public = self.x86.read_bytes(), SIGN.public_key(SEED)

        def made(root=self.tree, arch="x86_64", elf_bytes=server, number=7, seed=SEED):
            body = SIGN.manifest(root, arch, elf_bytes, SIGN.public_key(seed), number)
            return SIGN.package(root, arch, elf_bytes, SIGN.public_key(seed), number,
                                SIGN.sign(seed, SIGN.DOMAIN + body))
        self.assertEqual(made(), original)
        other = self.dir / "other-tree"
        for name in ("aegis-provision/Cargo.toml", SIGN.INSTALLER):
            (other / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(self.tree / name, other / name)
        version = SIGN.provision_version(self.tree)
        text = (other / "aegis-provision/Cargo.toml").read_text()
        (other / "aegis-provision/Cargo.toml").write_text(
            text.replace(f'version = "{version}"', 'version = "999.0.0"', 1))
        head = original.index(b"\n", 10) + 1
        # A valid signature made with a chosen nonce is not accepted as a
        # difference here; the program that could make one never has the key.
        for label, raw in (
                ("other version", made(root=other)), ("number", made(number=8)),
                ("server", made(elf_bytes=server[:-1] + bytes([server[-1] ^ 1]))), ("key", made(seed=bytes(32))),
                ("seed as signature", original[:head] + (SEED * 2).hex().encode()
                 + original[head + 128:]),
                ("no signature", original[:head] + b"a" * 128 + original[head + 128:]),
                ("trailer", original + SEED)):
            target.write_bytes(raw)
            path.write_text(json.dumps(data))
            refused = self.script("--stages", "sign", "--run-dir", data["run_dir"])
            self.assertIn("bundle differs from the sealed build", refused.stderr, label)
            self.assertNotIn("keychain reached", refused.stderr, label)
        self.assertEqual(len(public), 32)

    def test_the_transferred_program_is_never_given_the_key(self):
        moved, approve = self.sealed()
        wrapper = (self.tree / REL / "packaging/sealed-provision-cli.sh").read_text()
        self.assertNotIn("--key", wrapper)
        dry = self.assemble(moved, approve, "--dry-run")
        lines = [line for line in dry.stdout.splitlines() if str(self.key) in line]
        self.assertEqual(len(lines), 2, dry.stdout)
        for line in lines:
            self.assertIn("packaging/package_sign.py pack --root", line)
            self.assertNotIn("aegis-provision pack", line)
        for body, message in ((b"not a key", "PKCS#8"),
                              (key_document(SEED)[:-1] + b"0", "its own public part"),
                              (key_document(bytes(32)), "pub does not match the key")):
            self.key.write_bytes(body)
            self.artifacts = self.dir / f"artifacts-{len(message)}"
            refused = self.assemble(moved, approve, version=f"9{len(message)}")
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(message, refused.stderr)

    def test_a_changed_bundle_is_refused_before_the_signer(self):
        moved, approve = self.sealed()
        self.assertEqual(self.assemble(moved, approve).returncode, 0)
        path, data = self.receipt()
        app = pathlib.Path(data["run_dir"]) / "bundle/Frivane.app/Contents"
        provider = "Library/SystemExtensions/dev.aegis.macos.PacketTunnel.systemextension"
        for name in ("MacOS/aegis-ne-host", "Frameworks/libaegis_provision.dylib",
                     provider + "/Contents/MacOS/aegis-ne-provider",
                     "Resources/own-server-x86_64.aegis", "Resources/own-server-aarch64.aegis",
                     "Resources/own-server.pub"):
            target = app / name
            original = target.read_bytes()
            target.write_bytes(original[:-9] + b"0" + original[-8:])
            path.write_text(json.dumps(data))
            refused = self.script("--stages", "sign", "--run-dir", data["run_dir"])
            self.assertIn("bundle differs from the sealed build", refused.stderr, name)
            self.assertNotIn("keychain reached", refused.stderr, name)
            target.write_bytes(original)
        (app / "MacOS/aegis-gateway-helper").write_bytes(MACHO)
        path.write_text(json.dumps(data))
        self.assertIn("not part of the sealed build", self.script(
            "--stages", "sign", "--run-dir", data["run_dir"]).stderr)
        (app / "MacOS/aegis-gateway-helper").unlink()
        # After an interrupted sign the next attempt signs the sealed bytes again.
        half = app / "MacOS/aegis-ne-host"
        sealed = half.read_bytes()
        half.write_bytes(sealed + b"half-signed")
        again = self.script("--stages", "sign", "--run-dir", data["run_dir"])
        self.assertIn("keychain reached", again.stderr)
        self.assertEqual(half.read_bytes(), sealed)

    def test_the_glibc_ceiling_holds_on_both_hosts(self):
        self.x86.write_bytes(elf(62, self.commit, "2.36"))
        refused = self.build()
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("server exceeds GLIBC 2.35", refused.stderr)
        self.assertFalse(self.handoff.exists())
        self.x86.write_bytes(elf(62, self.commit, "2.35"))
        moved, _ = self.sealed()
        # A seal made past that check is still refused where the key is.
        (moved / "aegis-server-x86_64").write_bytes(elf(62, self.commit, "2.36"))
        approve = self.reseal(moved)
        refused = self.assemble(moved, approve)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("x86_64 server exceeds GLIBC 2.35", refused.stderr)
        self.assertFalse(list(self.artifacts.rglob("*.aegis")))

    def test_an_approved_seal_of_the_wrong_kind_is_refused(self):
        moved, _ = self.sealed()
        for name, raw in (("aegis-server-x86_64", elf(183, self.commit)),
                          ("aegis-server-aarch64", elf(183, "0" * 40)),
                          ("aegis-ne-host", elf(62, self.commit))):
            original = (moved / name).read_bytes()
            (moved / name).write_bytes(raw)
            refused = self.assemble(moved, self.reseal(moved))
            self.assertIn("sealed build refused", refused.stderr, name)
            (moved / name).write_bytes(original)
        self.assertFalse(self.artifacts.exists())

    def reseal(self, directory):
        path = directory / "build-seal.json"
        document = json.loads(path.read_text())
        for name in document["files"]:
            document["files"][name] = {"sha256": sha(directory / name),
                                       "size": (directory / name).stat().st_size}
        path.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n")
        return sha(path)

    def test_the_wrapper_takes_only_its_own_verbs_and_files(self):
        moved, approve = self.sealed()
        self.assertEqual(self.assemble(moved, approve).returncode, 0)
        run = pathlib.Path(self.receipt()[1]["run_dir"])
        wrapper = self.tree / REL / "packaging/sealed-provision-cli.sh"
        quoted = self.dir / 'a"b'
        quoted.write_bytes(b"x")
        existing = self.dir / "existing"
        existing.write_bytes(b"x")
        for args, message in (
                (("keygen",), "verb not available"), ((), "verb not available"),
                (("verify", "--output", "x"), "unexpected argument"),
                (("verify", "--package"), "missing value"),
                (("verify", "--package", str(quoted)), "unsupported character"),
                (("verify", "--package", str(self.dir / "none")), "not a regular file"),
                (("verify", "--key", str(existing)), "unexpected argument"),
                (("pack", "--key", str(existing)), "verb not available")):
            result = subprocess.run([str(wrapper), *args], check=False, capture_output=True,
                                    text=True, env={**os.environ, "AEGIS_SEALED_RUN_DIR": str(run)})
            self.assertEqual(result.returncode, 1, args)
            self.assertIn(message, result.stderr)

    def test_a_changed_transfer_reserves_nothing(self):
        moved, approve = self.sealed()
        for name in sorted(path.name for path in moved.iterdir()):
            path = moved / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            refused = self.assemble(moved, approve)
            self.assertNotEqual(refused.returncode, 0, name)
            self.assertIn("sealed build refused", refused.stderr)
            path.write_bytes(original)
        self.assertNotEqual(self.assemble(moved, "0" * 64).returncode, 0)
        self.assertFalse(self.artifacts.exists())
        self.assertFalse((self.dir / "ledger").exists())

    def test_another_commit_or_a_dirty_tree_is_refused(self):
        moved, approve = self.sealed()
        (self.tree / "note").write_text("x")
        for result in (self.assemble(moved, approve), self.script(
                "--stages", "build", "--seal-output", self.dir / "other",
                "--server-x86_64", self.x86, "--server-aarch64", self.arm)):
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("requires clean committed source", result.stderr)
        git(self.tree, "add", "-A")
        git(self.tree, "commit", "-q", "-m", "next")
        refused = self.assemble(moved, approve)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("is not this commit", refused.stderr)
        # A server ELF of the earlier commit cannot enter a later seal.
        stale = self.script("--stages", "build", "--seal-output", self.dir / "other",
                            "--server-x86_64", self.x86, "--server-aarch64", self.arm)
        self.assertNotEqual(stale.returncode, 0)
        self.assertIn("does not carry commit", stale.stderr)
        self.assertFalse(self.artifacts.exists())

    def test_no_other_binary_package_or_stage_mixes_in(self):
        moved, approve = self.sealed()
        for extra in (("--host-binary", self.x86, "--provider-binary", self.x86),
                      ("--provision-cli", self.cli), ("--provision-dylib", self.x86),
                      ("--server-x86_64", self.x86), ("--server-aarch64", self.arm),
                      ("--own-server-x86_64", self.x86)):
            refused = self.assemble(moved, approve, *extra)
            self.assertNotEqual(refused.returncode, 0, extra)
            self.assertIn("no other binary or package is accepted", refused.stderr)
        both = self.assemble(moved, approve, stages="build,assemble")
        self.assertIn("replaces the build stage", both.stderr)
        self.assertIn("does not match the sealed build",
                      self.assemble(moved, approve, "--gateway-helper").stderr)
        prepacked = self.script(
            "--stages", "assemble", "--version", "64", "--artifacts-dir", self.artifacts,
            "--sealed-build", moved, "--approve-build-seal-sha256", approve)
        self.assertIn("requires --pack-key", prepacked.stderr)
        self.assertIn("requires --approve-build-seal-sha256", self.script(
            "--stages", "assemble", "--version", "64", "--pack-key", self.key,
            "--pack-pub", self.pub, "--sealed-build", moved).stderr)
        self.handoff = self.dir / "second"
        for extra, message in ((("--pack-key", self.key), "takes no package key"),
                               (("--version", "64"), "takes no package key"),
                               (("--own-server-pub", self.pub), "takes no package key")):
            refused = self.build(*extra)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(message, refused.stderr)
        self.assertFalse(self.handoff.exists())
        self.assertFalse(self.artifacts.exists())

    def test_later_stages_use_only_the_sealed_cli_of_the_run(self):
        moved, approve = self.sealed()
        self.assertEqual(self.assemble(moved, approve).returncode, 0)
        path, data = self.receipt()
        run = pathlib.Path(data["run_dir"])
        other = self.script("--stages", "sign", "--run-dir", run, "--provision-cli", self.cli)
        self.assertNotEqual(other.returncode, 0)
        self.assertIn("uses its own sealed aegis-provision", other.stderr)
        for name in ("aegis-provision", "aegis-server-x86_64", "build-seal.json"):
            copy = run / "sealed-build" / name
            original = copy.read_bytes()
            copy.write_bytes(original + b"\n")
            changed = self.script("--stages", "sign", "--run-dir", run)
            self.assertNotEqual(changed.returncode, 0)
            self.assertIn("sealed build copy changed", changed.stderr)
            copy.write_bytes(original)
        data["build_seal_sha256"] = "0" * 64
        path.write_text(json.dumps(data))
        self.assertIn("sealed build copy changed",
                      self.script("--stages", "sign", "--run-dir", run).stderr)

    def test_notarize_admits_a_sealed_run_and_still_refuses_a_stand_in(self):
        moved, approve = self.sealed()
        self.assertEqual(self.assemble(moved, approve).returncode, 0)
        path, data = self.receipt()
        run = pathlib.Path(data["run_dir"])
        for stage in ("sign", "verify", "zip"):
            data["stages"].append({"stage": stage, "status": "ok", "detail": "", "utc": "x"})
        zip_file = run / "fixture.zip"
        zip_file.write_bytes(b"zip")
        data.update(zip=str(zip_file), zip_sha256=sha(zip_file))

        def notarize(**change):
            path.write_text(json.dumps({**data, **change}))
            return self.script("--stages", "notarize", "--run-dir", run).stderr
        # The test ledger override is the next gate: the sealed source passed.
        self.assertIn("test ledger", notarize())
        for change in ({"binaries_source": "stand-in"}, {"binaries_source": "cargo-target"}):
            self.assertIn("admitted from its seal",
                          self.script_with_cli(path, data, change, run))
        self.assertIn("admitted from its seal", notarize(
            stages=[s for s in data["stages"] if s["stage"] != "build"]))

    def script_with_cli(self, path, data, change, run):
        path.write_text(json.dumps({**data, **change}))
        self.command("gate-admits", "exit 0\n")
        return self.script("--stages", "notarize", "--run-dir", run,
                           "--provision-cli", self.bin / "gate-admits").stderr

    def test_dry_run_of_both_halves_writes_nothing(self):
        dry = self.build("--dry-run")
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertFalse(self.handoff.exists())
        moved, approve = self.sealed()
        dry = self.assemble(moved, approve, "--dry-run")
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertIn("sealed-provision-cli.sh verify", dry.stdout)
        self.assertFalse(self.artifacts.exists())


if __name__ == "__main__":
    unittest.main()
