#!/usr/bin/env python3
"""Release files must not name the machine that built them.

Covers the refusal check on every container a release uses, the prefix maps
themselves with a real C compiler, and the wiring of both into each builder.
Needs no Rust build.
"""
import gzip
import io
import bz2
import lzma
import os
from pathlib import Path
import pwd
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[2]
CHECK = ROOT / "scripts/check-release-host-paths.py"
REMAP = ROOT / "scripts/lib/release-path-remap.sh"
PACKAGING = ROOT / "tools/macos/aegis-network-extension/packaging"
HOME = ('/' + 'home/zrelbuilder')
LEAK = b"\x7fELF\x02" + HOME.encode() + b"/work/src/lib.rs\x00"
CLEAN = (b"\x7fELF\x02/aegis/src/lib.rs\x00/cargo/registry/src/x/lib.rs\x00"
         b"/rustc/0123456789abcdef/library/core/src/str.rs\x00/root/.ssh/authorized_keys\x00")


def tar_bytes(members, uname="root", pax=False, link=None):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w",
                      format=tarfile.PAX_FORMAT if pax else tarfile.USTAR_FORMAT) as archive:
        for name, data in members:
            item = tarfile.TarInfo(name)
            item.size, item.uname, item.gname = len(data), uname, "root"
            archive.addfile(item, io.BytesIO(data))
        if link:
            item = tarfile.TarInfo("link")
            item.type, item.linkname = tarfile.SYMTYPE, link
            archive.addfile(item)
    return out.getvalue()


def ar_bytes(members):
    out = b"!<arch>\n"
    for name, data in members:
        out += b"%-16s%-12d%-6d%-6d%-8o%-10d`\n" % (name, 0, 0, 0, 0o100644, len(data))
        out += data + (b"\n" if len(data) & 1 else b"")
    return out


def deb_bytes(payload):
    return ar_bytes(((b"debian-binary", b"2.0\n"),
                     (b"control.tar.xz", lzma.compress(tar_bytes([("./control", b"x\n")]))),
                     (b"data.tar.xz", lzma.compress(tar_bytes([("./usr/bin/aegis", payload)])))))


def cpio_bytes(members):
    out = b""
    for name, data in (*members, ("TRAILER!!!", b"")):
        raw = name.encode() + b"\x00"
        fields = [0, 0o100644, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(raw), 0]
        out += b"070701" + b"".join(b"%08X" % field for field in fields) + raw
        out += b"\x00" * (-len(out) % 4) + data
        out += b"\x00" * (-len(out) % 4)
    return out


def zip_bytes(name, data):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, data)
    return out.getvalue()


class Refusal(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-hostpaths-", dir="/tmp")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)

    def check(self, *paths, extra=(), env=None):
        return subprocess.run([sys.executable, "-I", "-B", str(CHECK), *extra, *map(str, paths)],
                              capture_output=True, text=True, timeout=120, check=False,
                              env=env)

    def file(self, name, data):
        path = self.base / name
        path.write_bytes(data)
        return path

    def test_clean_files_pass(self):
        for name, data in (("plain", CLEAN), ("a.deb", deb_bytes(CLEAN)),
                           ("a.zip", zip_bytes("Contents/MacOS/aegis", CLEAN)),
                           ("a.tar.gz", gzip.compress(tar_bytes([("bin/aegis", CLEAN)]))),
                           ("a.cpio", cpio_bytes([("./bin/aegis", CLEAN)]))):
            result = self.check(self.file(name, data))
            self.assertEqual(result.returncode, 0, name + result.stderr)
            self.assertIn("no build-host path", result.stdout)

    def test_any_home_is_refused_in_every_container(self):
        for name, data in (("plain", LEAK), ("a.deb", deb_bytes(LEAK)),
                           ("a.zip", zip_bytes("Contents/MacOS/aegis", LEAK)),
                           ("a.tar.gz", gzip.compress(tar_bytes([("bin/aegis", LEAK)]))),
                           ("a.cpio", cpio_bytes([("./bin/aegis", LEAK)])),
                           ("nested.tar", tar_bytes([("pkg/aegis.deb", deb_bytes(LEAK))])),
                           ("lib.a", ar_bytes([(b"member.o/", LEAK)])),
                           ("mac", (b'\xcf\xfa\xed\xfe/' + b'Users/zrelbuilder/aegis/x.dylib\x00'))):
            result = self.check(self.file(name, data))
            self.assertEqual(result.returncode, 1, name)
            self.assertIn("zrelbuilder", result.stderr)

    def test_any_host_tool_state_is_refused(self):
        for text in (b"/root/.cargo/registry/src/x/lib.rs", b"/root/.rustup/toolchains/1/lib.rs",
                     (b'/' + b'Users/zrelbuilder/.cargo/git/checkouts/a.rs')):
            self.assertEqual(self.check(self.file("script", text)).returncode, 1, text)

    def test_member_names_links_and_owners_are_part_of_the_file(self):
        for name, data in (
                ("member", tar_bytes([("home/x" + HOME + "/a", b"")])),
                ("link", tar_bytes([], link=HOME + "/secret")),
                ("pax", tar_bytes([("x" * 120 + HOME + "/" + "y" * 120, b"")], pax=True))):
            self.assertEqual(self.check(self.file(name, data)).returncode, 1, name)
        owned = self.file("owner", tar_bytes([("a", b"")], uname="zrelbuilder"))
        self.assertEqual(self.check(owned).returncode, 0)
        self.assertEqual(self.check(owned, extra=("--user", "zrelbuilder")).returncode, 1)
        tree = self.base / "tree"
        tree.mkdir()
        os.symlink(HOME + "/x", tree / "link")
        self.assertEqual(self.check(tree).returncode, 1)

    def test_this_host_and_named_hosts_are_refused(self):
        account = pwd.getpwuid(os.getuid())
        home = account.pw_dir.encode()
        if account.pw_uid:
            self.assertEqual(self.check(self.file("home", b"=" + home + b"\n")).returncode, 1)
        cargo = dict(os.environ, CARGO_HOME="/srv/zrelcargo")
        self.assertEqual(self.check(self.file("c", b"/srv/zrelcargo/a"), env=cargo).returncode, 1)
        other = self.file("other", b"built in /data/zrelother/src")
        self.assertEqual(self.check(other).returncode, 0)
        self.assertEqual(self.check(other, extra=("--home", "/data/zrelother")).returncode, 1)
        word = self.file("word", b"user zrelperson@host")
        self.assertEqual(self.check(word).returncode, 0)
        self.assertEqual(self.check(word, extra=("--user", "zrelperson")).returncode, 1)

    def test_ordinary_words_and_neighbours_are_not_a_name(self):
        text = self.file("text", b"the server runs as root; ops; xzrelpersonx; /homework/zrel/a; " +
                                 (b'/' + (b'home/user/config /' + b'Users/you/Desktop/x')))
        for user in ("server", "ops", "root", "zrelperson"):
            result = self.check(text, extra=("--user", user))
            self.assertEqual(result.returncode, 0, user + result.stderr)
        self.assertEqual(self.check(self.file("sys", (b'/' + b'home/ops/x')),
                                    extra=("--user", "ops")).returncode, 1)

    def test_what_cannot_be_read_is_not_a_pass(self):
        whole = gzip.compress(tar_bytes([("bin/aegis", CLEAN * 64)]))
        damaged = {"cut.gz": whole[:-40], "cut.xz": lzma.compress(CLEAN)[:-8],
                   "cut.zip": zip_bytes("a", CLEAN)[:40], "cut.deb": deb_bytes(CLEAN)[:-50],
                   "cut.cpio": cpio_bytes([("a", CLEAN)])[:150],
                   "disk.dmg": b"\x00" * 1024 + b"koly" + b"\x00" * 508}
        for name, data in damaged.items():
            self.assertEqual(self.check(self.file(name, data)).returncode, 2, name)
        self.assertEqual(self.check(self.base / "missing").returncode, 2)
        os.mkfifo(self.base / "pipe")
        self.assertEqual(self.check(self.base / "pipe").returncode, 2)
        deep = CLEAN
        for _ in range(12):
            deep = gzip.compress(deep)
        self.assertEqual(self.check(self.file("deep", deep)).returncode, 2)

    def test_containers_without_the_usual_first_bytes_are_still_read(self):
        prefixed = b"MZ" + b"\x90" * 64 + zip_bytes("Contents/MacOS/aegis", LEAK)
        empty_first = bz2.compress(b"") + bz2.compress(LEAK)
        old_tar = bytearray(tar_bytes([("bin/aegis.gz", gzip.compress(LEAK))]))
        old_tar[257:265] = b"\x00" * 8
        total = sum(old_tar[:148]) + 8 * 32 + sum(old_tar[156:512])
        old_tar[148:156] = b"%06o\x00 " % total
        for name, data in (("sfx", prefixed), ("empty.bz2", empty_first), ("v7.tar", bytes(old_tar))):
            self.assertEqual(self.check(self.file(name, data)).returncode, 1, name)
        signed = bytearray(tar_bytes([("\u00e9/aegis.gz", gzip.compress(LEAK))]))
        signed[257:265] = b"\x00" * 8
        header = bytes(signed[:148]) + b" " * 8 + bytes(signed[156:512])
        total = sum(value - 256 if value > 127 else value for value in header)
        signed[148:156] = b"%06o\x00 " % total
        self.assertEqual(self.check(self.file("signed.tar", bytes(signed))).returncode, 1)
        empty_tar = b"\x00" * 10240 + gzip.compress(LEAK)
        self.assertEqual(self.check(self.file("empty.tar", empty_tar)).returncode, 1)
        clean = b"MZ" + b"\x90" * 64 + zip_bytes("Contents/MacOS/aegis", CLEAN)
        self.assertEqual(self.check(self.file("sfx-clean", clean)).returncode, 0)
        for magic in (b"7z\xbc\xaf\x27\x1c", b"LZIP", b"\x04\x22\x4d\x18", b"xar!", b"MSCF", b"hsqs",
                      b"070707", b"\x5d\x00\x00", b"\x1f\x9d", b"!<thin>\n", b"Rar!\x1a\x07"):
            self.assertEqual(self.check(self.file("foreign", magic + b"x" * 64)).returncode, 2, magic)

    def test_bytes_outside_the_members_are_read(self):
        hidden = gzip.compress(LEAK)
        whole = zip_bytes("a", CLEAN)
        for name, data in (("tail.tar", tar_bytes([("a", CLEAN)]) + hidden),
                           ("tail.cpio", cpio_bytes([("a", CLEAN)]) + hidden),
                           ("prefix.zip", hidden + whole)):
            self.assertNotEqual(self.check(self.file(name, data)).returncode, 0, name)
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("directory/", LEAK * 8, zipfile.ZIP_DEFLATED)
        self.assertEqual(self.check(self.file("dir.zip", out.getvalue())).returncode, 1)
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("a", CLEAN)
            archive.writestr("b", LEAK * 8)
            archive.filelist = [item for item in archive.filelist if item.filename != "b"]
        self.assertNotEqual(self.check(self.file("unlisted.zip", out.getvalue())).returncode, 0)
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            archive.writestr("a", CLEAN)
            archive.comment = hidden
        self.assertEqual(self.check(self.file("comment.zip", out.getvalue())).returncode, 1)
        self.assertEqual(self.check(self.file("after.zip", whole + hidden)).returncode, 1)
        for note in ("comment", "extra"):
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as archive:
                item = zipfile.ZipInfo("a")
                if note == "comment":
                    item.comment = hidden
                else:
                    item.extra = b"\xfe\xca" + len(hidden).to_bytes(2, "little") + hidden
                archive.writestr(item, CLEAN)
            self.assertNotEqual(self.check(self.file("note.zip", out.getvalue())).returncode, 0, note)
        streamed = io.BytesIO()
        class Pipe:  # unseekable: zipfile writes data descriptors, as ditto does
            def write(self, data):
                return streamed.write(data)
            def flush(self):
                pass
        with zipfile.ZipFile(Pipe(), "w", zipfile.ZIP_DEFLATED) as archive:
            for name in ("a", "b"):
                archive.writestr(name, CLEAN * 8)
        self.assertEqual(self.check(self.file("stream.zip", streamed.getvalue())).returncode, 0)

    @unittest.skipUnless(shutil.which("ditto"), "ditto absent")
    def test_a_ditto_archive_of_an_app_is_read(self):
        for payload, expected in ((CLEAN, 0), (LEAK, 1)):
            app = Path(tempfile.mkdtemp(dir=self.base)) / "A.app/Contents/MacOS"
            app.mkdir(parents=True)
            (app / "a").write_bytes(payload * 64)
            out = app.parents[2] / "a.zip"
            subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent",
                            str(app.parents[1]), str(out)], check=True)
            self.assertEqual(self.check(out).returncode, expected)

    def test_wide_runs_match_original_byte_ranges(self):
        scanner = runpy.run_path(str(CHECK))
        for encoding, pattern in scanner["WIDE_TEXT"]:
            little_endian = encoding.endswith("le")
            padding = b"\x00" * (len("A".encode(encoding)) - 1)
            printable = rb"[\x20-\x7e]"
            char = printable + padding if little_endian else padding + printable
            original = re.compile(b"(?:" + char + b"){6,}")
            data = bytes(range(256)) + b"\xff".join(
                text.encode(encoding) for text in
                ("short", " ~abc!", "longer printable string", "abc\x7fdef", "abc\x1fdef"))
            self.assertEqual([m.span() for m in original.finditer(data)],
                             [m.span() for m in pattern.finditer(data.translate(scanner["WIDE_CLASSES"]))],
                             encoding)

    def test_wide_text_and_unusual_names_are_refused(self):
        for encoding in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            for text in (HOME + "/work", ('/' + 'Users/zrelbuilder/x')):
                data = b"\x01\x02\x03\x04" + text.encode(encoding) + b"\x00\x00\x00\x00"
                self.assertEqual(self.check(self.file("wide", data)).returncode, 1, (encoding, text))
        for encoding in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            data = ('/' + 'home/строитель/x').encode(encoding)
            self.assertEqual(self.check(self.file("wide", data)).returncode, 1, encoding)
        for text in (HOME + "\n", HOME + '"', ('/' + 'home/строитель/x'), "x.rs" + HOME):
            self.assertEqual(self.check(self.file("name", text.encode())).returncode, 1, text)
        for text in (('/' + 'home/user'), ('/' + 'home/<name>/x'), ('/' + 'home/$USER/x'), ('/' + 'home/ dir'), "~/x"):
            self.assertEqual(self.check(self.file("doc", text.encode())).returncode, 0, text)

    def test_concatenated_and_padded_members_are_read_to_the_end(self):
        data = gzip.compress(CLEAN) + gzip.compress(LEAK)
        self.assertEqual(self.check(self.file("two.gz", data)).returncode, 1)
        padded = gzip.compress(CLEAN) + b"\x00" * 32
        self.assertEqual(self.check(self.file("pad.gz", padded)).returncode, 0)

    def test_gzip_header_fields_are_read(self):
        hidden = gzip.compress(LEAK)
        body = gzip.compress(CLEAN, mtime=0)
        field = b"ae" + len(hidden).to_bytes(2, "little") + hidden
        for flags, between in ((4, len(hidden).to_bytes(2, "little") + hidden),
                               (4, len(field).to_bytes(2, "little") + field),
                               (8, b"a" + HOME.encode() + b"\x00"), (16, b"x" + HOME.encode() + b"\x00"),
                               (28, b"\x02\x00ab" + b"name\x00" + HOME.encode() + b"\x00")):
            data = body[:3] + bytes([flags]) + body[4:10] + between + body[10:]
            self.assertEqual(gzip.decompress(data), CLEAN)
            self.assertEqual(self.check(self.file("note.gz", data)).returncode, 1, flags)
            self.assertEqual(self.check(self.file("second.gz", body + data)).returncode, 1, flags)
        plain = body[:3] + b"\x0c" + body[4:10] + b"\x02\x00ab" + b"data.tar\x00" + body[10:]
        self.assertEqual(self.check(self.file("plain.gz", plain)).returncode, 0)

    @unittest.skipUnless(shutil.which("zstd"), "no zstd")
    def test_zstd_is_read_frame_by_frame(self):
        def frame(data, *args):
            return subprocess.run(["zstd", "-cq", *args], input=data, capture_output=True, check=True).stdout
        hidden = gzip.compress(LEAK)
        skip = b"\x50\x2a\x4d\x18" + len(hidden).to_bytes(4, "little") + hidden
        for args in ((), ("-19",), ("--no-check",), ("--no-content-size",)):
            for size in (0, 1, 300, 70000, 400000):
                whole = frame((CLEAN * (size // len(CLEAN) + 1))[:size], *args)
                self.assertEqual(self.check(self.file("a.zst", whole + whole)).returncode, 0, (args, size))
        self.assertEqual(self.check(self.file("a.zst", frame(LEAK))).returncode, 1)
        self.assertEqual(self.check(self.file("a.zst", frame(CLEAN) + frame(LEAK))).returncode, 1)
        for data in (skip + frame(CLEAN), frame(CLEAN) + skip, frame(CLEAN) + skip + frame(CLEAN),
                     frame(CLEAN) + hidden, frame(CLEAN)[:-5], frame(CLEAN)[:4]):
            self.assertEqual(self.check(self.file("a.zst", data)).returncode, 2)

    def test_repeated_slashes_name_the_same_directory(self):
        for text in (('/' + 'home//zotherhost/work'), ('/' + 'Users///zotherhost/work'), ('//' + 'home//zotherhost/w'),
                     ('/' + 'home//zrelbuilder'), ('/' + 'home/zotherhost//.cargo//registry/x')):
            for encoding in ("utf-8", "utf-16-le", "utf-32-be"):
                data = b"\x01\x02\x03\x04" + text.encode(encoding) + b"\x00" * 4
                self.assertEqual(self.check(self.file("twice", data)).returncode, 1, (text, encoding))
        for text in (('/' + 'home//user/work'), ('/' + 'Users//Shared/x'), ('/' + 'home//'), "//home", "/root//.ssh/x"):
            self.assertEqual(self.check(self.file("twice", text.encode())).returncode, 0, text)
        found = self.check(self.file("twice", b"/root//.cargo//registry/x"))
        self.assertEqual(found.returncode, 1)
        for text in (('/srv//zbuild/' + 'home/x'), "/srv/zbuild//home"):
            for encoding in ("utf-8", "utf-16-be"):
                found = self.check(self.file("twice", text.encode(encoding)), "--home", "/srv/zbuild/home")
                self.assertEqual(found.returncode, 1, (text, encoding))

    def test_the_rpm_build_host_tag_is_read_from_the_header(self):
        def rpm(host, tag=1007, main_magic=b"\x8e\xad\xe8\x01"):
            # As rpmbuild writes it: the value follows the binary build time.
            store = b"a\x00\x6b\x04\xef\xc2" + host + b"\x00tail\x00"
            index = struct.pack(">IIII", 1006, 4, 2, 1) + struct.pack(">IIII", tag, 6, 6, 1)
            signature = b"\x8e\xad\xe8\x01" + struct.pack(">4xII", 0, 3) + b"sig"
            signature += b"\x00" * (-(96 + len(signature)) % 8)
            return (b"\xed\xab\xee\xdb" + b"\x00" * 92 + signature + main_magic
                    + struct.pack(">4xII", 2, len(store)) + index + store)
        module = runpy.run_path(str(CHECK), run_name="checker")
        here = os.uname().nodename.encode()
        for data, found in ((rpm(here), 1), (rpm(b"aegis-release"), 0), (rpm(here + b"x"), 0)):
            scanner = module["Scanner"](set(), set(), {os.uname().nodename})
            scanner.scan_bytes("a.rpm", data)
            self.assertEqual(len([line for line in scanner.findings if "RPM build host" in line]), found)
        for data in (rpm(here, tag=1008), rpm(here, main_magic=b"\x8e\xad\xe8\x02"), rpm(here)[:130]):
            with self.assertRaises(module["Unreadable"]):
                module["Scanner"](set(), set(), set()).scan_bytes("a.rpm", data)

    @unittest.skipUnless(shutil.which("rpmbuild") and shutil.which("rpm2cpio"), "rpm tools absent")
    def test_rpm_payload_and_build_host(self):
        for build_host, payload, expected in (("aegis-release", CLEAN, 0),
                                              ("aegis-release", LEAK, 1),
                                              (os.uname().nodename, CLEAN, 1)):
            top = Path(tempfile.mkdtemp(dir=self.base))
            (top / "aegis.bin").write_bytes(payload)
            spec = top / "a.spec"
            spec.write_text("Name: a\nVersion: 1\nRelease: 1\nSummary: a\nLicense: MIT\n"
                            "BuildArch: noarch\n%description\na\n%install\n"
                            f"mkdir -p %{{buildroot}}/opt\ncp {top}/aegis.bin %{{buildroot}}/opt/\n"
                            "%files\n/opt/aegis.bin\n")
            subprocess.run(["rpmbuild", "--define", f"_topdir {top}", "--define",
                            f"_buildhost {build_host}", "-bb", str(spec)], check=True,
                           capture_output=True)
            rpm = next((top / "RPMS").rglob("*.rpm"))
            result = self.check(rpm)
            self.assertEqual(result.returncode, expected, result.stderr)


class Remap(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="aegis-remap-", dir="/tmp")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.home = self.base / "home"
        self.root = self.home / "tree"
        (self.root / "target").mkdir(parents=True)

    def shell(self, script, **env):
        base = {"PATH": os.environ["PATH"], "HOME": str(self.home), "ROOT": str(self.root)}
        base.update(env)
        return subprocess.run(["bash", "-c", f"set -euo pipefail\n. '{REMAP}'\n{script}"],
                              capture_output=True, text=True, timeout=60, env=base, check=False)

    def test_flags_reach_only_the_wrapped_command(self):
        result = self.shell('release_remapped sh -c \'printf "%s\\n%s\\n" "$RUSTFLAGS" "$CFLAGS"\'\n'
                            'printf "%s" "${RUSTFLAGS:-unset}${CFLAGS:-unset}"')
        self.assertEqual(result.returncode, 0, result.stderr)
        rust, c_flags, outside = result.stdout.split("\n")
        self.assertEqual(outside, "unsetunset")
        for prefix in (f"{self.home}=/build", f"{self.home}/.cargo=/cargo",
                       f"{self.home}/.rustup=/rustup", f"{self.root}=/aegis",
                       f"{self.root}/target=/target"):
            self.assertIn("--remap-path-prefix=" + prefix + " ", rust + " ")
            self.assertIn("-ffile-prefix-map=" + prefix + " ", c_flags + " ")
        # The last matching prefix wins, so the special ones come last.
        self.assertLess(rust.index(f"{self.home}=/build"), rust.index(f"{self.root}=/aegis"))
        self.assertLess(rust.index(f"{self.root}=/aegis"), rust.index("/target=/target"))

    def test_existing_flags_are_kept_and_the_scoped_variable_is_not_hidden(self):
        result = self.shell(
            "release_remapped env", RUSTFLAGS="-C link-arg=--sysroot=/s", CFLAGS="--sysroot=/s",
            CFLAGS_x86_64_unknown_linux_gnu="-O1", CMAKE_C_FLAGS="--sysroot=/s", TARGET_CFLAGS="-g0")
        values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        self.assertTrue(values["RUSTFLAGS"].startswith("-C link-arg=--sysroot=/s --remap-path-prefix="))
        for name, start in (("CFLAGS", "--sysroot=/s"), ("CMAKE_C_FLAGS", "--sysroot=/s"),
                            ("CFLAGS_x86_64_unknown_linux_gnu", "-O1"), ("TARGET_CFLAGS", "-g0")):
            self.assertTrue(values[name].startswith(start + " -ffile-prefix-map="), name)
            self.assertEqual(values[name].count(f"{self.root}=/aegis"), 1, name)
        scoped = "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS"
        result = self.shell("release_remapped env", AEGIS_RELEASE_CROSS_TARGET="aarch64-unknown-linux-gnu",
                            **{scoped: "-C link-arg=--sysroot=/s"})
        values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        self.assertNotIn("RUSTFLAGS", values)
        self.assertTrue(values[scoped].startswith("-C link-arg=--sysroot=/s --remap-path-prefix="))

    def test_unmappable_environment_refuses_the_build(self):
        for env in ({"CARGO_ENCODED_RUSTFLAGS": "-Cdebuginfo=0"},
                    {"CARGO_BUILD_RUSTFLAGS": "-Cdebuginfo=0"},
                    {"CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-Cdebuginfo=0"},
                    {"AEGIS_RELEASE_CROSS_TARGET": "aarch64-unknown-linux-gnu", "RUSTFLAGS": "-g"},
                    {"AEGIS_RELEASE_CROSS_TARGET": "x86_64-unknown-linux-musl"},
                    {"AEGIS_RELEASE_CROSS_TARGET": "aarch64-unknown-linux-gnu",
                     "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-g"},
                    {"CARGO_HOME": str(self.base / "a b")}, {"CARGO_TARGET_DIR": "relative"},
                    {"CARGO_HOME": str(self.base / "a=b")}):
            result = self.shell("release_remapped echo BUILT", **env)
            self.assertNotEqual(result.returncode, 0, env)
            self.assertNotIn("BUILT", result.stdout)

    def test_a_cargo_configuration_may_not_choose_the_compiler_or_its_flags(self):
        for place in (self.root / ".cargo/config.toml", self.home / ".cargo/config.toml",
                      self.base / ".cargo/config"):
            place.parent.mkdir(parents=True, exist_ok=True)
            for refused in ('[target.x86_64-unknown-linux-gnu]\nrustflags = ["-Cx=y"]',
                            '[build]\n"\\u0072ustflags" = ["-Cx=y"]\n', '["build"]\nrustc = "/x"\n',
                            ' [ build ]\nrustc-wrapper = "/x"', 'build.rustc = "/x"\n',
                            '[net]\noffline = true\n[env]\nCC = "/x"\n', '[profile.release]\nlto = false\n',
                            'include = "other.toml"\n', '[[net]]\n', '[unstable]\nhost-config = true\n'):
                place.write_text(refused)
                done = self.shell("release_remapped echo BUILT")
                self.assertNotEqual(done.returncode, 0, (place, refused))
                self.assertNotIn("BUILT", done.stdout)
            place.write_text('# rustflags are set by the builder\n[net] # fetch\noffline = true\n\n'
                             '[source.crates-io]\nreplace-with = "vendored"\n[source."vendored"]\n'
                             'directory = "v"\n  [alias]\nshow = ["build", "--verbose"]\n'
                             'show-rustflags = "build --verbose"\n')
            done = self.shell("release_remapped echo BUILT")
            self.assertEqual(done.returncode, 0, done.stderr)
            place.unlink()

    def test_the_account_home_is_searched_for_a_configuration_without_home(self):
        # The account home cannot be moved here, so the helper that names it is.
        config = self.base / "account/.cargo/config.toml"
        config.parent.mkdir(parents=True)
        config.write_text('[build]\nrustc = "/x"\n')
        outside = self.base / "outside"
        (outside / "target").mkdir(parents=True)
        named = f"release_tool_home() {{ printf %s '{config.parents[1]}'; }}\n"
        for script, expected in ((named, 1), ("", 0)):
            done = self.shell(f"unset HOME CARGO_HOME\n{script}release_rustflags_variable", ROOT=str(outside))
            self.assertEqual(done.returncode, expected, done.stderr)
        for unset in ("unset HOME", "HOME="):
            done = self.shell(unset + "; release_tool_home")
            self.assertEqual(done.stdout, pwd.getpwuid(os.getuid()).pw_dir)
        self.assertEqual(self.shell("release_tool_home").stdout, str(self.home))

    def test_exit_status_of_the_build_is_kept(self):
        self.assertEqual(self.shell("release_remapped sh -c 'exit 7'").returncode, 7)

    @unittest.skipUnless(shutil.which("cc"), "no C compiler")
    def test_a_compiled_object_is_clean_only_with_the_maps(self):
        source = self.root / "unit.c"
        source.write_text('const char *where(void) { return __FILE__; }\n')
        build = f'cc $CFLAGS -c "{source}" -o "{self.base}/unit.o"'
        check = [sys.executable, "-I", "-B", str(CHECK), "--home", str(self.home),
                 str(self.base / "unit.o")]
        self.assertEqual(self.shell("CFLAGS=; " + build).returncode, 0)
        self.assertEqual(subprocess.run(check, capture_output=True, check=False).returncode, 1)
        mapped = self.shell(f"release_remapped sh -c '{build}'")
        self.assertEqual(mapped.returncode, 0, mapped.stderr)
        done = subprocess.run(check, capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(b"/aegis/unit.c", (self.base / "unit.o").read_bytes())


class Wiring(unittest.TestCase):
    BUILDERS = ("build-package-root.sh", "build-release-bundle.sh", "build-musl-release.sh",
                "build-macos-client-tarball.sh", "build-rpm-packages.sh")

    def source(self, name):
        return (ROOT / "scripts" / name).read_text(encoding="utf-8")

    def test_every_release_cargo_build_is_remapped(self):
        for name in self.BUILDERS:
            builds = [line for line in self.source(name).splitlines()
                      if re.search(r'(cargo|\$\{CARGO_BIN\}")\s+build\b.*--release', line)
                      and not line.lstrip().startswith("#")]
            self.assertTrue(builds, name)
            for line in builds:
                self.assertIn("release_remapped ", line, name)
        tarball = self.source("build-macos-client-tarball.sh")
        # Compiled by rustc alone, outside the stripped release profile: without
        # strip its debug map names the archives of the installed toolchain.
        self.assertIn("-O -C strip=symbols ${RELEASE_RUSTC_REMAP}", tarball)
        pipeline = (PACKAGING / "build-sign-notarize.sh").read_text(encoding="utf-8")
        self.assertIn('release_remapped "${build_cmd[@]}" 2>&1', pipeline)
        self.assertIn('release_remapped "${provision_cmd[@]}" 2>&1', pipeline)

    def test_no_other_builder_compiles_a_release_unmapped(self):
        for path in sorted((ROOT / "scripts").glob("build-*.sh")):
            if path.name in self.BUILDERS:
                continue
            for line in path.read_text(encoding="utf-8").splitlines():
                self.assertNotRegex(line, r"^\s*[^#]*cargo build\b.*--release", path.name)

    def test_every_finished_file_is_checked_before_it_is_published(self):
        order = {
            "build-split-deb-packages.sh": ('verify_release_host_paths "${UNVERIFIED_DIR}"/frivane-*.deb',
                                            'mv "${UNVERIFIED_DIR}/${name}" "${OUTPUT_DIR}/${name}"'),
            "build-deb-package.sh": ('verify_release_host_paths "${UNVERIFIED_DEB}"',
                                     'mv "${UNVERIFIED_DEB}" "${DEB_PATH}"'),
            "build-rpm-packages.sh": ('verify_release_host_paths "${RPM_PACKAGE_PATHS[@]}"',
                                      'STAGED_SET="$(mktemp -d "${OUTPUT_DIR}'),
            "build-package-root.sh": ('verify_release_host_paths "${ARCHIVE_PATH}"', "Package-root artifact"),
            "build-musl-release.sh": ('verify_release_host_paths "${OUT}/aegis-server"', "musl binaries in"),
            "build-macos-client-tarball.sh": ('verify_release_host_paths "${ARCHIVE_PATH}"',
                                              "macOS client tarball built"),
            "build-release-bundle.sh": ('verify_release_host_paths "${RESEARCH_ARCHIVE}"',
                                        "Release bundle created"),
        }
        for name, (check, publish) in order.items():
            source = self.source(name)
            self.assertLess(source.index(check), source.rindex(publish), name)
        self.assertIn('verify_release_host_paths "${ARCHIVE_PATH}"', self.source("build-release-bundle.sh"))
        delivery = self.source("build-release-delivery.sh")
        public = delivery.index('verify_release_host_paths "${OUTPUT_DIR}/frivane-client-${VERSION}-linux-')
        self.assertLess(delivery.index("build-public-client-delivery"), public)
        self.assertLess(public, delivery.index("build-release-delivery-manifest"))
        for entry in ("bootstrap-install.sh", "install-server.sh"):
            self.assertIn('"${OUTPUT_DIR}/' + entry + '"', delivery[public:public + 300])
            self.assertIn('cp "${ROOT}/' + entry + '" "${OUTPUT_DIR}/' + entry + '"', delivery[:public])
        self.assertIn('rm -f -- "${OUTPUT_DIR}"/client-release.manifest*.json\n  exit 1\n', delivery)
        self.assertIn('if ! verify_release_host_paths "${OUTPUT_DIR}/release.manifest.json"; then\n'
                      '  rm -f -- "${OUTPUT_DIR}/release.manifest.json"\n  exit 1\n', delivery)
        self.assertIn('--define "_buildhost aegis-release"', self.source("build-rpm-packages.sh"))
        self.assertIn("tar --owner=0 --group=0 --numeric-owner",
                      self.source("build-macos-client-tarball.sh"))
        pipeline = (PACKAGING / "build-sign-notarize.sh").read_text(encoding="utf-8")
        for call in ('"${built_paths[@]}"', '"$APP"', '"$zip"', '"$stapled"'):
            self.assertEqual(pipeline.count("refuse_host_paths " + call), 1, call)
        sealed = (PACKAGING / "sealed-build.sh").read_text(encoding="utf-8")
        self.assertIn('refuse_host_paths "$elf"', sealed)

    @unittest.skipUnless(sys.platform == "darwin" and shutil.which("rustc"), "needs macOS and rustc")
    def test_the_compiled_keychain_helper_is_clean(self):
        block = re.search(r"(?ms)^\(\n  release_export_path_remap\n.*?^\)$",
                          self.source("build-macos-client-tarball.sh"))
        self.assertIsNotNone(block)
        host = re.search(r"^host: (.+)$", subprocess.check_output(["rustc", "-vV"], text=True), re.M)[1]
        with tempfile.TemporaryDirectory(prefix="aegis-keychain-") as name:
            (Path(name) / "bin").mkdir()
            done = subprocess.run(
                ["bash", "-c", f"set -euo pipefail\n. '{REMAP}'\n{block[0]}"], capture_output=True, text=True,
                env=os.environ | {"ROOT": str(ROOT), "BUNDLE_DIR": name, "RUSTC_BIN": shutil.which("rustc"),
                                  "TARGET_TRIPLE": host}, check=False)
            self.assertEqual(done.returncode, 0, done.stderr)
            result = subprocess.run([sys.executable, "-I", "-B", str(CHECK), str(Path(name) / "bin/aegis-proxy-keychain")],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_macos_library_does_not_record_its_build_directory(self):
        build = (ROOT / "aegis-provision/build.rs").read_text(encoding="utf-8")
        self.assertIn("rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libaegis_provision.dylib", build)


if __name__ == "__main__":
    unittest.main()
