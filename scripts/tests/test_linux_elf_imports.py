"""Linux release ELFs: no GLIBC_PRIVATE, and libm only through libm.so.6."""

import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/lib/linux_elf_imports.py"
CLI = ROOT / "scripts/check-linux-elf-imports.py"

EM_X86_64, EM_AARCH64, EM_ARM = 62, 183, 40
STT_FUNC, STT_TLS = 2, 6


def load():
    spec = importlib.util.spec_from_file_location("linux_elf_imports", MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Strings:
    def __init__(self):
        self.blob = bytearray(b"\0")
        self.index = {"": 0}

    def add(self, text):
        if text not in self.index:
            self.index[text] = len(self.blob)
            self.blob += text.encode() + b"\0"
        return self.index[text]


def build_elf(*, machine, needed, imports=(), verneed=(), defined=(), symtab=(),
              is64=True, versym=True):
    """A minimal little-endian ELF with the sections the gate reads.

    ``imports``: (name, stt, version-index or None). ``verneed``: (file,
    [(version, index)]). ``defined``: names defined in .dynsym; ``symtab``:
    names defined in .symtab (an unstripped binary).
    """
    dynstr = _Strings()
    for library in needed:
        dynstr.add(library)
    rows = [(0, 0, 0)]  # name, info, shndx
    versions = [0]
    for name, stt, index in imports:
        rows.append((dynstr.add(name), (1 << 4) | stt, 0))
        versions.append(1 if index is None else index)
    for name in defined:
        rows.append((dynstr.add(name), (1 << 4) | STT_FUNC, 12))
        versions.append(1)

    def symbols(entries):
        out = bytearray()
        for name, info, shndx in entries:
            if is64:
                out += struct.pack("<IBBHQQ", name, info, 0, shndx, 0, 0)
            else:
                out += struct.pack("<IIIBBH", name, 0, 0, info, 0, shndx)
        return bytes(out)

    dynsym = symbols(rows)
    gnu_versym = b"".join(struct.pack("<H", value) for value in versions)
    verneed_blob = bytearray()
    for position, (library, entries) in enumerate(verneed):
        last = position == len(verneed) - 1
        size = 16 + 16 * len(entries)
        verneed_blob += struct.pack("<HHIII", 1, len(entries), dynstr.add(library), 16,
                                    0 if last else size)
        for number, (version, index) in enumerate(entries):
            final = number == len(entries) - 1
            verneed_blob += struct.pack("<IHHII", 0, 0, index, dynstr.add(version),
                                        0 if final else 16)
    dynamic = bytearray()
    fmt = "<qQ" if is64 else "<iI"
    for library in needed:
        dynamic += struct.pack(fmt, 1, dynstr.index[library])
    dynamic += struct.pack(fmt, 0, 0)
    strtab = _Strings()
    static_rows = [(0, 0, 0)] + [(strtab.add(name), (1 << 4) | STT_FUNC, 12) for name in symtab]

    # (type, payload, link, info)
    sections = [(0, b"", 0, 0), (3, bytes(dynstr.blob), 0, 0), (11, dynsym, 1, 1)]
    if versym:
        sections.append((0x6FFFFFFF, gnu_versym, 2, 0))
    if verneed:
        sections.append((0x6FFFFFFE, bytes(verneed_blob), 1, len(verneed)))
    sections.append((6, bytes(dynamic), 1, 0))
    if symtab:
        sections.append((3, bytes(strtab.blob), 0, 0))
        sections.append((2, symbols(static_rows), len(sections) - 1, 1))

    header_size = 64 if is64 else 52
    body = bytearray()
    placed = []
    for kind, payload, link, info in sections:
        while (header_size + len(body)) % 8:
            body += b"\0"
        placed.append((kind, header_size + len(body), len(payload), link, info))
        body += payload
    while (header_size + len(body)) % 8:
        body += b"\0"
    shoff = header_size + len(body)
    table = bytearray()
    for kind, offset, size, link, info in placed:
        if is64:
            table += struct.pack("<IIQQQQIIQQ", 0, kind, 0, 0, offset, size, link, info, 8, 0)
        else:
            table += struct.pack("<IIIIIIIIII", 0, kind, 0, 0, offset, size, link, info, 4, 0)
    ident = b"\x7fELF" + bytes([2 if is64 else 1, 1, 1]) + b"\0" * 9
    if is64:
        header = ident + struct.pack("<HHIQQQIHHHHHH", 3, machine, 1, 0, 0, shoff, 0,
                                     64, 56, 0, 64, len(placed), 0)
    else:
        header = ident + struct.pack("<HHIIIIIHHHHHH", 3, machine, 1, 0, 0, shoff, 0,
                                     52, 32, 0, 40, len(placed), 0)
    return header + bytes(body) + bytes(table)


def x86_64_release():
    """The shape of x86_64 r1178 aegis-server (b1b234c6...)."""
    return build_elf(
        machine=EM_X86_64,
        needed=["libgcc_s.so.1", "libm.so.6", "libc.so.6", "ld-linux-x86-64.so.2"],
        imports=[("pow", STT_FUNC, 3), ("log", STT_FUNC, 3), ("log1p", STT_FUNC, 2),
                 ("expm1", STT_FUNC, 2), ("pthread_create", STT_FUNC, 4),
                 ("ldexp", STT_FUNC, 5)],
        verneed=[("libm.so.6", [("GLIBC_2.2.5", 2), ("GLIBC_2.29", 3)]),
                 ("libc.so.6", [("GLIBC_2.34", 4), ("GLIBC_2.2.5", 5)])],
    )


def arm64_r1178():
    """The shape of arm64 r1178 aegis-server (a81c3cca...): libm.a was linked."""
    return build_elf(
        machine=EM_AARCH64,
        needed=["libgcc_s.so.1", "libc.so.6", "ld-linux-aarch64.so.1"],
        imports=[("errno", STT_TLS, 5), ("pthread_create", STT_FUNC, 3)],
        verneed=[("libc.so.6", [("GLIBC_2.34", 3), ("GLIBC_PRIVATE", 5),
                                ("GLIBC_2.17", 2)])],
    )


class LinuxElfImportsTest(unittest.TestCase):
    def setUp(self):
        self.gate = load()

    def check(self, data, **kwargs):
        return self.gate.problems(self.gate.inspect(data), **kwargs)

    def test_x86_64_release_shape_with_libm_imports_is_admitted(self):
        info = self.gate.inspect(x86_64_release())
        self.assertEqual(info["machine_name"], "x86_64")
        self.assertIn("libm.so.6", info["needed"])
        self.assertEqual(info["max_glibc"], "2.34")
        self.assertEqual(
            self.gate.problems(info, arch="amd64", require_needed=["libm.so.6"],
                               max_glibc="2.35"),
            [],
        )

    def test_r1178_arm64_static_libm_is_refused_twice(self):
        found = self.check(arm64_r1178(), arch="arm64", require_needed=["libm.so.6"])
        self.assertEqual(len(found), 2, found)
        self.assertIn("errno@GLIBC_PRIVATE", found[0])
        self.assertIn("DT_NEEDED libm.so.6 is missing", found[1])
        # The GLIBC ceiling alone admitted it: max is GLIBC_2.34.
        self.assertEqual(self.gate.inspect(arm64_r1178())["max_glibc"], "2.34")
        # GLIBC_PRIVATE is refused without the caller's libm requirement too.
        self.assertTrue(any("GLIBC_PRIVATE" in item for item in self.check(arm64_r1178())))

    def test_glibc_private_need_without_a_symbol_is_refused(self):
        data = build_elf(machine=EM_AARCH64, needed=["libc.so.6"],
                         verneed=[("libc.so.6", [("GLIBC_PRIVATE", 2)])])
        found = self.check(data)
        self.assertEqual(len(found), 1, found)
        self.assertIn("GLIBC_PRIVATE", found[0])

    def test_libm_function_import_without_needed_is_refused(self):
        unversioned = build_elf(machine=EM_AARCH64, needed=["libc.so.6"],
                                imports=[("pow", STT_FUNC, None)])
        found = self.check(unversioned)
        self.assertTrue(any("imports libm functions" in item and "pow" in item
                            for item in found), found)
        bound = build_elf(machine=EM_AARCH64, needed=["libc.so.6"],
                          imports=[("cbrt", STT_FUNC, 2)],
                          verneed=[("libm.so.6", [("GLIBC_2.17", 2)])])
        found = self.check(bound)
        self.assertTrue(any("needs a libm.so.6 version" in item for item in found), found)
        self.assertTrue(any("cbrt@GLIBC_2.17" in item for item in found), found)

    def test_defined_libm_function_without_needed_is_static_libm(self):
        unstripped = build_elf(machine=EM_AARCH64, needed=["libc.so.6"],
                               symtab=["main", "pow", "__log1p"])
        found = self.check(unstripped)
        self.assertEqual(found, ["defines libm functions without DT_NEEDED libm.so.6 "
                                 "(static libm): pow"])
        dynamic = build_elf(machine=EM_AARCH64, needed=["libc.so.6"], defined=["expm1"])
        self.assertIn("expm1", " ".join(self.check(dynamic)))
        linked = build_elf(machine=EM_AARCH64, needed=["libm.so.6", "libc.so.6"],
                           symtab=["main", "pow"])
        self.assertEqual(self.check(linked), [])

    def test_libc_exports_shared_with_libm_are_not_a_libm_use(self):
        data = build_elf(machine=EM_X86_64, needed=["libc.so.6"],
                         imports=[("ldexp", STT_FUNC, 2), ("frexp", STT_FUNC, 2),
                                  ("copysign", STT_FUNC, 2)],
                         verneed=[("libc.so.6", [("GLIBC_2.2.5", 2)])])
        self.assertEqual(self.check(data), [])
        self.assertIn("missing", " ".join(self.check(data, require_needed=["libm.so.6"])))

    def test_machine_must_match_the_package_architecture(self):
        self.assertEqual(self.check(x86_64_release(), arch="x86_64"), [])
        found = self.check(x86_64_release(), arch="arm64")
        self.assertEqual(found, ["e_machine is x86_64, expected arm64"])
        with self.assertRaises(self.gate.ElfRefused):
            self.check(x86_64_release(), arch="sparc")

    def test_glibc_ceiling_is_numeric(self):
        data = build_elf(machine=EM_X86_64, needed=["libm.so.6", "libc.so.6"],
                         imports=[("__isoc23_strtol", STT_FUNC, 2)],
                         verneed=[("libc.so.6", [("GLIBC_2.38", 2), ("GLIBC_2.9", 3)])])
        self.assertEqual(self.gate.inspect(data)["max_glibc"], "2.38")
        self.assertEqual(self.check(data, max_glibc="2.38"), [])
        self.assertEqual(self.check(data, max_glibc="2.35"),
                         ["needs GLIBC_2.38, ceiling is GLIBC_2.35"])
        with self.assertRaises(self.gate.ElfRefused):
            self.check(data, max_glibc="latest")

    def test_malformed_or_static_inputs_are_refused(self):
        good = x86_64_release()
        cases = {
            "not elf": b"#!/bin/sh\nexit 0\n" + b"\0" * 64,
            "truncated": good[:200],
            "big endian": good[:5] + b"\x02" + good[6:],
            "unknown class": good[:4] + b"\x03" + good[5:],
        }
        for label, data in cases.items():
            with self.subTest(label=label), self.assertRaises(self.gate.ElfRefused):
                self.gate.inspect(data)
        static = bytearray(good)
        # Retype every section as PROGBITS: no .dynamic/.dynsym remain.
        shoff = struct.unpack_from("<Q", static, 40)[0]
        count = struct.unpack_from("<H", static, 60)[0]
        for index in range(1, count):
            struct.pack_into("<I", static, shoff + index * 64 + 4, 1)
        with self.assertRaisesRegex(self.gate.ElfRefused, "not dynamically linked"):
            self.gate.inspect(bytes(static))
        broken = bytearray(good)
        # A versym table that does not cover .dynsym is refused, not guessed.
        for index in range(1, count):
            if struct.unpack_from("<I", broken, shoff + index * 64 + 4)[0] == 0x6FFFFFFF:
                size = struct.unpack_from("<Q", broken, shoff + index * 64 + 32)[0]
                struct.pack_into("<Q", broken, shoff + index * 64 + 32, size - 2)
        with self.assertRaisesRegex(self.gate.ElfRefused, "versym"):
            self.gate.inspect(bytes(broken))

    def test_elf32_armhf_is_parsed(self):
        data = build_elf(machine=EM_ARM, is64=False,
                         needed=["libm.so.6", "libc.so.6"],
                         imports=[("pow", STT_FUNC, 2), ("errno", STT_TLS, 3)],
                         verneed=[("libm.so.6", [("GLIBC_2.29", 2)]),
                                  ("libc.so.6", [("GLIBC_PRIVATE", 3)])])
        info = self.gate.inspect(data)
        self.assertEqual(info["machine_name"], "arm")
        found = self.gate.problems(info, arch="armhf", require_needed=["libm.so.6"])
        self.assertEqual(len(found), 1, found)
        self.assertIn("errno@GLIBC_PRIVATE", found[0])

    def test_cli_refuses_r1178_shape_and_admits_x86_64_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            red = Path(tmp) / "aegis-server-arm64"
            green = Path(tmp) / "aegis-server-x86_64"
            red.write_bytes(arm64_r1178())
            green.write_bytes(x86_64_release())
            refused = subprocess.run(
                [sys.executable, "-I", "-B", str(CLI), "--arch", "arm64",
                 "--require-needed", "libm.so.6", str(red)],
                capture_output=True, text=True, check=False)
            self.assertEqual(refused.returncode, 1, refused.stdout)
            self.assertIn("glibc_private=errno", refused.stdout)
            self.assertIn("REFUSED", refused.stderr)
            self.assertIn("errno@GLIBC_PRIVATE", refused.stderr)
            admitted = subprocess.run(
                [sys.executable, "-I", "-B", str(CLI), "--arch", "amd64",
                 "--require-needed", "libm.so.6", "--max-glibc", "2.35", str(green)],
                capture_output=True, text=True, check=False)
            self.assertEqual(admitted.returncode, 0, admitted.stderr)
            self.assertIn("libm_imports=expm1@GLIBC_2.2.5,log1p@GLIBC_2.2.5,"
                          "log@GLIBC_2.29,pow@GLIBC_2.29", admitted.stdout)
            self.assertIn("PASS", admitted.stdout)
            mixed = subprocess.run(
                [sys.executable, "-I", "-B", str(CLI), str(green), str(red),
                 str(Path(tmp) / "missing")],
                capture_output=True, text=True, check=False)
            self.assertEqual(mixed.returncode, 1)
            self.assertIn("2 of 3 refused", mixed.stderr)

    @unittest.skipUnless(shutil.which("dpkg-deb"), "dpkg-deb is required")
    def test_cli_reads_the_elf_inside_a_deb(self):
        with tempfile.TemporaryDirectory() as tmp:
            for label, payload, expected in (("red", arm64_r1178(), 1),
                                             ("green", x86_64_release(), 0)):
                root = Path(tmp) / label
                binary = root / "usr/local/bin/aegis-server"
                binary.parent.mkdir(parents=True)
                binary.write_bytes(payload)
                binary.chmod(0o755)
                (root / "DEBIAN").mkdir()
                (root / "DEBIAN/control").write_text(
                    "Package: frivane-server\nVersion: 0.0.1\nArchitecture: all\n"
                    "Maintainer: fixture <fixture@example.invalid>\nDescription: fixture\n")
                deb = Path(tmp) / f"{label}.deb"
                subprocess.run(["dpkg-deb", "--root-owner-group", "-Zgzip", "--build",
                                str(root), str(deb)], check=True, capture_output=True)
                result = subprocess.run(
                    [sys.executable, "-I", "-B", str(CLI), "--require-needed", "libm.so.6",
                     "--deb-member", str(deb), "usr/local/bin/aegis-server"],
                    capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, expected, result.stderr)
            missing = subprocess.run(
                [sys.executable, "-I", "-B", str(CLI), "--deb-member",
                 str(Path(tmp) / "green.deb"), "usr/local/bin/aegis-client"],
                capture_output=True, text=True, check=False)
            self.assertEqual(missing.returncode, 1)
            self.assertIn("missing", missing.stderr)

    def test_native_deb_helpers_enforce_ceiling_and_elf_imports(self):
        # Exercise the Linux shell branch on any host with synthetic ELF bytes.
        # Only readelf/uname/version sorting are fixtures; the ELF gate is real.
        shell = r'''source "$1"
shift
uname() { printf 'Linux\n'; }
readelf() {
  if [[ "$2" == "$ABI_TOO_NEW" ]]; then printf 'GLIBC_2.35\n';
  else printf 'GLIBC_2.34\n'; fi
}
sort() { /usr/bin/sort; }
python3() { "$ABI_TEST_PYTHON" "$@"; }
verify_linux_release_abi "$@"
'''
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp) / name for name in (
                'server', 'client', 'debian13', 'ownership', 'split-set')]
            for path in paths:
                path.write_bytes(x86_64_release())
            args = [str(paths[0]), str(paths[1]), '', '', '', '',
                    *(str(path) for path in paths[2:])]

            def run(too_new=''):
                return subprocess.run(
                    ['/bin/bash', '-eu', '-c', shell, 'abi-fixture',
                     str(ROOT / 'scripts/lib/release-abi.sh'), *args],
                    env=dict(os.environ, ABI_TOO_NEW=too_new,
                             ABI_TEST_PYTHON=sys.executable, AEGIS_RELEASE_MAX_GLIBC='2.34'),
                    capture_output=True, text=True, check=False)

            good = run()
            self.assertEqual(good.returncode, 0, good.stderr)
            for path in paths[-2:]:
                with self.subTest(helper=path.name, gate='ceiling'):
                    bad = run(str(path))
                    self.assertNotEqual(bad.returncode, 0, bad.stderr)
                    self.assertIn('requires GLIBC_2.35', bad.stderr)
                with self.subTest(helper=path.name, gate='imports'):
                    path.write_bytes(arm64_r1178())
                    bad = run()
                    self.assertNotEqual(bad.returncode, 0, bad.stderr)
                    self.assertIn('errno@GLIBC_PRIVATE', bad.stderr)
                    path.write_bytes(x86_64_release())

    def test_release_builders_run_the_gate(self):
        abi = (ROOT / "scripts/lib/release-abi.sh").read_text()
        self.assertIn("check-linux-elf-imports.py", abi)
        self.assertIn('--require-needed libm.so.6 \\\n      "${server_binary}" "${client_binary}"',
                      abi)
        split = (ROOT / "scripts/build-split-deb-packages.sh").read_text()
        self.assertIn('--arch "${DEB_ARCH}" --require-needed libm.so.6', split)
        self.assertIn("usr/local/bin/aegis-server", split)
        self.assertIn("usr/local/bin/aegis-client", split)
        driver = (ROOT / "scripts/build-portable-split-deb.sh").read_text()
        probe = driver.index("aegis-portable-libm-probe")
        self.assertLess(probe, driver.index('exec nice -n 19'))
        self.assertIn("--require-needed libm.so.6 --max-glibc 2.35", driver)


if __name__ == "__main__":
    unittest.main()
