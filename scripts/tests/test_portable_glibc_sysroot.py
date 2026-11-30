"""Portable release DEBs must link Ubuntu 22.04 glibc 2.35, not the host's."""

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "scripts/lib/portable_glibc_sysroot.py"
DRIVER = ROOT / "scripts/build-portable-split-deb.sh"


def load():
    assert MODULE.is_file(), MODULE
    spec = importlib.util.spec_from_file_location("portable_glibc_sysroot", MODULE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def newer(left, right):
    def key(version):
        return [int(part) for part in re.findall(r"\d+", version)]

    return key(left) > key(right)


def rfc_date(moment=None):
    """English RFC 2822 Date, including Ubuntu's double space before the hour."""
    from datetime import datetime, timezone

    moment = datetime.now(timezone.utc) if moment is None else moment
    days = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
    months = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
    return (
        f"{days[moment.weekday()]}, {moment.day} {months[moment.month - 1]} {moment.year}  "
        f"{moment.hour}:{moment.minute:02d}:{moment.second:02d} UTC"
    )


class PortableGlibcSysrootTest(unittest.TestCase):
    def prepare_offline(self, dest, cache=None, sources=None):
        spec = importlib.util.spec_from_file_location(
            "fetch_portable_glibc_sysroot", ROOT / "scripts/fetch-portable-glibc-sysroot.py"
        )
        fetcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fetcher)
        lock = load().load_lock()
        payloads = {}
        records = []
        for name, pin in lock["packages"]["amd64"]["packages"].items():
            blob = name.encode()
            pin.update(sha256=hashlib.sha256(blob).hexdigest(), bytes=len(blob))
            payloads[pin["filename"]] = blob
            records.append({
                "Package": name, "Architecture": "amd64", "Version": pin["version"],
                "SHA256": pin["sha256"], "Size": str(pin["bytes"]),
                "Filename": pin["filename"], "_suite": pin["suite"],
            })
        keyring = dest / "keyring.gpg"
        keyring.write_bytes(b"fixture keyring")
        lock["keyring"].update(
            sha256=hashlib.sha256(keyring.read_bytes()).hexdigest(), bytes=keyring.stat().st_size
        )
        lock_path = dest / "lock.json"
        lock_path.write_text(json.dumps(lock))

        def fetch(url, path, timeout, source=None):
            if sources is not None:
                sources.append(source)
            blob = next(blob for filename, blob in payloads.items() if url.endswith(filename))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(blob)
            return {"sha256": hashlib.sha256(blob).hexdigest(), "bytes": len(blob)}

        def run(args, **kwargs):
            if args[0] == "dpkg-deb":
                root = Path(args[-1])
                lib = root / "usr/lib/x86_64-linux-gnu"
                lib.mkdir(parents=True, exist_ok=True)
                (lib / "libc.so").write_text("GROUP ( /lib/x86_64-linux-gnu/libc.so.6 )\n")
                shared = root / "lib/x86_64-linux-gnu"
                shared.mkdir(parents=True, exist_ok=True)
                (shared / "libc.so.6").write_bytes(b"\x7fELF fixture")
                if not (lib / "libc.so.6").is_symlink():
                    (lib / "libc.so.6").symlink_to("../../../lib/x86_64-linux-gnu/libc.so.6")
                # Ubuntu's libc6-dev ships its .so development links absolute.
                (shared / "libmvec.so.1").write_bytes(b"\x7fELF mvec")
                if not (lib / "libmvec.so").is_symlink():
                    (lib / "libmvec.so").symlink_to("/lib/x86_64-linux-gnu/libmvec.so.1")
            return subprocess.CompletedProcess(args, 0)

        with mock.patch.object(fetcher.glibc, "load_lock", return_value=lock), \
                mock.patch.object(fetcher, "fetch", side_effect=fetch), \
                mock.patch.object(fetcher.subprocess, "run", side_effect=run), \
                mock.patch.object(fetcher, "load_suite", side_effect=lambda dest, suite, *args: (
                    [row for row in records if row["_suite"] == suite], {}
                )) as suites, contextlib.redirect_stdout(io.StringIO()):
            manifest = fetcher.prepare(dest, "amd64", keyring, cache)
        return lock_path, manifest, [call.args[1] for call in suites.call_args_list]

    def test_prepare_loads_only_suites_referenced_by_arch_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, suites = self.prepare_offline(Path(tmp))
            self.assertEqual(suites, ["jammy-updates"])

    def test_prepared_tree_tampering_is_refused_with_intact_debs_and_manifest(self):
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            lock_path, _, _ = self.prepare_offline(dest)
            root = dest / "sysroot"
            module.verify_prepared_sysroot(root, lock_path)
            script = root / "usr/lib/x86_64-linux-gnu/libc.so"
            self.assertNotIn("/lib/x86_64-linux-gnu/", script.read_text())
            shared = root / "lib/x86_64-linux-gnu/libc.so.6"
            link = root / "usr/lib/x86_64-linux-gnu/libc.so.6"
            for label, path, mutate in (
                ("shared libc", shared, lambda p: p.write_bytes(b"changed libc")),
                ("linker script", script, lambda p: p.write_text("GROUP ( host.so )\n")),
                ("permissions", shared, lambda p: p.chmod(0o777)),
                ("missing file", shared, lambda p: p.unlink()),
                ("added file", root / "usr/lib/injected.so", lambda p: p.write_bytes(b"new")),
                ("symlink target", link, lambda p: (p.unlink(), p.symlink_to("/host/libc.so.6"))),
            ):
                with self.subTest(label=label):
                    saved = path.read_bytes() if path.is_file() and not path.is_symlink() else None
                    target = path.readlink() if path.is_symlink() else None
                    mode = path.lstat().st_mode & 0o7777 if path.exists() else None
                    mutate(path)
                    with self.assertRaisesRegex(ValueError, "tree"):
                        module.verify_prepared_sysroot(root, lock_path)
                    if path.exists() or path.is_symlink():
                        path.unlink()
                    if target is not None:
                        path.symlink_to(target)
                    elif saved is not None:
                        path.write_bytes(saved)
                        path.chmod(mode)
            module.verify_prepared_sysroot(root, lock_path)
            manifest_path = dest / "manifest.json"
            manifest = json.loads(manifest_path.read_text())
            del manifest["tree"]
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "tree manifest is missing"):
                module.verify_prepared_sysroot(root, lock_path)

    def test_prepare_relativizes_the_absolute_so_links_and_records_them(self):
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            lock_path, manifest, _ = self.prepare_offline(dest)
            link = dest / "sysroot/usr/lib/x86_64-linux-gnu/libmvec.so"
            self.assertEqual(os.readlink(link), "../../../lib/x86_64-linux-gnu/libmvec.so.1")
            self.assertEqual(link.read_bytes(), b"\x7fELF mvec")
            self.assertEqual(manifest["relativized_symlinks"], [{
                "path": "usr/lib/x86_64-linux-gnu/libmvec.so",
                "was": "/lib/x86_64-linux-gnu/libmvec.so.1",
                "now": "../../../lib/x86_64-linux-gnu/libmvec.so.1",
            }])
            self.assertEqual(manifest["transport"], "archive")
            self.assertEqual(manifest["tree"]["usr/lib/x86_64-linux-gnu/libmvec.so"]["target"],
                             "../../../lib/x86_64-linux-gnu/libmvec.so.1")
            self.assertEqual(module.sysroot_link_defects(dest / "sysroot"), [])
            module.verify_prepared_sysroot(dest / "sysroot", lock_path)

    def test_r1178_arm64_absolute_links_are_rewritten_inside_the_sysroot(self):
        """The eight libc6-dev links of glibc-arm64-112g, dangling on x86_64 linux-builder."""
        module = load()
        names = {
            "libBrokenLocale.so": "libBrokenLocale.so.1", "libresolv.so": "libresolv.so.2",
            "libnss_compat.so": "libnss_compat.so.2", "libm.so": "libm.so.6",
            "libanl.so": "libanl.so.1", "libnss_hesiod.so": "libnss_hesiod.so.2",
            "libthread_db.so": "libthread_db.so.1",
            "libc_malloc_debug.so": "libc_malloc_debug.so.0",
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sysroot"
            shared = root / "lib/aarch64-linux-gnu"
            dev = root / "usr/lib/aarch64-linux-gnu"
            shared.mkdir(parents=True)
            dev.mkdir(parents=True)
            for link, target in names.items():
                (shared / target).write_bytes(target.encode())
                (dev / link).symlink_to("/lib/aarch64-linux-gnu/" + target)
            (root / "lib/ld-linux-aarch64.so.1").symlink_to("aarch64-linux-gnu/ld-linux-aarch64.so.1")
            (shared / "ld-linux-aarch64.so.1").write_bytes(b"ld")
            defects = module.sysroot_link_defects(root)
            self.assertEqual(len(defects), 8, defects)
            self.assertIn(
                "usr/lib/aarch64-linux-gnu/libm.so -> /lib/aarch64-linux-gnu/libm.so.6 is absolute",
                defects)
            with self.assertRaisesRegex(ValueError, r"build host .*\(8\).*libm\.so"):
                module.require_contained_links(root)
            changed = module.relativize_sysroot_symlinks(root)
            self.assertEqual(sorted(row["path"].rsplit("/", 1)[1] for row in changed),
                             sorted(names))
            self.assertEqual(os.readlink(dev / "libm.so"), "../../../lib/aarch64-linux-gnu/libm.so.6")
            self.assertEqual((dev / "libm.so").read_bytes(), b"libm.so.6")
            self.assertEqual(os.readlink(root / "lib/ld-linux-aarch64.so.1"),
                             "aarch64-linux-gnu/ld-linux-aarch64.so.1")
            module.require_contained_links(root)
            self.assertEqual(module.relativize_sysroot_symlinks(root), [])

    def test_admission_refuses_absolute_dangling_and_escaping_links(self):
        """A manifest that matches its tree does not excuse a host-resolved link."""
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            lock_path, _, _ = self.prepare_offline(dest)
            root = dest / "sysroot"
            link = root / "usr/lib/x86_64-linux-gnu/libmvec.so"
            manifest_path = dest / "manifest.json"
            original = manifest_path.read_text()
            for label, target, message in (
                ("absolute (prepared by the old fetcher)",
                 "/lib/x86_64-linux-gnu/libmvec.so.1", "is absolute"),
                ("dangling", "../../../lib/x86_64-linux-gnu/libmvec.so.9", "is dangling"),
                ("escaping", "../../../../outside/libmvec.so.1", "leaves the sysroot"),
            ):
                with self.subTest(label=label):
                    link.unlink()
                    link.symlink_to(target)
                    manifest = json.loads(original)
                    manifest["tree"] = module.sysroot_tree_manifest(root)
                    manifest_path.write_text(json.dumps(manifest))
                    with self.assertRaisesRegex(ValueError, message):
                        module.verify_prepared_sysroot(root, lock_path)
            link.unlink()
            link.symlink_to("../../../lib/x86_64-linux-gnu/libmvec.so.1")
            manifest_path.write_text(original)
            module.verify_prepared_sysroot(root, lock_path)
            manifest = json.loads(original)
            del manifest["relativized_symlinks"]
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "predates symlink relativization"):
                module.verify_prepared_sysroot(root, lock_path)
            manifest = json.loads(original)
            manifest["relativized_symlinks"][0]["now"] = "libmvec.so.1"
            manifest_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "relativized link is not in the tree"):
                module.verify_prepared_sysroot(root, lock_path)

    def test_cache_transport_copies_and_hashes_without_curl(self):
        spec = importlib.util.spec_from_file_location(
            "fetch_portable_glibc_sysroot", ROOT / "scripts/fetch-portable-glibc-sysroot.py"
        )
        fetcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fetcher)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "old/indexes/jammy-updates/InRelease"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"signed release text")
            dest = Path(tmp) / "new/indexes/jammy-updates/InRelease"
            out = io.StringIO()
            with mock.patch.object(fetcher.subprocess, "run",
                                   side_effect=AssertionError("network used")), \
                    contextlib.redirect_stdout(out):
                info = fetcher.fetch("https://ports.ubuntu.com/x/InRelease", dest, 60, source)
            self.assertEqual(dest.read_bytes(), b"signed release text")
            self.assertEqual(info["sha256"], hashlib.sha256(b"signed release text").hexdigest())
            self.assertEqual(info["cache"], str(source))
            self.assertIn("CACHE url=https://ports.ubuntu.com/x/InRelease", out.getvalue())
            with self.assertRaisesRegex(ValueError, "cached artifact is missing"):
                fetcher.fetch("https://ports.ubuntu.com/x/Packages.xz",
                              Path(tmp) / "new/Packages.xz", 60, Path(tmp) / "old/absent")
            with self.assertRaisesRegex(ValueError, "same file"):
                fetcher.fetch("https://ports.ubuntu.com/x/InRelease", source, 60, source)

    def test_prepare_from_cache_takes_debs_from_the_earlier_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "earlier"
            cache.mkdir()
            sources = []
            dest = Path(tmp) / "fresh"
            dest.mkdir()
            _, manifest, _ = self.prepare_offline(dest, cache=cache, sources=sources)
            lock = load().load_lock()
            expected = sorted(cache / "debs" / Path(pin["filename"]).name
                              for pin in lock["packages"]["amd64"]["packages"].values())
            self.assertEqual(sorted(sources), expected)
            self.assertEqual(manifest["transport"], f"cache:{cache}")
            spec = importlib.util.spec_from_file_location(
                "fetch_portable_glibc_sysroot", ROOT / "scripts/fetch-portable-glibc-sysroot.py"
            )
            fetcher = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(fetcher)
            keyring = dest / "keyring.gpg"
            with self.assertRaisesRegex(ValueError, "not --dest"):
                fetcher.prepare(dest, "amd64", keyring, dest)
            with self.assertRaisesRegex(ValueError, "cache directory is missing"):
                fetcher.prepare(dest, "amd64", keyring, Path(tmp) / "absent")

    def test_linker_script_keeps_only_the_interpreter_absolute(self):
        module = load()
        jammy = (
            "/* GNU ld script */\n"
            "OUTPUT_FORMAT(elf64-x86-64)\n"
            "GROUP ( /lib/x86_64-linux-gnu/libc.so.6 "
            "/usr/lib/x86_64-linux-gnu/libc_nonshared.a "
            "AS_NEEDED ( /lib64/ld-linux-x86-64.so.2 ) )\n"
        )
        rewritten = module.rewrite_linker_script(jammy)
        self.assertNotIn("/lib/x86_64-linux-gnu/", rewritten)
        self.assertNotIn("/usr/lib/", rewritten)
        self.assertIn("/* GNU ld script */", rewritten)
        self.assertIn("libc.so.6", rewritten)
        self.assertIn("libc_nonshared.a", rewritten)
        self.assertIn("/lib64/ld-linux-x86-64.so.2", rewritten)
        header = "#include <bits/struct_sched_param.h>\n/* GROUP of input devices */\n"
        self.assertEqual(module.rewrite_linker_script(header), header)

        arm64 = (
            "GROUP ( /lib/aarch64-linux-gnu/libc.so.6 "
            "/usr/lib/aarch64-linux-gnu/libc_nonshared.a "
            "AS_NEEDED ( /lib/ld-linux-aarch64.so.1 ) )\n"
        )
        rewritten = module.rewrite_linker_script(arm64)
        self.assertNotIn("/lib/aarch64-linux-gnu/", rewritten)
        self.assertNotIn("/usr/lib/", rewritten)
        self.assertIn("/lib/ld-linux-aarch64.so.1", rewritten)

    def test_rewrite_skips_elf_and_symlinks(self):
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib = root / "usr/lib/x86_64-linux-gnu"
            lib.mkdir(parents=True)
            script = lib / "libc.so"
            script.write_text(
                "GROUP ( /lib/x86_64-linux-gnu/libc.so.6 "
                "/usr/lib/x86_64-linux-gnu/libc_nonshared.a "
                "AS_NEEDED ( /lib64/ld-linux-x86-64.so.2 ) )\n"
            )
            elf = lib / "libc.so.6"
            elf.write_bytes(b"\x7fELF" + b"GROUP ( /lib/x86_64-linux-gnu/libc.so.6 )")
            link = lib / "libm.so"
            link.symlink_to("libm.so.6")
            header = root / "usr/include/pthread.h"
            header.parent.mkdir(parents=True, exist_ok=True)
            header.write_text(
                "/* GROUP */\n#include <bits/struct_sched_param.h>\n"
            )
            changed = module.rewrite_sysroot_scripts(root)
            self.assertEqual(changed, [script])
            self.assertNotIn("/usr/lib/", script.read_text())
            self.assertTrue(elf.read_bytes().startswith(b"\x7fELF"))
            self.assertTrue(link.is_symlink())
            self.assertIn("bits/struct_sched_param.h", header.read_text())

    def test_hash_mismatch_is_refused(self):
        module = load()
        payload = b"libc6-bytes"
        digest = __import__("hashlib").sha256(payload).hexdigest()
        module.require_bytes(payload, sha256=digest, size=len(payload), label="libc6")
        with self.assertRaises(ValueError):
            module.require_bytes(payload, sha256="0" * 64, size=len(payload), label="libc6")
        with self.assertRaises(ValueError):
            module.require_bytes(payload, sha256=digest, size=len(payload) + 1, label="libc6")

    def test_release_identity_accepts_jammy_updates_codename(self):
        module = load()
        module.assert_release_identity(
            {"Origin": "Ubuntu", "Suite": "jammy-updates", "Codename": "jammy"},
            "jammy-updates",
        )
        with self.assertRaises(ValueError):
            module.assert_release_identity(
                {"Origin": "Ubuntu", "Suite": "noble", "Codename": "noble"},
                "jammy-updates",
            )
        with self.assertRaises(ValueError):
            module.assert_release_identity(
                {"Origin": "Debian", "Suite": "jammy", "Codename": "jammy"},
                "jammy",
            )

    def test_ubuntu_pockets_omit_valid_until_and_an_expired_one_is_refused(self):
        module = load()
        module.assert_not_expired({"Date": rfc_date(), "Suite": "jammy"}, "jammy")
        module.assert_not_expired({"Date": rfc_date(), "Suite": "jammy-updates"}, "jammy-updates")
        with self.assertRaises(ValueError):
            module.assert_not_expired(
                {"Date": rfc_date(), "Valid-Until": "Tue, 01 Jan 2020 00:00:00 UTC"},
                "jammy-security",
            )
        module.assert_not_expired(
            {"Date": rfc_date(), "Valid-Until": "Tue, 01 Jan 2035 00:00:00 UTC"},
            "jammy-updates",
        )

    def test_packages_index_row_must_be_unique(self):
        module = load()
        field = (
            "\n aaa 10 main/binary-amd64/Packages.xz\n"
            " bbb 20 main/binary-amd64/Packages.gz\n"
        )
        self.assertEqual(
            module.index_entry(field, "main/binary-amd64/Packages.xz"),
            ("aaa", 10),
        )
        with self.assertRaises(ValueError):
            module.index_entry(field, "main/binary-amd64/missing")

    def test_libc6_dev_must_match_the_newest_libc6(self):
        module = load()
        records = [
            {"Package": "libc6", "Version": "2.35-0ubuntu3.1", "Architecture": "amd64"},
            {"Package": "libc6", "Version": "2.35-0ubuntu3.4", "Architecture": "amd64"},
            {"Package": "libc6", "Version": "2.39-0ubuntu8", "Architecture": "arm64"},
            {"Package": "libc6-dev", "Version": "2.35-0ubuntu3.4", "Architecture": "amd64"},
            {"Package": "libc6-dev", "Version": "2.35-0ubuntu3.1", "Architecture": "amd64"},
            {"Package": "linux-libc-dev", "Version": "5.15.0-100.110", "Architecture": "amd64"},
            {"Package": "linux-libc-dev", "Version": "5.15.0-160.170", "Architecture": "amd64"},
        ]
        chosen = module.choose_versions(records, "amd64", newer)
        self.assertEqual(chosen["libc6"]["Version"], "2.35-0ubuntu3.4")
        self.assertEqual(chosen["libc6-dev"]["Version"], "2.35-0ubuntu3.4")
        self.assertEqual(chosen["linux-libc-dev"]["Version"], "5.15.0-160.170")

        broken = [
            row for row in records
            if not (row["Package"] == "libc6-dev" and row["Version"] == "2.35-0ubuntu3.4")
        ]
        with self.assertRaises(ValueError):
            module.choose_versions(broken, "amd64", newer)

    def test_toolchain_paths_stay_on_the_system_compiler(self):
        module = load()
        self.assertEqual(module.BASELINE, "2.35")
        self.assertEqual(module.compiler_path("amd64"), "/usr/bin/gcc")
        self.assertEqual(module.compiler_path("arm64"), "/usr/bin/aarch64-linux-gnu-gcc")
        self.assertEqual(module.dynamic_linker("amd64"), "/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(module.dynamic_linker("arm64"), "/lib/ld-linux-aarch64.so.1")
        self.assertEqual(module.multiarch("amd64"), "x86_64-linux-gnu")
        self.assertEqual(module.rust_triple("arm64"), "aarch64-unknown-linux-gnu")
        with self.assertRaises(ValueError):
            module.compiler_path("i386")

    def test_gpgv_rejects_a_bad_inrelease(self):
        module = load()
        gpgv = subprocess.run(["gpgv", "--version"], capture_output=True, text=True)
        self.assertEqual(gpgv.returncode, 0, gpgv.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "InRelease").write_text("not a signed release\n")
            (root / "keyring.gpg").write_bytes(b"")
            with self.assertRaises(RuntimeError):
                module.gpgv_verify(root / "InRelease", root / "keyring.gpg", root / "signed")

    def test_driver_pins_baseline_and_refuses_a_higher_gate(self):
        self.assertTrue(DRIVER.is_file(), DRIVER)
        with tempfile.TemporaryDirectory() as tmp:
            sysroot = Path(tmp) / "sysroot"
            lib = sysroot / "usr/lib/x86_64-linux-gnu"
            lib.mkdir(parents=True)
            (lib / "libc.so").write_text("GROUP ( libc.so.6 )\n")
            (sysroot / "aegis-portable-glibc.txt").write_text(
                "baseline=2.35\narch=amd64\n"
            )
            raised = subprocess.run(
                ["bash", str(DRIVER), "--print-env"],
                check=False,
                capture_output=True,
                text=True,
                env={
                    "AEGIS_GLIBC_SYSROOT": str(sysroot),
                    "AEGIS_RELEASE_MAX_GLIBC": "2.39",
                    "PATH": "/usr/bin:/bin",
                },
            )
            self.assertNotEqual(raised.returncode, 0, raised.stdout)
            self.assertIn("2.35", raised.stderr)

            (sysroot / "aegis-portable-glibc.txt").write_text("baseline=2.39\narch=amd64\n")
            noble = subprocess.run(
                ["bash", str(DRIVER), "--print-env"],
                check=False,
                capture_output=True,
                text=True,
                env={"AEGIS_GLIBC_SYSROOT": str(sysroot), "PATH": "/usr/bin:/bin"},
            )
            self.assertNotEqual(noble.returncode, 0, noble.stdout)

    def test_inrelease_date_must_be_present_and_not_stale(self):
        module = load()
        from datetime import datetime, timedelta, timezone

        now = datetime.now(timezone.utc)
        with self.assertRaises(ValueError):
            module.assert_not_expired({"Suite": "jammy"}, "jammy")
        with self.assertRaises(ValueError):
            module.assert_not_expired(
                {"Date": rfc_date(now - timedelta(days=45)), "Suite": "jammy"},
                "jammy",
            )
        with self.assertRaises(ValueError):
            module.assert_not_expired(
                {"Date": rfc_date(now + timedelta(days=3))},
                "jammy-updates",
            )
        module.assert_not_expired({"Date": rfc_date(now)}, "jammy-updates")
        module.assert_not_expired(
            {"Date": "Tue, 10 Nov 2026  0:12:27 UTC"},
            "jammy-updates",
            now=datetime(2026, 11, 10, 12, 0, tzinfo=timezone.utc),
        )

    def test_driver_refuses_a_marker_without_the_locked_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            sysroot = Path(tmp) / "sysroot"
            lib = sysroot / "usr/lib/x86_64-linux-gnu"
            lib.mkdir(parents=True)
            (lib / "libc.so").write_text("GROUP ( libc.so.6 )\n")
            (sysroot / "aegis-portable-glibc.txt").write_text(
                "baseline=2.35\narch=amd64\n"
            )
            env = subprocess.run(
                ["bash", str(DRIVER), "--print-env"],
                check=False,
                capture_output=True,
                text=True,
                env={"AEGIS_GLIBC_SYSROOT": str(sysroot), "PATH": "/usr/bin:/bin"},
            )
            self.assertNotEqual(env.returncode, 0, env.stdout)
            self.assertIn("manifest", env.stderr)

    def test_lock_pins_the_reviewed_debs_and_ignores_a_newer_row(self):
        module = load()
        lock = module.load_lock()
        self.assertEqual(
            lock["keyring"]["sha256"],
            "80a36b0a6de2f69f49d2df75ef473ccde121e9e190b9ea01d20a4f63778d5c31",
        )
        self.assertEqual(lock["keyring"]["bytes"], 3607)
        self.assertEqual(lock["signer"]["primary"], "F6ECB3762474EDA9D21B7022871920D1991BC93C")
        libc = lock["packages"]["amd64"]["packages"]["libc6"]
        self.assertEqual(libc["version"], "2.35-0ubuntu3.18")
        self.assertEqual(
            libc["sha256"],
            "cbed4dfa159019c759edae73ece1af67817e163686ad8925a26c90849ba1660a",
        )
        arm = lock["packages"]["arm64"]["packages"]["libc6"]
        self.assertEqual(
            arm["sha256"],
            "552390697756c005f8eff39b03392b2d8c6e148420c3e237d779fb44e54b5e72",
        )
        self.assertEqual(lock["packages"]["arm64"]["archive"], "https://ports.ubuntu.com/ubuntu-ports")
        pinned = lock["packages"]["amd64"]["packages"]
        newer_row = {
            "Package": "libc6",
            "Version": "2.35-0ubuntu3.99",
            "Architecture": "amd64",
            "SHA256": "ab" * 32,
            "Size": "10",
            "Filename": "pool/main/g/glibc/libc6_2.35-0ubuntu3.99_amd64.deb",
            "_suite": "jammy-updates",
        }
        locked_row = {
            "Package": "libc6",
            "Version": pinned["libc6"]["version"],
            "Architecture": "amd64",
            "SHA256": pinned["libc6"]["sha256"],
            "Size": str(pinned["libc6"]["bytes"]),
            "Filename": pinned["libc6"]["filename"],
            "_suite": pinned["libc6"]["suite"],
        }
        records = [newer_row, locked_row]
        for name in ("libc6-dev", "linux-libc-dev"):
            pin = pinned[name]
            records.append({
                "Package": name,
                "Version": pin["version"],
                "Architecture": "amd64",
                "SHA256": pin["sha256"],
                "Size": str(pin["bytes"]),
                "Filename": pin["filename"],
                "_suite": pin["suite"],
            })
        chosen = module.select_locked_versions(records, "amd64", pinned)
        self.assertEqual(chosen["libc6"]["Version"], "2.35-0ubuntu3.18")
        records.remove(locked_row)
        with self.assertRaises(ValueError):
            module.select_locked_versions(records, "amd64", pinned)
        with self.assertRaises(ValueError):
            module.require_keyring_bytes(b"not-the-ubuntu-keyring", lock)
        status = (
            "[GNUPG:] VALIDSIG F6ECB3762474EDA9D21B7022871920D1991BC93C "
            "2026-11-10 1794269817 0 4 0 1 10 01 "
            "F6ECB3762474EDA9D21B7022871920D1991BC93C"
        )
        module.require_reviewed_signer([status], lock["signer"]["primary"])
        with self.assertRaises(ValueError):
            module.require_reviewed_signer([status], "A" * 40)
        with self.assertRaises(ValueError):
            module.require_reviewed_signer(["[GNUPG:] GOODSIG AA Ubuntu"], lock["signer"]["primary"])
        fetch = (ROOT / "scripts/fetch-portable-glibc-sysroot.py").read_text()
        self.assertIn("select_locked_versions", fetch)
        self.assertNotIn("choose_versions", fetch)

    def test_driver_prints_the_jammy_wrapper_when_the_manifest_matches(self):
        module = load()
        payload = {
            "libc6": b"libc6-bytes",
            "libc6-dev": b"libc6-dev-bytes",
            "linux-libc-dev": b"linux-libc-dev-bytes",
        }
        lock = module.load_lock()
        for arch, entry in lock["packages"].items():
            for name, pin in entry["packages"].items():
                blob = payload[name] + arch.encode()
                pin["sha256"] = hashlib.sha256(blob).hexdigest()
                pin["bytes"] = len(blob)
                pin["filename"] = f"pool/main/g/glibc/{name}_{pin['version']}_{arch}.deb"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib = root / "scripts/lib"
            lib.mkdir(parents=True)
            shutil.copy(DRIVER, root / "scripts/build-portable-split-deb.sh")
            shutil.copy(MODULE, lib / "portable_glibc_sysroot.py")
            shutil.copy(ROOT / "scripts/lib/portable-cross-arm64.sh", lib)
            (lib / "portable-glibc-2.35.lock.json").write_text(json.dumps(lock))
            parent = root / "prepared"
            sysroot = parent / "sysroot"
            multi = sysroot / "usr/lib/x86_64-linux-gnu"
            multi.mkdir(parents=True)
            (multi / "libc.so").write_text("GROUP ( libc.so.6 )\n")
            pinned = lock["packages"]["amd64"]["packages"]
            marker = [
                "baseline=2.35",
                "arch=amd64",
                "libc6=" + pinned["libc6"]["version"],
                "libc6-dev=" + pinned["libc6-dev"]["version"],
                "linux-libc-dev=" + pinned["linux-libc-dev"]["version"],
            ]
            (sysroot / "aegis-portable-glibc.txt").write_text("\n".join(marker) + "\n")
            debs = parent / "debs"
            debs.mkdir()
            deb_info = {}
            for name, pin in pinned.items():
                blob = payload[name] + b"amd64"
                (debs / Path(pin["filename"]).name).write_bytes(blob)
                deb_info[name] = {
                    "version": pin["version"],
                    "sha256": pin["sha256"],
                    "bytes": pin["bytes"],
                    "suite": pin["suite"],
                }
            manifest = {
                "baseline": "2.35",
                "arch": "amd64",
                "archive": lock["packages"]["amd64"]["archive"],
                "keyring": {
                    "sha256": lock["keyring"]["sha256"],
                    "bytes": lock["keyring"]["bytes"],
                },
                "signer": {"primary": lock["signer"]["primary"]},
                "debs": deb_info,
                "tree": module.sysroot_tree_manifest(sysroot),
                "relativized_symlinks": [],
            }
            (parent / "manifest.json").write_text(json.dumps(manifest))
            env = subprocess.run(
                ["bash", str(root / "scripts/build-portable-split-deb.sh"), "--print-env"],
                check=False,
                capture_output=True,
                text=True,
                env={"AEGIS_GLIBC_SYSROOT": str(sysroot), "PATH": "/usr/bin:/bin"},
            )
            self.assertEqual(env.returncode, 0, env.stderr)
            self.assertIn("AEGIS_RELEASE_MAX_GLIBC=2.35\n", env.stdout)
            self.assertIn("CARGO_NET_OFFLINE=true\n", env.stdout)
            self.assertIn(f"--sysroot={sysroot}", env.stdout)
            self.assertIn("/usr/bin/gcc", env.stdout)
            wrapper = (parent / "portable-bin/aegis-portable-gcc").read_text()
            self.assertIn("exec /usr/bin/gcc", wrapper)
            self.assertIn(f"--sysroot={sysroot}", wrapper)
            # The generated wrappers must not invalidate a subsequent build.
            module.verify_prepared_sysroot(sysroot, lib / "portable-glibc-2.35.lock.json")
            (debs / Path(pinned["libc6"]["filename"]).name).write_bytes(b"tampered")
            refused = subprocess.run(
                ["bash", str(root / "scripts/build-portable-split-deb.sh"), "--print-env"],
                check=False,
                capture_output=True,
                text=True,
                env={"AEGIS_GLIBC_SYSROOT": str(sysroot), "PATH": "/usr/bin:/bin"},
            )
            self.assertNotEqual(refused.returncode, 0, refused.stdout)
            self.assertIn("sha256", refused.stderr)


if __name__ == "__main__":
    unittest.main()
