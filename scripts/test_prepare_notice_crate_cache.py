#!/usr/bin/env python3
"""Notice crate cache: pinned bytes, private modes; no Cargo and no network."""
import gzip
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import tarfile
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CACHE = load("notice_crate_cache", SCRIPTS / "prepare-notice-crate-cache.py")
NOTICES = load("notice_generator_for_cache", SCRIPTS / "generate-third-party-notices.py")
LICENSE = b"Fixture license\n"


def crate(stem, extra=(), mode=0o644):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        files = [(f"{stem}/Cargo.toml", b'[package]\nname = "demo"\n'), (f"{stem}/LICENSE", LICENSE)]
        for name, data in files:
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(data), mode
            archive.addfile(member, io.BytesIO(data))
        for member in extra:
            archive.addfile(member)
    return gzip.compress(buffer.getvalue(), mtime=0)


class CacheContract(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.home = self.base / "cargo-home"
        self.store = self.home / "registry/cache/index.example"
        self.store.mkdir(parents=True)
        self.output = self.base / "private"
        self.addCleanup(os.umask, os.umask(0o022))

    def document(self, **archives):
        return {"schema": CACHE.SCHEMA,
                "packages": [{"name": name, "version": "1.0.0", "source": CACHE.REGISTRY}
                             for name in archives] +
                            [{"name": "local", "version": "1.0.0", "source": "third_party/local"}],
                "registry_checksums": {f"{name} 1.0.0": hashlib.sha256(raw).hexdigest()
                                       for name, raw in archives.items()}}

    def keep(self, name, raw):
        (self.store / f"{name}-1.0.0.crate").write_bytes(raw)

    def package(self, name="demo"):
        return self.output / "registry/src" / CACHE.REGISTRY_DIRECTORY / f"{name}-1.0.0"

    def test_login_umask_0002_no_longer_decides_the_result(self):
        raw = crate("demo-1.0.0", mode=0o777)
        self.keep("demo", raw)
        os.umask(0o002)
        # What Cargo leaves behind under that umask is still refused.
        shared = self.home / "registry/src/index.example/demo-1.0.0"
        shared.mkdir(parents=True)
        (shared / "LICENSE").write_bytes(LICENSE)
        self.assertTrue(shared.stat().st_mode & 0o020)
        with self.assertRaisesRegex(ValueError, "unsafe upstream license source"):
            NOTICES.license_sources(shared, None)
        self.assertEqual(CACHE.prepare(self.document(demo=raw), self.home, self.output),
                         {"cached": 1, "downloaded": 0})
        self.assertEqual(NOTICES.license_sources(self.package(), None), [("LICENSE", LICENSE)])
        for path in self.output.rglob("*"):
            self.assertFalse(path.stat().st_mode & 0o022, path)
        self.assertEqual(os.umask(0o002), 0o002)
        self.assertTrue(shared.stat().st_mode & 0o020)

    def test_package_outside_every_lockfile_is_named_then_fetched(self):
        here, away = crate("here-1.0.0"), crate("away-1.0.0")
        self.keep("here", here)
        document = self.document(here=here, away=away)
        with self.assertRaisesRegex(CACHE.Refused, "1 pinned archives .*: away 1.0.0$"):
            CACHE.prepare(document, self.home, self.output)
        self.assertFalse(self.output.exists())
        asked = []

        def fetch(name, version):
            asked.append((name, version))
            return away
        self.assertEqual(CACHE.prepare(document, self.home, self.output, fetch),
                         {"cached": 1, "downloaded": 1})
        self.assertEqual(asked, [("away", "1.0.0")])
        self.assertEqual((self.package("away") / "LICENSE").read_bytes(), LICENSE)

    def test_bytes_that_differ_from_the_pin_are_refused(self):
        raw, other = crate("demo-1.0.0"), crate("demo-1.0.0", mode=0o600)
        with self.assertRaisesRegex(CACHE.Refused, "downloaded archive differs"):
            CACHE.prepare(self.document(demo=raw), self.home, self.output, lambda *_: other)
        self.keep("demo", other)
        # A wrong cached archive is reported, never replaced by a download.
        with self.assertRaisesRegex(CACHE.Refused, "cached archive differs"):
            CACHE.prepare(self.document(demo=raw), self.home, self.output, lambda *_: raw)
        self.assertFalse(self.output.exists())

    def test_links_and_foreign_paths_are_refused(self):
        def member(name, kind=tarfile.REGTYPE, link=""):
            item = tarfile.TarInfo(name)
            item.type, item.linkname = kind, link
            return item
        cases = {"symlink": member("demo-1.0.0/NOTICE", tarfile.SYMTYPE, "/etc/hosts"),
                 "hardlink": member("demo-1.0.0/NOTICE", tarfile.LNKTYPE, "demo-1.0.0/LICENSE"),
                 "parent": member("demo-1.0.0/../escape"), "absolute": member("/escape"),
                 "sibling": member("other-1.0.0/LICENSE"), "repeated": member("demo-1.0.0/LICENSE"),
                 "bare": member("demo-1.0.0")}
        for label, item in cases.items():
            raw = crate("demo-1.0.0", [item])
            with self.subTest(label), self.assertRaises((CACHE.Refused, OSError)):
                CACHE.prepare(self.document(demo=raw), self.home, self.output, lambda *_: raw)
            self.assertFalse(self.output.exists())
            self.assertFalse((self.base / "escape").exists())

    def test_existing_output_is_never_reused_or_removed(self):
        raw = crate("demo-1.0.0")
        self.keep("demo", raw)
        self.output.mkdir()
        (self.output / "kept").write_text("kept")
        with self.assertRaises(FileExistsError):
            CACHE.prepare(self.document(demo=raw), self.home, self.output)
        self.assertEqual((self.output / "kept").read_text(), "kept")

    def test_package_without_a_pinned_digest_is_refused(self):
        document = self.document(demo=crate("demo-1.0.0"))
        document["registry_checksums"] = {}
        with self.assertRaisesRegex(CACHE.Refused, "no pinned archive digest: demo 1.0.0"):
            CACHE.prepare(document, self.home, self.output)


if __name__ == "__main__":
    unittest.main()
