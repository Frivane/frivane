"""The combined `frivane` DEB lists no shared system directory.

Review int2 finding 1: scripts/build-deb-package.sh built the combined DEB
with plain dpkg-deb, so it listed /usr/local/bin, /usr/local, /usr and the
other shared parents. dpkg removes a listed directory that no other package
lists once it is empty, so `apt purge aegis` removed a stock, empty
/usr/local/bin (the r1203/r1205 class the split packages already fixed).
These tests run the builder's real hook and archive steps on a stand-in
package root, then install and purge the result with unprivileged dpkg.
"""

import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

from split_deb_builder_fixture import native_ownership_bytes


ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "scripts/build-deb-package.sh"
SPLIT_BUILDER = ROOT / "scripts/build-split-deb-packages.sh"
VERSION = "0.3.50"
# Every shared parent of the combined package root (build-package-root.sh).
SHARED_PARENTS = ("/etc", "/etc/default", "/etc/systemd", "/etc/systemd/system", "/usr",
                  "/usr/lib", "/usr/lib/systemd", "/usr/lib/systemd/system",
                  "/usr/lib/systemd/system-preset", "/usr/lib/sysusers.d",
                  "/usr/lib/tmpfiles.d", "/usr/local", "/usr/local/bin", "/usr/local/lib",
                  "/usr/local/sbin", "/usr/share", "/usr/share/doc", "/var", "/var/lib",
                  "/var/log")
# A stand-in for the real package root: the same directories, small files.
ROOTFS_FILES = (
    "usr/local/bin/aegis-server", "usr/local/bin/aegis-client",
    "usr/local/sbin/aegis-origin-guard.sh",
    "usr/lib/systemd/system/aegis-server.service",
    "usr/lib/systemd/system/aegis-client.service",
    "usr/lib/systemd/system/aegis-origin-guard.service",
    "usr/lib/systemd/system-preset/90-aegis.preset",
    "usr/lib/sysusers.d/aegis-server.conf", "usr/lib/tmpfiles.d/aegis-server.conf",
    "usr/lib/tmpfiles.d/aegis-client.conf", "etc/default/aegis-server",
    "etc/default/aegis-client", "etc/systemd/system/aegis-wide.service",
    "usr/local/lib/aegis/helpers/lib/root-state.sh",
    "usr/share/aegis/examples/aegis-server.toml.example",
    "usr/share/aegis/scripts/package-client-bundle.sh",
    "usr/share/doc/aegis/README.Debian",
    "usr/share/doc/aegis/third-party/h2/LICENSE",
)
ROOTFS_DIRS = ("etc/aegis/server", "etc/aegis/client", "var/lib/aegis-server",
               "var/lib/aegis-client", "var/log/aegis-client")
RECORD = "var/lib/aegis-package/aegis.created-dirs"

DPKG_ROOT_RUN = (sys.platform.startswith("linux") and
                 all(shutil.which(tool) for tool in ("dpkg", "dpkg-deb", "fakeroot")))


def shell_function(source, name):
    match = re.search(r"^" + re.escape(name) + r"\(\) \{\n.*?^\}\n", source, re.M | re.S)
    assert match is not None, name
    return match.group(0)


def builder_steps(source):
    """The builder's staging, hook writing and archive steps, verbatim."""
    start = source.index('cp -R "${ROOTFS_DIR}/." "${STAGE_DIR}/"\n')
    finish = source.index('assemble_combined_deb "${UNVERIFIED_DEB}"\n', start)
    return source[start:finish] + 'assemble_combined_deb "${UNVERIFIED_DEB}"\n'


def build_combined(base):
    """Собрать combined-DEB с настоящей native-проверкой владельцев."""
    source = BUILDER.read_text()
    arch = subprocess.run(["dpkg", "--print-architecture"], capture_output=True, text=True,
                          check=True).stdout.strip()
    rootfs, stage, out = base / "rootfs", base / "work/deb-stage", base / "out"
    for relative in ROOTFS_FILES:
        path = rootfs / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\nexit 0\n")
        path.chmod(0o755 if "/bin/" in relative or "/sbin/" in relative else 0o644)
    for relative in ROOTFS_DIRS:
        (rootfs / relative).mkdir(parents=True, exist_ok=True)
    native = base / "native-deb-ownership"
    with native.open("xb") as stream:
        stream.write(native_ownership_bytes(ROOT))
    native.chmod(0o555)
    out.mkdir(parents=True)
    deb_name = "frivane_%s_%s.deb" % (VERSION, arch)
    script = ("set -euo pipefail\numask 022\n" +
              "ROOT=%s\nSPLIT_DEB_BUILDER=%s\nROOTFS_DIR=%s\nSTAGE_DIR=%s\n"
              "DEBIAN_DIR=%s/DEBIAN\nUNVERIFIED_DIR=%s\nDEB_NAME=%s\n"
              "VERSION=%s\nDEB_ARCH=%s\n"
              % tuple(shlex.quote(str(value)) for value in
                      (ROOT, SPLIT_BUILDER, rootfs, stage, stage, out, deb_name, VERSION,
                       arch)) +
              '. "${ROOT}/scripts/lib/release-path-remap.sh"\n' +
              "cargo() { :; }\n" +
              shell_function(source, "load_split_shared_parent_tools") +
              shell_function(source, "assemble_combined_deb") +
              'load_split_shared_parent_tools\nmkdir -p "${DEBIAN_DIR}"\n' +
              builder_steps(source))
    built = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=300,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C",
                                "AEGIS_DEB_OWNERSHIP_BINARY": str(native)})
    if built.returncode != 0:
        raise AssertionError(built.stdout[-2000:] + built.stderr[-2000:])
    return out / deb_name


def stock_root(base, absent=()):
    """Stock shared directories; only /usr/local/bin and /usr/local/sbin are empty."""
    root = base / "root"
    for name in SHARED_PARENTS:
        if name not in absent:
            (root / name.lstrip("/")).mkdir(parents=True, exist_ok=True)
    for name in SHARED_PARENTS:
        if name not in absent and name not in ("/usr/local/bin", "/usr/local/sbin"):
            (root / name.lstrip("/") / "stock-sentinel").write_text("stock\n")
    for current, _dirnames, _filenames in os.walk(root):
        os.chmod(current, 0o755)
    return root


def dpkg_in_root(case, root, stub):
    """Unprivileged dpkg on a separate root: fakeroot, chrootless scripts."""
    for name in ("info", "updates", "triggers"):
        (root / "var/lib/dpkg" / name).mkdir(parents=True, exist_ok=True)
    (root / "var/lib/dpkg/status").touch()
    command = ["fakeroot", "dpkg", "--force-not-root", "--force-script-chrootless",
               "--force-bad-path", "--force-depends", "--root=" + str(root), "--log=/dev/null"]

    def run(*args):
        done = subprocess.run([*command, *args], capture_output=True, text=True, timeout=120,
                              env={"PATH": str(stub) + ":/usr/sbin:/usr/bin:/sbin:/bin",
                                   "LANG": "C"})
        case.assertEqual(done.returncode, 0, done.stdout[-2000:] + done.stderr[-2000:])
        return done
    return run


@unittest.skipUnless(DPKG_ROOT_RUN, "needs Linux dpkg, dpkg-deb and fakeroot (run unprivileged)")
class CombinedDebSharedParents(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="aegis-combined-deb-")
        cls.base = Path(cls.tmp.name).resolve()
        cls.base.chmod(0o700)
        cls.deb = build_combined(cls.base / "build")
        cls.stub = cls.base / "stub"
        cls.stub.mkdir()
        for tool in ("systemctl", "systemd-tmpfiles", "systemd-sysusers"):
            (cls.stub / tool).write_text("#!/bin/sh\nexit 0\n")
            (cls.stub / tool).chmod(0o755)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_the_archive_lists_only_aegis_named_directories(self):
        members = subprocess.run(["dpkg-deb", "--contents", str(self.deb)], check=True,
                                 capture_output=True, text=True).stdout.splitlines()
        directories = {"/" + os.path.normpath(line.split()[-1]) for line in members
                       if line.startswith("d")}
        self.assertEqual(directories & {"/.", *SHARED_PARENTS}, set())
        self.assertTrue(all(re.search(r"/aegis(?:-[^/]*)?(?:/|$)", name) for name in directories),
                        directories)
        self.assertIn("/var/lib/aegis-client", directories)
        control = self.base / "control"
        subprocess.run(["dpkg-deb", "--control", str(self.deb), str(control)], check=True)
        for hook in ("preinst", "postinst", "prerm", "postrm"):
            self.assertNotIn("AEGIS_SHARED_PARENTS", (control / hook).read_text(), hook)
            self.assertNotIn("AEGIS_RECORD_", (control / hook).read_text(), hook)
        preinst = (control / "preinst").read_text()
        self.assertIn("for dir in " + " ".join(SHARED_PARENTS) + "; do", preinst)
        self.assertIn("/aegis.created-dirs", preinst)
        self.assertIn("aegis.created-dirs", (control / "postrm").read_text())

    def test_purge_keeps_every_stock_shared_directory(self):
        root = stock_root(self.base / "stock")
        dpkg = dpkg_in_root(self, root, self.stub)
        dpkg("--install", str(self.deb))
        listed = set((root / "var/lib/dpkg/info/frivane.list").read_text().splitlines())
        self.assertEqual(listed & {"/.", *SHARED_PARENTS}, set())
        self.assertTrue((root / "usr/local/bin/aegis-server").is_file())
        self.assertFalse(os.path.lexists(root / "var/lib/aegis-package"))
        dpkg("--remove", "frivane")
        dpkg("--purge", "frivane")
        for name in SHARED_PARENTS:
            self.assertTrue((root / name.lstrip("/")).is_dir(), name + " removed by purge")
        self.assertEqual(list((root / "usr/local/bin").iterdir()), [])
        self.assertEqual(list((root / "usr/local/sbin").iterdir()), [])
        for name in ("usr/local/lib/aegis", "usr/share/aegis", "usr/share/doc/aegis",
                     "var/lib/aegis-client"):
            self.assertFalse(os.path.lexists(root / name), name)

    def test_purge_removes_only_the_parents_its_preinst_created(self):
        root = stock_root(self.base / "absent", absent=("/usr/local/bin", "/usr/local/sbin"))
        dpkg = dpkg_in_root(self, root, self.stub)
        dpkg("--install", str(self.deb))
        self.assertTrue((root / "usr/local/sbin/aegis-origin-guard.sh").is_file())
        self.assertEqual(sorted((root / RECORD).read_text().splitlines()),
                         ["/usr/local/bin", "/usr/local/sbin"])
        dpkg("--remove", "frivane")
        self.assertTrue((root / "usr/local/bin").is_dir())
        dpkg("--purge", "frivane")
        self.assertFalse(os.path.lexists(root / "usr/local/bin"))
        self.assertFalse(os.path.lexists(root / "usr/local/sbin"))
        self.assertFalse(os.path.lexists(root / "var/lib/aegis-package"))
        self.assertTrue((root / "usr/local/stock-sentinel").is_file())


if __name__ == "__main__":
    unittest.main()
