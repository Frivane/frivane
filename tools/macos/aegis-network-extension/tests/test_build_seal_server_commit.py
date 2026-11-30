"""Mac-only release: servers built, gated and signed at an earlier commit.

build_seal.py accepts `--server-commit` only when that commit is an ancestor of
the sealed commit and every change since then lies under MAC_ONLY.
"""
import importlib.util
import json
import pathlib
import sys
import unittest

SPEC = importlib.util.spec_from_file_location(
    "test_build_seal", pathlib.Path(__file__).with_name("test_build_seal.py"))
BASE = importlib.util.module_from_spec(SPEC)
sys.modules["test_build_seal"] = BASE
SPEC.loader.exec_module(BASE)
REL, git, elf, sha = BASE.REL, BASE.git, BASE.elf, BASE.sha


class MacOnlyServerCommitTests(BASE.SealTests):
    """Servers signed at an earlier commit, reused for a Mac-only change."""

    def commit_change(self, relative, text):
        path = self.tree / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        git(self.tree, "add", "-A")
        git(self.tree, "commit", "-q", "-m", "change " + relative)
        return git(self.tree, "rev-parse", "HEAD")

    def test_a_mac_only_change_reuses_the_signed_servers(self):
        server = self.commit
        mac = self.commit_change(str(REL / "src/bin/host/own_server_style.rs"), "// look\n")
        mac = self.commit_change("docs/operations/change-and-incident-log.md", "entry\n")
        plain = self.seal(commit=mac)
        self.assertNotEqual(plain.returncode, 0, "servers do not carry the Mac commit")
        self.assertIn(f"does not carry commit {mac}", plain.stderr)
        done = self.seal(commit=mac, server_commit=server)
        self.assertEqual(done.returncode, 0, done.stderr)
        approve = done.stdout.strip()
        document = json.loads((self.out / "build-seal.json").read_text())
        self.assertEqual((document["commit"], document["server_commit"]), (mac, server))
        opened = self.open(approve, commit=mac)
        self.assertEqual(opened.returncode, 0, opened.stderr)
        self.assertEqual(self.open(approve, "copied", commit=mac,
                                   directory=self.dir / "run").returncode, 0)

    def test_any_other_change_since_the_server_commit_refuses(self):
        server = self.commit
        self.commit_change(str(REL / "src/bin/host/own_server_window.rs"), "// ok\n")
        for relative in ("aegis-server/src/relay.rs", "aegis-client/src/lib.rs",
                         str(REL / "src/lib.rs"), "scripts/install.sh"):
            head = self.commit_change(relative, "changed\n")
            refused = self.seal(commit=head, server_commit=server)
            self.assertNotEqual(refused.returncode, 0, relative)
            self.assertIn("server inputs changed since the server commit: " + relative,
                          refused.stderr)
            self.assertFalse(self.out.exists(), "a refused seal writes nothing")
            git(self.tree, "reset", "-q", "--hard", "HEAD~1")

    def test_the_server_commit_must_be_an_ancestor_and_a_full_hash(self):
        mac = self.commit_change(str(REL / "src/bin/host/own_server_style.rs"), "// look\n")
        for bad, message in (("f" * 40, "is not an ancestor"),
                             (self.commit[:12], "not a full hash")):
            refused = self.seal(commit=mac, server_commit=bad)
            self.assertNotEqual(refused.returncode, 0, bad)
            self.assertIn(message, refused.stderr)
        # Servers that carry neither commit are refused as before.
        self.x86.write_bytes(elf(62, "0" * 40))
        refused = self.seal(commit=mac, server_commit=self.commit)
        self.assertIn("does not carry commit " + self.commit, refused.stderr)

    def test_a_server_commit_change_after_sealing_is_refused(self):
        server = self.commit
        mac = self.commit_change(str(REL / "src/bin/host/own_server_style.rs"), "// look\n")
        done = self.seal(commit=mac, server_commit=server)
        self.assertEqual(done.returncode, 0, done.stderr)
        path = self.out / "build-seal.json"
        document = json.loads(path.read_text())
        path.write_text(json.dumps({**document, "server_commit": mac}))
        self.refused("unexpected form", sha(path), commit=mac)
        # A later non-Mac change on the tree makes the same seal inadmissible.
        path.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n")
        approve = sha(path)
        self.assertEqual(self.open(approve, "check", commit=mac).returncode, 0)
        later = self.commit_change("aegis-server/src/relay.rs", "changed\n")
        self.refused(f"sealed commit {mac} is not this commit {later}", approve, command="check",
                     commit=later)


if __name__ == "__main__":
    unittest.main(defaultTest="MacOnlyServerCommitTests")
