#!/usr/bin/env python3
"""Local link regressions, including real Git push/PR change selection."""

import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("doc_links", Path(__file__).with_name("check-doc-links.py"))
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


class Links(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        CHECKER.anchors.cache_clear()

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def check(self, text):
        return CHECKER.check_file(self.root, self.write("docs/source.md", text))

    def test_links_images_references_html_and_unicode_anchors(self):
        self.write("README.md", "# Hello, `world`!\n# Hello, world!\n## Привет мир\n"
                   "Setext heading\n---\n<a id='custom'></a>\n")
        self.write("docs/image file.svg", "<svg/>")
        self.assertEqual(self.check(
            "[inline](../README.md#hello-world)\n"
            "[duplicate](../README.md#hello-world-1)\n"
            "[unicode](../README.md#%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82-%D0%BC%D0%B8%D1%80)\n"
            "[setext](../README.md#setext-heading)\n"
            "![image](<image file.svg>)\n"
            "[ref][guide]\n[collapsed][]\n[shortcut]\n"
            "[guide]: ../README.md#custom 'Guide'\n"
            "[collapsed]: ../README.md\n[shortcut]: ../README.md\n"
            "<a href='../README.md#custom'>HTML</a>\n"
            "<img src='image%20file.svg'>\n"
            "[remote](https://example.invalid/no-network#absent)\n"
            "[mail](mailto:inert@example.invalid)\n"), [])

    def test_missing_targets_anchors_and_reference_fail(self):
        self.write("README.md", "# Present\n")
        errors = self.check("[file](missing.md)\n[anchor](../README.md#absent)\n"
                            "[reference][undefined]\n<img src='missing.svg'>\n")
        self.assertEqual(len(errors), 4)
        for phrase in ("missing target", "missing anchor", "undefined link reference"):
            self.assertTrue(any(phrase in error for error in errors))

    def test_examples_are_not_live_links_or_headings(self):
        self.assertEqual(self.check("```markdown\n[x](missing.md)\n# Fake\n```\n"
                                    "~~~\n[x](missing.md)\n~~~\n"
                                    "    [x](missing.md)\n`[x](missing.md)`\n"
                                    "<!-- [x](missing.md) -->\n"
                                    "\\[x](missing.md)\n[^note]: Footnote text.\n"), [])
        source = self.write("target.md", "```\n# Fake\n```\n# Real\n")
        self.assertNotIn("fake", CHECKER.anchors(source))

    def test_balanced_destination_parentheses_and_query(self):
        self.write("docs/a(b).md", "# Found\n")
        self.assertEqual(self.check('[x](a(b).md?raw=1#found "title")'), [])

    def test_links_cannot_escape_repository_through_paths_or_symlinks(self):
        self.assertIn("leaves repository", self.check("[x](../../outside.md)")[0])
        (self.root / "docs/link.md").symlink_to(self.root.parent / "outside.md")
        self.assertIn("leaves repository", self.check("[x](link.md)")[0])

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], stderr=subprocess.DEVNULL).decode().strip()

    def commit(self):
        self.git("add", ".")
        self.git("-c", "user.name=degree team", "-c", "user.email=degree-team@users.noreply.github.com",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "Documentation fixture")
        return self.git("rev-parse", "HEAD")

    def test_git_selection_push_pr_delete_rename_and_new_branch(self):
        self.git("init", "-q")
        self.write("old.md", "# Old\n")
        self.write("deleted.md", "# Deleted\n")
        base = self.commit()
        self.git("checkout", "-qb", "topic")
        self.git("mv", "old.md", "renamed file.md")
        (self.root / "deleted.md").unlink()
        self.write("src/lib.rs", "// fixture\n")
        head = self.commit()
        selected = CHECKER.changed_files(self.root, base, head)
        self.assertEqual(selected, [Path("renamed file.md")])
        self.assertEqual(CHECKER.changed_files(self.root, "0" * 40, head), selected)
        self.assertEqual(CHECKER.changed_files(self.root, "f" * 40, head), selected)
        self.git("checkout", "-q", "--detach", base)
        self.write("base-only.md", "# Base\n")
        newer_base = self.commit()
        self.git("checkout", "-q", "topic")
        self.assertEqual(CHECKER.changed_files(self.root, newer_base, head, True), selected)
        self.assertEqual(CHECKER.changed_files(self.root, head, head), [])
        with self.assertRaises(ValueError):
            CHECKER.changed_files(self.root, "f" * 40, head, True)
        with self.assertRaises(ValueError):
            CHECKER.changed_files(self.root, "--output=untrusted", head)


if __name__ == "__main__":
    unittest.main()
