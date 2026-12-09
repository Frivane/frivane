#!/usr/bin/env python3
"""Check local Markdown links and GitHub heading anchors; never fetch URLs.

With --base/--head, check added, modified and renamed Markdown files only.
A zero or unavailable push base checks all tracked Markdown (new/force push).
PR callers pass a three-dot comparison to use the merge base.
"""

import argparse
from functools import lru_cache
import html
from html.parser import HTMLParser
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
DESTINATION = r"(<[^>\n]*>|(?:[^\s()\\]|\\.|\([^()]*\))+)"
INLINE = re.compile(r"(?<!\\)!?\[(?:[^\[\]\n]|\[[^\]\n]*\])*\]\(\s*" + DESTINATION
                    + r"(?:\s+[\"'][^\n]*?[\"'])?\s*\)")
DEFINITION = re.compile(r"^ {0,3}\[(?!\^)([^\]\n]+)\]:\s*" + DESTINATION, re.M)
REFERENCE = re.compile(r"(?<!\\)!?\[([^\]\n]+)\]\[([^\]\n]*)\]")


def prose(text):
    """Blank fenced/indented code and comments while preserving line numbers."""
    result, fence = [], None
    text = re.sub(r"<!--[\s\S]*?-->", lambda m: "\n" * m[0].count("\n"), text)
    for line in text.splitlines(keepends=True):
        marker = re.match(r" {0,3}(`{3,}|~{3,})", line)
        if fence:
            if marker and marker[1][0] == fence[0] and len(marker[1]) >= len(fence):
                fence = None
            result.append("\n")
        elif marker:
            fence = marker[1]
            result.append("\n")
        elif line.startswith(("    ", "\t")):
            result.append("\n")
        else:
            result.append(line)
    return "".join(result)


class HTMLLinks(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.anchors = set()
        self.links = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        for key in ("id", "name" if tag == "a" else "id"):
            if values.get(key):
                self.anchors.add(values[key])
        for key in ("href", "src"):
            if values.get(key):
                self.links.append((self.getpos()[0], values[key]))


def slug(title):
    title = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", title)
    title = html.unescape(re.sub(r"<[^>]*>", "", title)).lower()
    return "".join(char for char in title if char.isalnum() or char in "_- ").replace(" ", "-")


@lru_cache(maxsize=256)
def anchors(path):
    text = prose(path.read_text(encoding="utf-8"))
    markup = HTMLLinks()
    markup.feed(text)
    found, used = set(markup.anchors), set()
    lines = text.splitlines()
    for index, line in enumerate(lines):
        heading = re.match(r" {0,3}#{1,6}\s+(.+?)\s*#*\s*$", line)
        title = heading[1] if heading else None
        if index + 1 < len(lines) and re.fullmatch(r" {0,3}(?:=+|-+)\s*", lines[index + 1]):
            title = line.strip() or title
        if title is not None:
            base, suffix = slug(title), 0
            identifier = base
            while identifier in used:
                suffix += 1
                identifier = f"{base}-{suffix}"
            used.add(identifier)
            found.add(identifier)
    return found


def label(value):
    return " ".join(value.split()).casefold()


def links(text):
    text = prose(text)
    # Inline code is not a link; keep its newlines for diagnostics.
    text = re.sub(r"(`+)(.*?)\1", lambda m: "\n" * m[0].count("\n"), text, flags=re.S)
    definitions = {label(m[1]): m[2] for m in DEFINITION.finditer(text)}
    for match in DEFINITION.finditer(text):
        yield text.count("\n", 0, match.start()) + 1, match[2]
    text = DEFINITION.sub(lambda m: " " * len(m[0]), text)
    for match in INLINE.finditer(text):
        yield text.count("\n", 0, match.start()) + 1, match[1]
    for match in REFERENCE.finditer(text):
        key = label(match[2] or match[1])
        yield text.count("\n", 0, match.start()) + 1, definitions.get(key)
    markup = HTMLLinks()
    markup.feed(text)
    yield from markup.links


def check_file(root, source):
    errors = []
    for number, destination in links(source.read_text(encoding="utf-8")):
        prefix = f"{source.relative_to(root)}:{number}"
        if destination is None:
            errors.append(f"{prefix}: undefined link reference")
            continue
        destination = html.unescape(destination.strip("<>"))
        destination = re.sub(r"\\([\W])", r"\1", destination)
        url = urlsplit(destination)
        if url.scheme or url.netloc or destination.startswith("/"):
            continue
        target = (source.parent / unquote(url.path)).resolve() if url.path else source
        if not target.is_relative_to(root):
            errors.append(f"{prefix}: link leaves repository: {destination}")
        elif not target.exists():
            errors.append(f"{prefix}: missing target: {destination}")
        elif url.fragment and target.suffix.lower() in (".md", ".html", ".htm"):
            fragment = unquote(url.fragment)
            if fragment not in anchors(target):
                errors.append(f"{prefix}: missing anchor: {destination}")
    return errors


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args])


def changed_files(root, base, head, pull_request=False):
    if not re.fullmatch(r"[0-9a-f]{40,64}", head):
        raise ValueError("head must be a full commit SHA")
    if not base or not base.strip("0"):
        raw = git(root, "ls-files", "-z")
    elif not re.fullmatch(r"[0-9a-f]{40,64}", base):
        raise ValueError("base must be a full commit SHA")
    else:
        available = subprocess.run(["git", "-C", str(root), "cat-file", "-e", f"{base}^{{commit}}"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        if not available:
            if pull_request:
                raise ValueError("pull request base commit is unavailable")
            print("Push base unavailable; checking all tracked Markdown")
            raw = git(root, "ls-files", "-z")
        else:
            comparison = f"{base}...{head}" if pull_request else f"{base}..{head}"
            raw = git(root, "diff", "--name-only", "--no-renames", "--diff-filter=ACMT", "-z", comparison, "--")
    # Vendored upstream Markdown keeps its recorded upstream bytes and is not ours to relink.
    return [Path(name.decode("utf-8")) for name in raw.split(b"\0")
            if name.endswith(b".md") and not name.startswith(b"third_party/")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", type=Path)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--base")
    parser.add_argument("--head")
    parser.add_argument("--pull-request", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        files = changed_files(root, args.base, args.head, args.pull_request) if args.head else args.files
        errors = []
        for file in files:
            source = (root / file).resolve()
            if not source.is_relative_to(root):
                raise ValueError("Markdown source leaves repository")
            errors.extend(check_file(root, source))
        for error in errors:
            print(error, file=sys.stderr)
        print(f"Checked local links and anchors in {len(files)} Markdown files; {len(errors)} errors")
        return bool(errors)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Documentation links: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
