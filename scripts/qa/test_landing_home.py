#!/usr/bin/env python3
"""Landing home page contract: the interactive infographic.

landing/index.html is the infographic; its text lives in
landing/i18n/main/{en,es,ru}.json and the markup keeps the English text as
the no-JavaScript baseline. This contract keeps the three dictionaries
aligned, the markup equal to en.json, every key used, every clickable block
described in every language, the download list free of external links, and
the same forbidden-claim, readiness and unreleased-platform rules as the
detailed page. Labels copied word for word from the owner's reference image
that break those rules are listed in OWNER_PENDING_LABELS; that list may only
shrink.
Standard library only; it reads files and runs nothing.
"""

import json
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_landing_i18n import (  # noqa: E402  (shared rules of the landing contract)
    FORBIDDEN, LANGUAGES, PLACEHOLDER, READINESS, UNRELEASED_PLATFORM, MarkupTexts, substitute,
)

ROOT = Path(__file__).resolve().parents[2]
LANDING = ROOT / "landing"
HOME = LANDING / "index.html"
HOME_SCRIPTS = sorted((LANDING / "js").glob("home-*.js"))
# Reference-image labels kept verbatim until the owner decides (see
# content-questions in the private evidence). They name a platform outside the
# first release. Do not add keys here: change the label or the rule instead.
OWNER_PENDING_LABELS = frozenset({"os.windows", "mim.updates"})
MIN_BLOCKS = 60


def load(language):
    path = LANDING / "i18n" / "main" / f"{language}.json"
    def no_duplicates(pairs):
        keys = [key for key, _ in pairs]
        duplicated = sorted({key for key in keys if keys.count(key) > 1})
        if duplicated:
            raise ValueError(f"home {language}: duplicate keys {duplicated}")
        return dict(pairs)

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)


class LandingHomeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dictionaries = {language: load(language) for language in LANGUAGES}
        cls.page = HOME.read_text(encoding="utf-8")
        cls.markup = MarkupTexts()
        cls.markup.feed(cls.page)
        cls.scripts = "\n".join(path.read_text(encoding="utf-8") for path in HOME_SCRIPTS)
        cls.blocks = set(re.findall(r'class="hit[^"]*"[^>]*data-info="([a-z0-9-]+)"', cls.page))

    def test_dictionaries_share_keys_and_placeholders(self):
        english = self.dictionaries["en"]
        for language, dictionary in self.dictionaries.items():
            self.assertEqual(set(dictionary), set(english), language)
            for key, value in dictionary.items():
                self.assertIsInstance(value, str, f"{language}:{key}")
                self.assertTrue(value.strip(), f"{language}:{key} is empty")
                self.assertEqual(set(PLACEHOLDER.findall(value)), set(PLACEHOLDER.findall(english[key])),
                                 f"{language}:{key} placeholders")

    def test_markup_english_equals_dictionary(self):
        english = self.dictionaries["en"]
        self.assertTrue(self.markup.texts)
        for key, text, variables in self.markup.texts:
            self.assertIn(key, english, f"markup key {key}")
            self.assertEqual(text, " ".join(substitute(english[key], variables).split()), f"markup text for {key}")
        for key, value in self.markup.attributes:
            self.assertIn(key, english, f"markup attribute key {key}")
            self.assertEqual(value, english[key], f"markup attribute for {key}")

    def test_every_key_is_used(self):
        used = {key for key, _, _ in self.markup.texts} | {key for key, _ in self.markup.attributes}
        literals = set(re.findall(r"'([a-z][\w.-]*\.[\w.-]+)'", self.scripts))
        templates = [
            re.compile("^" + re.sub(r"\\\$\\\{[^}]*\\\}", r"[\\w.-]+", re.escape(t)) + "$")
            for t in re.findall(r"`([^`]*\$\{[^`]*)`", self.scripts)
        ]
        for key in self.dictionaries["en"]:
            if key in used or key in literals:
                continue
            self.assertTrue(any(t.match(key) for t in templates), f"unused home dictionary key {key}")

    def test_every_block_is_described_in_every_language(self):
        self.assertGreaterEqual(len(self.blocks), MIN_BLOCKS, "the infographic lost clickable blocks")
        described = {key[len("info."):] for key in self.dictionaries["en"] if key.startswith("info.")}
        self.assertEqual(self.blocks, described, "every block has one description and every description a block")
        for language, dictionary in self.dictionaries.items():
            for block in self.blocks:
                sentences = [s for s in re.split(r"(?<=[.!?])\s+", dictionary[f"info.{block}"]) if s.strip()]
                self.assertTrue(1 <= len(sentences) <= 4, f"{language}:info.{block} has {len(sentences)} sentences")

    def test_no_forbidden_claims_or_internal_wording(self):
        self.assertEqual(OWNER_PENDING_LABELS, frozenset({"os.windows", "mim.updates"}),
                         "the owner-pending list may only shrink")
        for language, dictionary in self.dictionaries.items():
            for key, value in dictionary.items():
                self.assertIsNone(FORBIDDEN.search(value), f"{language}:{key}")
                self.assertIsNone(READINESS.search(value), f"{language}:{key}")
                if key not in OWNER_PENDING_LABELS:
                    self.assertIsNone(UNRELEASED_PLATFORM.search(value), f"{language}:{key}")
        page = self.page
        for key in OWNER_PENDING_LABELS:
            value = self.dictionaries["en"][key]
            for language in LANGUAGES:
                self.assertIsNotNone(UNRELEASED_PLATFORM.search(self.dictionaries[language][key]),
                                     f"{key} no longer needs an exception: remove it from the list")
            # The baseline markup shows the label once, as text or as an aria-label.
            spots = [f'"{value}"', f">{value}<"]
            self.assertEqual(sum(page.count(spot) for spot in spots), 1, f"{key} appears once in index.html")
            for spot in spots:
                page = page.replace(spot, "")
        # Block identifiers and dictionary keys are code, not page text.
        page = re.sub(r'data-(?:info|os|i18n|i18n-attr)="[^"]*"', "", page)
        for pattern in (FORBIDDEN, READINESS, UNRELEASED_PLATFORM):
            self.assertIsNone(pattern.search(page), f"index.html: {pattern.pattern[:40]}")

    def test_platform_buttons_and_downloads(self):
        platforms = re.findall(r'data-os="([a-z]+)"', self.page)
        self.assertEqual(platforms, ["windows", "macos", "linux", "android"])
        downloads = json.loads((LANDING / "downloads.json").read_text(encoding="utf-8"))
        self.assertEqual({entry["platform"] for entry in downloads["platforms"]}, {"linux", "macos", "android"},
                         "downloads are offered only for the first-release platforms")
        for entry in downloads["platforms"]:
            href = entry["href"]
            if href:
                self.assertIsNotNone(self.safe_link()[1].fullmatch(href), f"{entry['platform']}: only same-site relative files")
                self.assertRegex(entry["sha256"], r"^[0-9a-f]{64}$", entry["platform"])
                self.assertTrue(entry["version"] and entry["size"], entry["platform"])
                self.assertTrue((LANDING / href).is_file(), f"{entry['platform']}: {href} is not in the site")
            else:
                self.assertEqual((entry["sha256"], entry["version"], entry["size"]), ("", "", ""),
                                 f"{entry['platform']}: an unpublished entry carries no file data")

    def safe_link(self):
        source = (LANDING / "js" / "home-downloads.js").read_text(encoding="utf-8")
        match = re.search(r"export const SAFE_LINK = /(.+)/;\n", source)
        self.assertIsNotNone(match, "home-downloads.js must export SAFE_LINK")
        return source, re.compile(match.group(1))

    def test_download_links_stay_on_the_site(self):
        source, safe = self.safe_link()
        # Each of these must leave the button inactive ("Coming soon").
        bypasses = [
            "//evil.example/a.deb", "//", "\\\\evil/a.deb", "/\\evil/a.deb", "https:/evil/a.deb",
            "https://evil.example/a.deb", "javascript:alert(1)", " //evil.example/a.deb",
            "\t//evil.example/a.deb", "%2f%2fevil.example/a.deb", "..", "../a.deb", "a/../../b.deb",
            "./a.deb", "a/./b.deb", "/abs/a.deb", "a\\b.deb", "a b.deb", "a.deb\n", "", ".hidden",
        ]
        for href in bypasses:
            self.assertIsNone(safe.fullmatch(href), f"accepted unsafe download link {href!r}")
        for href in ("downloads/frivane_1.0_amd64.deb", "aegis-1.0.apk", "dl/macos/AEGIS-1.0.dmg"):
            self.assertIsNotNone(safe.fullmatch(href), href)
        # The script resolves the link against the page and compares origins as well.
        self.assertIn("new URL(href, base)", source)
        self.assertIn("url.origin !== page.origin", source)
        self.assertIn("sameSiteHref(entry.href)", source)
        self.assertNotIn("link.href = entry.href", source)

    def test_page_is_self_contained(self):
        policy = re.search(r'Content-Security-Policy" content="([^"]+)"', self.page).group(1)
        self.assertTrue(policy.startswith("default-src 'self';"))
        self.assertNotRegex(policy, r"https?:|\*|unsafe")
        self.assertNotRegex(self.page, r"<script(?![^>]*\bsrc=)", "no inline scripts")
        self.assertNotRegex(self.page, r"\sstyle=", "no inline styles")
        self.assertNotIn("reference", self.page.lower(), "the reference image is not part of the page")
        for path in [HOME, *HOME_SCRIPTS, *(LANDING / "css").glob("home-*.css"), LANDING / "img" / "home-icons.svg"]:
            text = path.read_text(encoding="utf-8")
            for url in re.findall(r"(?:https?:)?//[A-Za-z0-9.-]+[^\s\"'<>)]*", text):
                self.assertTrue(url.startswith("http://www.w3.org/2000/svg"), f"{path.name}: {url}")
        for specifier in re.findall(r"(?:from\s+|import\()\s*'([^']+)'", self.scripts):
            self.assertTrue(specifier.startswith("./"), specifier)
        for image in re.findall(r'(?:src|href)="([^"#?]+\.(?:png|jpe?g|webp|gif))"', self.page):
            self.fail(f"the home page draws everything in code; raster image {image}")

    def test_links_to_the_detailed_page(self):
        self.assertIn('href="more.html"', self.page)
        self.assertIn('href="more.html#scheme"', self.page)
        targets = set(re.findall(r"'(more\.html#[a-z]+)'", self.scripts))
        detailed = (LANDING / "more.html").read_text(encoding="utf-8")
        for target in targets:
            anchor = target.split("#", 1)[1]
            self.assertIn(f'id="{anchor}"', detailed, target)


if __name__ == "__main__":
    unittest.main()
