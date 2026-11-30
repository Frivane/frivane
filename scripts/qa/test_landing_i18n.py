#!/usr/bin/env python3
"""Landing page contract: dictionaries, English baseline, wording and privacy.

The detailed page (landing/more.html) takes its text from
landing/i18n/{en,es,ru}.json and keeps the English text only as the no-JavaScript and search-engine baseline. This
contract keeps the three dictionaries aligned, the markup equal to en.json,
forbidden claims out of every language, a carrier that is still in
development from being described as working, the page free of third-party
requests, authored files and functions small, the vendored three.js bytes
equal to their recorded digests, and the diagram's Earth and star images
equal to their record, within the page budget, attributed, and exactly the
files the scene asks for.
The infographic home page (landing/index.html, landing/i18n/main) has its own
contract in test_landing_home.py.
Standard library only; it reads files and runs nothing.
"""

import hashlib
import html.parser
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
LANDING = ROOT / "landing"
LANGUAGES = ("en", "es", "ru")
# Claims the owner and the DNS policy forbid (item 8), in any language.
FORBIDDEN = re.compile(
    r"leak[- ]?free|100\s*%|undetectable|indetectable|libre de fugas|sin fugas"
    r"|невозможно обнаружить|необнаружим|без утечек"
    r"|invisible|невидим|guarante|garantiz|гарантир|military[- ]grade|grado militar|военного уровня"
    r"|independent(ly)? audit|auditor[ií]a independiente|независим\w* аудит",
    re.IGNORECASE,
)
# The page is a product page, not a readiness report (owner decision,
# 16 November 2026): internal release and acceptance wording must not return,
# in any language. Limits of the product itself (what AEGIS does not promise)
# and a carrier "in development" stay allowed.
READINESS = re.compile(
    r"\bNO[- ]GO\b|\bB-\d\d\b|release candidate|candidat[oa] (a|de) (versi[oó]n|lanzamiento)|кандидат выпуска"
    r"|\bin source\b|en el c[oó]digo fuente|в исходниках"
    r"|installed system|sistema instalado|установленной системе"
    r"|acceptance|aceptaci[oó]n|при[её]мк"
    r"|\bfindings?\b|hallazgo|находк"
    r"|lab(oratory)? (test|check|install)|laboratorio|лабораторн"
    r"|test (server|bench|virtual)|servidores de prueba|banco controlado|тестов\w* (сервер|стенд|виртуальн|ВМ)"
    r"|honest status|estado honesto|честн\w* статус|controlled beta|beta controlada|контролируем\w* бет"
    r"|emulat|emulador|эмулятор|test VM|VM de prueba|real (device|phone|iPhone)|dispositivo real"
    r"|настоящ\w* (устройств|телефон|iPhone)|platforms are ready|plataformas est[eé]n listas|готовности платформ"
    r"|не проверен|не проверял|not (yet )?(tested|checked|verified)|sin probar|no (se )?(ha )?(probado|comprobado)"
    r"|стенд|test bench|banco de pruebas",
    re.IGNORECASE,
)
# First release platforms (owner decision, 16 November 2026): Linux, macOS and
# Android. Other client platforms are not presented as available.
UNRELEASED_PLATFORM = re.compile(r"\bWindows\b|\biOS\b|\biPhone\b|\biPad\b", re.IGNORECASE)
PLACEHOLDER = re.compile(r"\{(\w+)\}")
# A carrier listed in IN_DEVELOPMENT (landing/js/scheme-story.js) is not
# connected as a product data path. Every text about it must say so, and none
# may describe data as already travelling through it.
DEVELOPMENT_MARKER = {"en": "in development", "es": "en desarrollo", "ru": "в разработке"}
DEVELOPMENT_KEYS = (
    "scheme.carrier.{id}.name", "scheme.carrier.{id}.sees", "scheme.carrier.{id}.why",
    "scheme.note.client.{id}", "how.carriers.{id}", "idea.sees.3",
)
WORKING_CLAIM = re.compile(
    r"data travels|travels inside|is carried inside|los datos viajan|se transportan dentro"
    r"|данные идут внутри|данные идут через|трафик идёт внутри",
    re.IGNORECASE,
)
FUNCTION_LINE_LIMIT = 80
# All image files of the 3D diagram together (owner direction, 16 November
# 2026: up to about 6-8 MB for the whole 3D part; the images take at most 3 MB,
# and a visitor downloads either the full or the smaller set, never both).
SCENE_IMAGE_BUDGET_BYTES = 3_000_000
SCENE_IMAGE_SUFFIXES = {".webp"}
AUTHORED_SUFFIXES = {".html", ".css", ".js", ".json", ".svg"}
SVG_NAMESPACE = "http://www.w3.org/2000/svg"


def load_dictionary(language):
    def no_duplicates(pairs):
        keys = [key for key, _ in pairs]
        duplicated = sorted({key for key in keys if keys.count(key) > 1})
        if duplicated:
            raise ValueError(f"{language}: duplicate keys {duplicated}")
        return dict(pairs)

    path = LANDING / "i18n" / f"{language}.json"
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)


class MarkupTexts(html.parser.HTMLParser):
    """Collect (key, text, vars) for data-i18n elements and attribute keys."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.texts = []
        self.attributes = []
        self.stack = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        spec = attributes.get("data-i18n-attr")
        if spec:
            for pair in spec.split(";"):
                name, key = pair.split(":", 1)
                self.attributes.append((key.strip(), attributes.get(name.strip(), "")))
        self.stack.append((tag, attributes.get("data-i18n"), attributes.get("data-i18n-vars"), []))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.stack.pop()

    def handle_data(self, data):
        for _, _, _, parts in self.stack:
            parts.append(data)

    def handle_endtag(self, tag):
        while self.stack:
            open_tag, key, variables, parts = self.stack.pop()
            if key:
                self.texts.append((key, " ".join("".join(parts).split()), variables))
            if open_tag == tag:
                break


def substitute(text, variables):
    if not variables:
        return text
    values = json.loads(variables)
    return PLACEHOLDER.sub(lambda m: str(values.get(m.group(1), m.group(0))), text)


def authored_files():
    for path in sorted(LANDING.rglob("*")):
        relative = path.relative_to(LANDING).as_posix()
        if path.is_file() and path.suffix in AUTHORED_SUFFIXES and not relative.startswith("vendor/"):
            yield path


class LandingI18nContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dictionaries = {language: load_dictionary(language) for language in LANGUAGES}
        cls.markup = MarkupTexts()
        cls.markup.feed((LANDING / "more.html").read_text(encoding="utf-8"))
        cls.scripts = "\n".join(p.read_text(encoding="utf-8") for p in (LANDING / "js").glob("*.js"))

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
            expected = " ".join(substitute(english[key], variables).split())
            self.assertEqual(text, expected, f"markup text for {key}")
        for key, value in self.markup.attributes:
            self.assertIn(key, english, f"markup attribute key {key}")
            self.assertEqual(value, english[key], f"markup attribute for {key}")

    def test_every_key_is_used(self):
        used = {key for key, _, _ in self.markup.texts} | {key for key, _ in self.markup.attributes}
        literals = set(re.findall(r"'([a-z][\w.]*\.[\w.]+)'", self.scripts))
        templates = [
            re.compile("^" + re.sub(r"\\\$\\\{[^}]*\\\}", r"[\\w.]+", re.escape(t)) + "$")
            for t in re.findall(r"`([^`]*\$\{[^`]*)`", self.scripts)
        ]
        for key in self.dictionaries["en"]:
            if key in used or key in literals:
                continue
            self.assertTrue(any(t.match(key) for t in templates), f"unused dictionary key {key}")

    def test_no_forbidden_claims(self):
        for language, dictionary in self.dictionaries.items():
            for key, value in dictionary.items():
                self.assertIsNone(FORBIDDEN.search(value), f"{language}:{key}")
        for path in authored_files():
            if path.suffix == ".html":  # CSS/JS numbers such as 100% are not claims
                self.assertIsNone(FORBIDDEN.search(path.read_text(encoding="utf-8")), path.name)

    def test_no_internal_readiness_wording(self):
        page = (LANDING / "more.html").read_text(encoding="utf-8")
        readme = (LANDING / "README.md").read_text(encoding="utf-8")
        for pattern in (READINESS, UNRELEASED_PLATFORM):
            for language, dictionary in self.dictionaries.items():
                for key, value in dictionary.items():
                    self.assertIsNone(pattern.search(value), f"{language}:{key}")
                    self.assertFalse(key.startswith("status.") or key.endswith(".status"), f"{language}:{key}")
            self.assertIsNone(pattern.search(page), "more.html")
            self.assertIsNone(pattern.search(readme), "landing/README.md")
        self.assertNotIn('id="status"', page)

    def test_menus_have_no_duplicate_links(self):
        page = (LANDING / "more.html").read_text(encoding="utf-8")
        menus = re.findall(r"<nav\b[^>]*>(.*?)</nav>", page, re.DOTALL)
        self.assertGreaterEqual(len(menus), 2, "the page has an inline and a collapsed menu")
        for menu in menus:
            links = re.findall(r'<a href="([^"]+)"', menu)
            self.assertTrue(links)
            self.assertEqual(len(links), len(set(links)), f"duplicate menu links: {links}")
        self.assertEqual(len({tuple(re.findall(r'<a href="([^"]+)"', m)) for m in menus}), 1,
                         "both menus list the same sections")

    def test_in_development_carrier_is_not_described_as_working(self):
        story = (LANDING / "js" / "scheme-story.js").read_text(encoding="utf-8")
        declared = re.search(r"export const IN_DEVELOPMENT = \[([^\]]*)\];", story)
        self.assertIsNotNone(declared, "scheme-story.js must declare IN_DEVELOPMENT")
        carriers = re.findall(r"'([a-z0-9]+)'", declared.group(1))
        self.assertIn("video", carriers, "the video-call carrier has no product data path yet")
        for language, dictionary in self.dictionaries.items():
            marker = DEVELOPMENT_MARKER[language]
            for carrier in carriers:
                for template in DEVELOPMENT_KEYS:
                    key = template.format(id=carrier)
                    self.assertIn(marker, dictionary[key].lower(), f"{language}:{key} lacks '{marker}'")
                about = [k for k in dictionary if re.search(rf"(^|\.){carrier}(\.|$)", k)] + ["idea.sees.3"]
                for key in about:
                    self.assertIsNone(WORKING_CLAIM.search(dictionary[key]), f"{language}:{key}")
        packets = (LANDING / "js" / "scene-packets.js").read_text(encoding="utf-8")
        self.assertIn("if (view.preview) return [];", packets, "a preview carrier must draw no data flow")
        stream = (LANDING / "js" / "scene-flow-plan.js").read_text(encoding="utf-8")
        self.assertIn("if (view.preview) return particles.map(() => null);", stream, "a preview carrier must draw no stream")

    def test_top_level_functions_stay_short(self):
        for path in sorted((LANDING / "js").glob("*.js")):
            start = name = None
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if re.match(r"(export )?(async )?function \w+", line):
                    start, name = number, line.split("(")[0]
                elif line == "}" and start is not None:
                    self.assertLessEqual(number - start + 1, FUNCTION_LINE_LIMIT, f"{path.name}: {name}")
                    start = None

    def test_page_makes_no_third_party_request(self):
        page = (LANDING / "more.html").read_text(encoding="utf-8")
        self.assertRegex(page, r"Content-Security-Policy\" content=\"default-src 'self';")
        policy = re.search(r'Content-Security-Policy" content="([^"]+)"', page).group(1)
        self.assertNotRegex(policy, r"https?:|\*")
        for path in authored_files():
            text = path.read_text(encoding="utf-8")
            for url in re.findall(r"(?:https?:)?//[A-Za-z0-9.-]+[^\s\"'<>)]*", text):
                self.assertTrue(url.startswith(SVG_NAMESPACE), f"{path.name}: {url}")
        imports = re.findall(r"(?:from\s+|import\()\s*'([^']+)'", self.scripts)
        self.assertTrue(imports)
        for specifier in imports:
            self.assertTrue(specifier.startswith("./") or specifier.startswith("../"), specifier)

    def test_authored_files_stay_small(self):
        for path in authored_files():
            lines = path.read_text(encoding="utf-8").count("\n")
            self.assertLessEqual(lines, 800, path.name)

    def test_vendored_three_matches_recorded_digests(self):
        readme = (LANDING / "vendor" / "three" / "README.md").read_text(encoding="utf-8")
        rows = re.findall(r"^\| `([^`]+)` \| `[^`]+` \| (\d+) \| `([0-9a-f]{64})` \|$", readme, re.MULTILINE)
        self.assertEqual({name for name, _, _ in rows}, {"three.module.min.js", "three.core.min.js", "LICENSE"})
        for name, size, digest in rows:
            data = (LANDING / "vendor" / "three" / name).read_bytes()
            self.assertEqual(len(data), int(size), name)
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest, name)

    def scene_image_rows(self):
        readme = (LANDING / "assets" / "README.md").read_text(encoding="utf-8")
        return readme, re.findall(r"^\| `(earth/[^`]+)` \| (\d+) \| `([0-9a-f]{64})` \|", readme, re.MULTILINE)

    def test_scene_images_match_record_and_budget(self):
        assets = LANDING / "assets"
        _, rows = self.scene_image_rows()
        self.assertTrue(rows, "landing/assets/README.md must record the scene images")
        on_disk = {path.relative_to(assets).as_posix() for path in assets.rglob("*") if path.is_file() and path.name != "README.md"}
        self.assertEqual({name for name, _, _ in rows}, on_disk, "every asset file is recorded, and nothing else is there")
        total = 0
        for name, size, digest in rows:
            self.assertIn(Path(name).suffix, SCENE_IMAGE_SUFFIXES, name)
            data = (assets / name).read_bytes()
            self.assertEqual(len(data), int(size), name)
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest, name)
            total += len(data)
        self.assertLessEqual(total, SCENE_IMAGE_BUDGET_BYTES, "scene images exceed the page budget")

    def test_scene_images_are_attributed(self):
        readme, rows = self.scene_image_rows()
        for name, _, _ in rows:
            row = re.search(rf"^\| `{re.escape(name)}` \|.*$", readme, re.MULTILINE).group(0)
            self.assertRegex(row, r"\| NASA [^|]+\| public domain \|", name)
        for language, dictionary in self.dictionaries.items():
            self.assertIn("NASA", dictionary["footer.imagery"], language)

    def test_scene_loads_exactly_the_recorded_images(self):
        _, rows = self.scene_image_rows()
        earth = (LANDING / "js" / "scene-earth.js").read_text(encoding="utf-8")
        self.assertIn("../assets/earth/", earth)
        wanted = {f"earth/{name}" for name in re.findall(r"'([\w.-]+\.webp)'", earth)}
        self.assertEqual(wanted, {name for name, _, _ in rows})

if __name__ == "__main__":
    unittest.main()
