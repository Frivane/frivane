#!/usr/bin/env python3
"""Offline watchdog for the AWS-LC fork patches (no cargo, no rustc).

The vendored ssl objects are linked without libstdc++. Added lines of each
C/C++ local patch must not introduce a construct that needs that runtime:
a static with a call in its initializer (the compiler emits __cxa_guard),
a allocating or runtime std:: name (stable_sort, containers, function, …),
new/delete, throw/try/catch, thread_local, or RTTI. Header-only names the
fork already uses (move, swap, find, …) are allowed.

Rust patches under third_party are counted and not scanned.

  python3 -I -B scripts/qa/aws-lc-libstdcxx-guard/check.py
  python3 -I -B scripts/qa/aws-lc-libstdcxx-guard/check.py --at 94cba062
  python3 -I -B scripts/qa/aws-lc-libstdcxx-guard/check.py --order
  python3 -I -B scripts/qa/aws-lc-libstdcxx-guard/check.py --mutations
  python3 -I -B scripts/qa/aws-lc-libstdcxx-guard/check.py --upstream
  python3 -I -B scripts/qa/aws-lc-libstdcxx-guard/review_mutations.py

Exit 0 when the requested checks pass. Exit 1 when a construct is present,
a substitution is missed, or the order model disagrees with a stable sort.
`--at REV` reads the patched sources and their diffs from that git revision
and does not touch the worktree.
"""

import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

# python3 -I does not put this directory on sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from static_dynamic import dynamic_static_findings, final_scope_depth, is_constant_expr
from source_context import expand_macros, header_constants

ROOT = Path(__file__).resolve().parents[3]
CXX_SUFFIXES = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp")
RUST_SUFFIXES = (".rs",)
# Header-only names. They do not allocate and do not reference libstdc++.
SAFE_STD = frozenset({
    "move", "forward", "swap", "min", "max", "find", "begin", "end",
    "cbegin", "cend", "size", "empty", "distance", "copy", "copy_n",
    "fill", "fill_n", "pair", "make_pair", "numeric_limits", "initializer_list",
    "atomic", "bitset", "array", "less", "greater", "equal_to",
    "is_same", "is_base_of", "enable_if", "is_integral", "is_pod",
    "is_trivial", "is_trivially_copyable", "remove_reference", "decay",
    "conditional", "true_type", "false_type", "integral_constant",
})
CALL_IN_INIT = re.compile(r"\b(?!sizeof\b|alignof\b|offsetof\b)[A-Za-z_][A-Za-z0-9_]*\s*\(")
STD_NAME = re.compile(r"\bstd::([A-Za-z_][A-Za-z0-9_]*)")
KEYWORDS = (
    ("new-delete", re.compile(r"\b(?:new|delete)\b")),
    ("exception", re.compile(r"\b(?:throw|try|catch)\b")),
    ("thread-local", re.compile(r"\bthread_local\b")),
    ("rtti", re.compile(r"\b(?:typeid|dynamic_cast)\b")),
    ("cxa-guard", re.compile(r"__cxa_")),
    ("temporary-buffer", re.compile(r"\bget_temporary_buffer\b|\bstd::nothrow\b")),
)
STATIC_WORD = re.compile(r"\bstatic\b")

EXT = "third_party/aws-lc-sys/aws-lc/ssl/extensions.cc"
ECH = "third_party/aws-lc-sys/aws-lc/ssl/encrypted_client_hello.cc"
ORDER_ANCHOR = (
    "static bool aegis_explicit_extension_order(SSL_HANDSHAKE *hs,\n"
    "                                           const AegisExtensionOrder *order) {\n"
    "  const size_t total"
)


def substitution(name, path, old, new):
    return {"id": name, "path": path, "old": old, "new": new}


def probe(name, line):
    return substitution(
        name, EXT, ORDER_ANCHOR,
        ORDER_ANCHOR.replace("{\n  const size_t total", "{\n  " + line + "\n  const size_t total", 1),
    )


def index_body(name, once, free_arg):
    current = (
        f"static int aegis_{name}() {{\n"
        f"  CRYPTO_once(&g_aegis_{once}, aegis_{name}_init);\n"
        f"  return g_aegis_{name};\n}}"
    )
    restored = (
        f"static int aegis_{name}() {{\n"
        f"  static const int index =\n"
        f"      SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, {free_arg});\n"
        f"  return index;\n}}"
    )
    return current, restored


KEY_CURRENT, KEY_RESTORED = index_body("key_share_index", "key_share_once", "aegis_key_share_free")
DC_CURRENT, DC_RESTORED = index_body("dc_index", "dc_once", "aegis_dc_free")
ORDER_CURRENT, ORDER_RESTORED = index_body("order_index", "order_once", "aegis_order_free")
ECH_CURRENT, ECH_RESTORED = index_body("ech_grease_index", "ech_grease_once", "nullptr")

FIXED_SORT_CURRENT = """    aegis_stable_sort(outer.data(), total, [&](uint16_t a, uint16_t b) {
      return aegis_template_rank(order, aegis_slot_type(hs, a)) <
             aegis_template_rank(order, aegis_slot_type(hs, b));
    });"""
FIXED_SORT_RESTORED = """    std::stable_sort(outer.begin(), outer.end(), [&](uint16_t a, uint16_t b) {
      return aegis_template_rank(order, aegis_slot_type(hs, a)) <
             aegis_template_rank(order, aegis_slot_type(hs, b));
    });"""
TAIL_SORT_CURRENT = """    aegis_stable_sort(outer.data(), total, [&](uint16_t a, uint16_t b) {
      const size_t ra = aegis_template_rank(order, aegis_slot_type(hs, a));
      const size_t rb = aegis_template_rank(order, aegis_slot_type(hs, b));
      const size_t ka = ra == order->count ? 0 : ra + 1;
      const size_t kb = rb == order->count ? 0 : rb + 1;
      return ka < kb;
    });"""
TAIL_SORT_RESTORED = """    std::stable_sort(outer.begin(), outer.end(), [&](uint16_t a, uint16_t b) {
      const size_t ra = aegis_template_rank(order, aegis_slot_type(hs, a));
      const size_t rb = aegis_template_rank(order, aegis_slot_type(hs, b));
      const size_t ka = ra == order->count ? 0 : ra + 1;
      const size_t kb = rb == order->count ? 0 : rb + 1;
      return ka < kb;
    });"""

SUBSTITUTIONS = [
    substitution("key-share-local-static", EXT, KEY_CURRENT, KEY_RESTORED),
    substitution("dc-local-static", EXT, DC_CURRENT, DC_RESTORED),
    substitution("order-local-static", EXT, ORDER_CURRENT, ORDER_RESTORED),
    substitution("ech-local-static", ECH, ECH_CURRENT, ECH_RESTORED),
    substitution("stable-sort-fixed", EXT, FIXED_SORT_CURRENT, FIXED_SORT_RESTORED),
    substitution("stable-sort-tail", EXT, TAIL_SORT_CURRENT, TAIL_SORT_RESTORED),
    probe("std-vector", "std::vector<unsigned> aegis_probe;"),
    probe("std-string", "std::string aegis_probe;"),
    probe("std-function", "std::function<void()> aegis_probe;"),
    probe("throw", "throw 0;"),
    probe("thread-local", "thread_local int aegis_probe = 0;"),
    probe("new", "int *aegis_probe = new int(1);"),
    probe("delete", "delete aegis_probe;"),
    probe("typeid", "(void)typeid(int);"),
    probe("dynamic-cast", "(void)dynamic_cast<const AegisExtensionOrder *>(order);"),
    substitution(
        "namespace-static-call", EXT,
        "static CRYPTO_once_t g_aegis_key_share_once = CRYPTO_ONCE_INIT;",
        "static int g_aegis_probe = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);\n"
        "static CRYPTO_once_t g_aegis_key_share_once = CRYPTO_ONCE_INIT;",
    ),
]


def fail(message):
    raise SystemExit(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def strip_comments_and_strings(text):
    """Replace comments and literals with spaces, keeping every newline."""
    out = []
    index, length = 0, len(text)
    while index < length:
        if text.startswith("//", index):
            while index < length and text[index] != "\n":
                out.append(" ")
                index += 1
            continue
        if text.startswith("/*", index):
            out.extend("  ")
            index += 2
            while index < length and not text.startswith("*/", index):
                out.append("\n" if text[index] == "\n" else " ")
                index += 1
            if text.startswith("*/", index):
                out.extend("  ")
                index += 2
            continue
        if text.startswith('R"', index):
            raw = re.match(r'R"([^ ()\\\t\r\n]{0,16})\(', text[index:])
            if raw:
                closing = ")" + raw[1] + '"'
                end = text.find(closing, index + raw.end())
                end = length if end < 0 else end + len(closing)
                out.extend("\n" if char == "\n" else " " for char in text[index:end])
                index = end
                continue
        if text[index] in "\"'":
            quote = text[index]
            out.append(" ")
            index += 1
            while index < length:
                if text[index] == "\\":
                    out.append(" ")
                    index += 1
                    if index < length:
                        out.append("\n" if text[index] == "\n" else " ")
                        index += 1
                    continue
                if text[index] == quote:
                    out.append(" ")
                    index += 1
                    break
                out.append("\n" if text[index] == "\n" else " ")
                index += 1
            continue
        out.append(text[index])
        index += 1
    return "".join(out)


def line_number(text, offset):
    return text.count("\n", 0, offset) + 1


def snippet(text, start, end):
    piece = " ".join(text[start:end].split())
    return piece[:160]


def static_call_findings(text):
    """Static declarations whose initializer calls a function."""
    findings = []
    for match in STATIC_WORD.finditer(text):
        paren = brace = 0
        equals = None
        end = None
        kind = None
        cursor = match.end()
        while cursor < len(text):
            char = text[cursor]
            if char == "(":
                paren += 1
            elif char == ")":
                paren = max(0, paren - 1)
            elif char == "{":
                if paren == 0 and brace == 0 and equals is None:
                    kind = "function"
                    end = cursor
                    break
                brace += 1
            elif char == "}":
                brace = max(0, brace - 1)
            elif char == "=" and paren == 0 and brace == 0 and equals is None:
                equals = cursor
            elif char == ";" and paren == 0 and brace == 0:
                kind = "declaration"
                end = cursor
                break
            cursor += 1
        if kind != "declaration" or equals is None:
            continue
        initializer = text[equals + 1:end]
        if CALL_IN_INIT.search(initializer) is None:
            continue
        findings.append({
            "line": line_number(text, match.start()),
            "kind": "static-call",
            "detail": snippet(text, match.start(), end),
        })
    return findings


def keyword_findings(text):
    findings = []
    for kind, pattern in KEYWORDS:
        for match in pattern.finditer(text):
            findings.append({
                "line": line_number(text, match.start()),
                "kind": kind,
                "detail": snippet(text, match.start(), match.end()),
            })
    for match in STD_NAME.finditer(text):
        name = match.group(1)
        if name in SAFE_STD:
            continue
        findings.append({
            "line": line_number(text, match.start()),
            "kind": "std-runtime",
            "detail": "std::" + name,
        })
    return findings


def cxx_path(path):
    return not str(path).endswith(".c")


def with_dynamic(found, stripped, path):
    if not cxx_path(path):
        found.sort(key=lambda item: (item["line"], item["kind"], item["detail"]))
        return found
    call_lines = {item["line"] for item in found if item["kind"] == "static-call"}
    for item in dynamic_static_findings(stripped, header_constants(is_constant_expr, strip_comments_and_strings)):
        if item["line"] not in call_lines:
            found.append(item)
    found.sort(key=lambda item: (item["line"], item["kind"], item["detail"]))
    return found


def findings_in(text, path=""):
    unsupported = []
    stripped = expand_macros(strip_comments_and_strings(text), unsupported=unsupported)
    found = unsupported + static_call_findings(stripped) + keyword_findings(stripped)
    return with_dynamic(found, stripped, path)


def added_line_numbers(current, upstream):
    current_lines = current.splitlines()
    upstream_lines = upstream.splitlines()
    numbers = set()
    matcher = difflib.SequenceMatcher(a=upstream_lines, b=current_lines, autojunk=False)
    for tag, _i1, _i2, start, end in matcher.get_opcodes():
        if tag in ("insert", "replace"):
            numbers.update(range(start + 1, end + 1))
    return numbers


def blank_other_lines(text, added):
    kept = []
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        if number in added:
            kept.append(line)
            continue
        newline = "\n" if line.endswith("\n") else ""
        kept.append(" " * (len(line) - len(newline)) + newline)
    return "".join(kept)


def patch_findings(current, upstream, path=""):
    stripped = strip_comments_and_strings(current)
    added = added_line_numbers(current, upstream)
    unsupported = []
    stripped, added = expand_macros(stripped, added, unsupported)
    blanked = blank_other_lines(stripped, added)
    found = unsupported + findings_in_blanked(blanked)
    if cxx_path(path):
        call_lines = {item["line"] for item in found if item["kind"] == "static-call"}
        for item in dynamic_static_findings(stripped, header_constants(is_constant_expr, strip_comments_and_strings)):
            if item["line"] in added and item["line"] not in call_lines:
                found.append(item)
        found.sort(key=lambda item: (item["line"], item["kind"], item["detail"]))
    return found


def findings_in_blanked(blanked):
    """`blanked` is already comment-stripped; do not strip it again."""
    found = static_call_findings(blanked) + keyword_findings(blanked)
    found.sort(key=lambda item: (item["line"], item["kind"], item["detail"]))
    return found


def reconstructed_upstream(current, delta, relative):
    """Reverse one unified diff. Same contract as audit-vendored-dependencies.sh."""
    source = current.splitlines(keepends=True)
    patch = delta.splitlines(keepends=True)
    if patch[:2] != [f"--- a/{relative}\n", f"+++ b/{relative}\n"]:
        fail(f"patch must describe exactly one file: {relative}")
    output, position, index, hunks = [], 0, 2, 0
    while index < len(patch):
        match = re.fullmatch(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@[^\n]*\n", patch[index])
        if match is None:
            fail(f"invalid patch hunk: {relative}")
        old_start, old_count, new_start, new_count = (
            int(match[1]), int(match[2] or 1), int(match[3]), int(match[4] or 1))
        start = new_start - 1 if new_count else new_start
        if not position <= start <= len(source):
            fail(f"invalid patch position: {relative}")
        output.extend(source[position:start])
        if len(output) != (old_start - 1 if old_count else old_start):
            fail(f"invalid upstream patch position: {relative}")
        consumed = produced = 0
        index += 1
        while index < len(patch) and not patch[index].startswith("@@ "):
            line = patch[index]
            if line[:1] not in (" ", "+", "-"):
                fail(f"invalid patch line: {relative}")
            if line[0] in (" ", "+"):
                if start + consumed >= len(source) or source[start + consumed] != line[1:]:
                    fail(f"patch does not match patched bytes: {relative}")
                consumed += 1
            if line[0] in (" ", "-"):
                output.append(line[1:])
                produced += 1
            index += 1
        if consumed != new_count or produced != old_count:
            fail(f"patch hunk length mismatch: {relative}")
        position = start + consumed
        hunks += 1
    if hunks == 0:
        fail(f"empty local patch: {relative}")
    output.extend(source[position:])
    return "".join(output)


def read_worktree(path):
    return (ROOT / path).read_text(encoding="utf-8")


def read_revision(revision, path):
    proc = subprocess.run(
        ["git", "show", f"{revision}:{path}"],
        cwd=ROOT, capture_output=True, check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip()
        fail(f"git show {revision}:{path} failed: {detail}")
    return proc.stdout.decode("utf-8")


def packages(reader):
    found = []
    for provenance in sorted((ROOT / "third_party").glob("*/UPSTREAM.json")):
        record = json.loads(reader(provenance.relative_to(ROOT).as_posix()))
        found.append((provenance.parent.relative_to(ROOT).as_posix(), record))
    if not found:
        fail("no vendored UPSTREAM.json")
    return found


def iter_patches(reader):
    """Yield (package, relative, current, delta, record) for C/C++ patches."""
    rust = []
    cxx = []
    for package, record in packages(reader):
        modifications = record.get("local_modifications") or []
        patches = record.get("local_patches") or {}
        additions = record.get("local_additions") or {}
        upstream_hashes = record.get("upstream_files_sha256") or {}
        for relative in list(modifications) + list(additions):
            path = f"{package}/{relative}" if not relative.startswith(package) else relative
            # UPSTREAM paths are relative to the package.
            path = f"{package}/{relative}"
            if path.endswith(RUST_SUFFIXES):
                rust.append(path)
                continue
            if not path.endswith(CXX_SUFFIXES):
                continue
            current = reader(path)
            if relative in additions and relative not in modifications:
                cxx.append({
                    "path": path, "relative": relative, "current": current,
                    "upstream": "", "whole_file": True, "record": record,
                    "package": package,
                })
                continue
            custody = patches.get(relative)
            if not isinstance(custody, dict):
                fail(f"missing patch custody: {path}")
            delta = reader(f"{package}/{custody['patch_file']}")
            problems = []
            if sha256(current.encode("utf-8")) != custody.get("patched_sha256"):
                problems.append("patched_sha256")
            if sha256(delta.encode("utf-8")) != custody.get("patch_sha256"):
                problems.append("patch_sha256")
            upstream = None
            upstream_error = None
            try:
                upstream = reconstructed_upstream(current, delta, relative)
            except SystemExit as error:
                upstream_error = str(error)
            if upstream is not None and sha256(upstream.encode("utf-8")) != upstream_hashes.get(relative):
                problems.append("upstream_sha256")
            cxx.append({
                "path": path, "relative": relative, "current": current,
                "upstream": upstream, "whole_file": False, "record": record,
                "package": package, "problems": problems,
                "upstream_error": upstream_error,
            })
    return cxx, rust


def scan_entry(entry):
    if entry.get("upstream_error"):
        return [{
            "line": 0, "kind": "custody",
            "detail": entry["upstream_error"],
        }]
    problems = entry.get("problems") or []
    found = []
    for problem in problems:
        found.append({"line": 0, "kind": "custody", "detail": problem})
    if entry["upstream"] is None:
        return found
    if entry["whole_file"]:
        found.extend(findings_in(entry["current"], entry["path"]))
    else:
        found.extend(patch_findings(entry["current"], entry["upstream"], entry["path"]))
    return found


def scan(reader):
    entries, rust = iter_patches(reader)
    rows = []
    for entry in entries:
        for finding in scan_entry(entry):
            rows.append((entry["path"], finding))
    return rows, len(entries), rust


def format_rows(rows):
    lines = []
    for path, finding in rows:
        place = f"{path}:{finding['line']}" if finding["line"] else path
        lines.append(f"{place}  {finding['kind']}  {finding['detail']}")
    return lines


def classifier_self_test():
    """The classifier itself, on snippets, independent of the tree."""
    samples = [
        ("static int index() {\n  static const int index =\n      SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);\n  return index;\n}\n",
         {"static-call"}),
        ("static CRYPTO_once_t once = CRYPTO_ONCE_INIT;\nstatic int index = -1;\n", set()),
        ("static void init(void) {\n  index = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);\n}\n", set()),
        ("static const uint8_t bytes[] = {0};\n", set()),
        ("std::stable_sort(begin, end, less);\n", {"std-runtime"}),
        ("value = std::move(other);\nstd::swap(a, b);\nstd::find(b, e, v);\n", set()),
        ("std::vector<int> items;\nstd::string text;\nstd::function<void()> fn;\n", {"std-runtime"}),
        ("int *p = new int(1);\ndelete p;\n", {"new-delete"}),
        ("throw 0;\ntry {\n} catch (...) {\n}\n", {"exception"}),
        ("thread_local int probe = 0;\n", {"thread-local"}),
        ("(void)typeid(int);\n(void)dynamic_cast<int *>(pointer);\n", {"rtti"}),
        ("// std::stable_sort and new and throw live in this comment\nstatic int ok = 1;\n", set()),
        ("// a CertificateEntry is not a try keyword\n", set()),
        ("auto *p = static_cast<int *>(pointer);\n", set()),
        ("static int probe = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);\n", {"static-call"}),
        ("void f() {\n  static int probe = g_value;\n}\n", {"static-dynamic"}),
        ("void f() {\n  static int probe = (g_value);\n}\n", {"static-dynamic"}),
        ("void f() {\n  static int probe = ((g_value));\n}\n", {"static-dynamic"}),
        ("void f() {\n  static const int probe = g_value;\n}\n", {"static-dynamic"}),
        ("void f() {\n  static int probe = g_value + 0;\n}\n", {"static-dynamic"}),
        ("void f() {\n  static int probe = *&g_value;\n}\n", {"static-dynamic"}),
        ("void f() {\n  static int probe{g_value};\n}\n", {"static-dynamic"}),
        ("void f() {\n  static Array<uint16_t> probe;\n}\n", {"static-dynamic"}),
        ("void f() {\n  static Array<uint16_t> probe{};\n}\n", {"static-dynamic"}),
        ("void f() {\n  static const Array<uint8_t> probe;\n}\n", {"static-dynamic"}),
        ("void f() {\n  static const int probe = 1;\n}\n", set()),
        ("void f() {\n  static int probe = -1;\n}\n", set()),
        ("void f() {\n  static int probe;\n}\n", set()),
        ("void f() {\n  static int *probe = &g_value;\n}\n", set()),
        ("void f() {\n  static Array<uint16_t> *probe;\n}\n", set()),
        ("constexpr int kValue = 7;\nvoid f() {\n  static const uint8_t probe[] = {kValue >> 8, kValue & 0xff};\n}\n", set()),
        ("void f() {\n  static const SSL_METHOD probe = {0, &kMethod, &ssl_method};\n}\n", set()),
        ("static int probe = g_value;\n", set()),
        ("class Foo {\n  static constexpr int kValue = 1;\n};\n", set()),
    ]
    errors = []
    for text, expected in samples:
        got = {item["kind"] for item in findings_in(text)}
        if got != expected:
            errors.append(f"snippet {text.splitlines()[0]!r}: got {sorted(got)} expected {sorted(expected)}")
    if errors:
        fail("classifier self-test failed:\n" + "\n".join(errors))


def insertion_sort(slots, less):
    """Same loop as aegis_stable_sort: move left only while strictly less."""
    ordered = list(slots)
    for index in range(1, len(ordered)):
        value = ordered[index]
        cursor = index
        while cursor > 0 and less(value, ordered[cursor - 1]):
            ordered[cursor] = ordered[cursor - 1]
            cursor -= 1
        ordered[cursor] = value
    return ordered


def template_rank(order, type_id):
    for index, item in enumerate(order):
        if item == type_id:
            return index
    return len(order)


def order_cases():
    """Cases the C++ sort must keep. Python's sorted is the stable reference."""
    cases = []

    def add(name, slots, key):
        cases.append((name, list(slots), key))

    add("empty", [], lambda slot: 0)
    add("one", [0], lambda slot: 0)
    add("already-ordered", [0, 1, 2, 3], lambda slot: slot)
    add("reversed", [0, 1, 2, 3, 4], lambda slot: -slot)
    add("all-equal", list(range(32)), lambda slot: 1)
    # Equal keys around a smaller one: the two 1s stay in their original order.
    add("tie-around", [0, 1, 2], lambda slot: (1, 0, 1)[slot])
    add("tie-in-the-middle", list(range(8)), lambda slot: 0 if slot in (2, 3, 5) else slot)

    # Mode 1: rank in the template, unlisted share one key (len(order)).
    template = [0x0a, 0x0b, 0x22, 0x33, 0xfe0d]
    slot_types = [0x22, 0x01, 0x0a, 0x99, 0x0b, 0xfe0d, 0x02, 0x33]
    add("fixed-template", range(len(slot_types)),
        lambda slot, types=slot_types, order=template: template_rank(order, types[slot]))

    # Mode 2: unlisted key 0, listed key rank+1. Unlisted stay in slot order.
    add("fixed-tail", range(len(slot_types)),
        lambda slot, types=slot_types, order=template: (
            0 if template_rank(order, types[slot]) == len(order)
            else template_rank(order, types[slot]) + 1))

    # Longer than the 32-type template, with repeated keys.
    wide = list(range(96))
    add("past-template-cap", wide, lambda slot: slot % 7)
    add("past-template-all-equal", wide, lambda slot: 0)
    return cases


def check_order():
    failures = []
    for name, slots, key in order_cases():
        got = insertion_sort(slots, lambda left, right, key=key: key(left) < key(right))
        expect = sorted(slots, key=key)
        if got != expect:
            failures.append(f"{name}: insertion {got} stable {expect}")
        if slots and len(set(key(slot) for slot in slots)) == 1 and got != list(slots):
            failures.append(f"{name}: equal keys were reordered")
    # A sort that also swaps equals must not be accepted as this loop.
    tie = insertion_sort([0, 1, 2], lambda left, right: (1, 0, 1)[left] <= (1, 0, 1)[right])
    if tie == sorted([0, 1, 2], key=lambda slot: (1, 0, 1)[slot]):
        failures.append("a non-strict comparator was not distinguished from the stable loop")
    if failures:
        fail("order model failed:\n" + "\n".join(failures))
    return len(order_cases())


def run_mutations(reader):
    entries, _rust = iter_patches(reader)
    by_path = {entry["path"]: entry for entry in entries}
    caught = []
    for item in SUBSTITUTIONS:
        entry = by_path.get(item["path"])
        if entry is None or entry["upstream"] is None:
            fail(f"substitution {item['id']}: {item['path']} is not a scanned patch")
        if entry["current"].count(item["old"]) != 1:
            fail(f"substitution {item['id']}: anchor not found exactly once")
        mutated = entry["current"].replace(item["old"], item["new"], 1)
        if mutated == entry["current"]:
            fail(f"substitution {item['id']}: replacement did nothing")
        found = patch_findings(mutated, entry["upstream"])
        if not found:
            fail(f"substitution {item['id']}: watchdog stayed green")
        kinds = sorted({row["kind"] for row in found})
        caught.append((item["id"], kinds))
        print(f"substitution {item['id']}: RED as required ({', '.join(kinds)})")
    return caught


def ssl_test_source(path):
    name = path.name
    return (
        "test" in path.parts
        or name.endswith(("_test.cc", "_test.cpp", "_test.h", "_test.c"))
    )


def check_upstream():
    """Dynamic local statics in the ssl library sources must be absent."""
    root = ROOT / "third_party/aws-lc-sys/aws-lc/ssl"
    library = []
    tests = []
    unbalanced = []
    library_files = 0
    suffixes = {".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".c"}
    for path in sorted(root.rglob("*")):
        if path.suffix not in suffixes or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        stripped = strip_comments_and_strings(text)
        if final_scope_depth(stripped) != 1:
            unbalanced.append(path.relative_to(ROOT).as_posix())
        if path.suffix == ".c":
            continue
        found = dynamic_static_findings(stripped, header_constants(is_constant_expr, strip_comments_and_strings))
        rel = path.relative_to(ROOT).as_posix()
        if ssl_test_source(path):
            tests.extend((rel, item) for item in found)
            continue
        library_files += 1
        library.extend((rel, item) for item in found)
    print(f"upstream ssl library files: {library_files}")
    print(f"upstream ssl library dynamic statics: {len(library)}")
    for rel, item in library:
        print(f"{rel}:{item['line']}  {item['kind']}  {item['detail']}")
    print(f"upstream ssl test dynamic statics: {len(tests)} (not in the library link)")
    for rel, item in tests:
        print(f"{rel}:{item['line']}  {item['kind']}  {item['detail']}")
    if unbalanced:
        print("unbalanced braces:")
        print("\n".join(unbalanced))
    if library or unbalanced:
        return 1
    print("upstream ssl library: CLEAN")
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--at", metavar="REV",
                        help="scan that git revision instead of the worktree")
    parser.add_argument("--order", action="store_true",
                        help="only the stable-sort model")
    parser.add_argument("--mutations", action="store_true",
                        help="require a clean scan, then each restored construct")
    parser.add_argument("--upstream", action="store_true",
                        help="scan ssl library sources for dynamic local statics")
    args = parser.parse_args()
    classifier_self_test()
    if args.upstream:
        return check_upstream()
    if args.order and not args.mutations:
        count = check_order()
        print(f"order model: PASS ({count} cases)")
        return 0
    reader = read_worktree if args.at is None else (lambda path: read_revision(args.at, path))
    rows, cxx_count, rust = scan(reader)
    order_count = check_order()
    label = args.at or "worktree"
    print(f"source: {label}")
    print(f"C/C++ patch files: {cxx_count}; Rust patch files not scanned: {len(rust)}")
    print(f"order model: PASS ({order_count} cases)")
    if rows:
        print(f"libstdc++ scan: RED ({len(rows)})")
        print("\n".join(format_rows(rows)))
        return 1
    print("libstdc++ scan: CLEAN")
    if args.mutations:
        if args.at is not None:
            fail("--mutations reads the selected revision; run it on the fixed worktree")
        caught = run_mutations(reader)
        print(f"substitutions: {len(caught)} of {len(SUBSTITUTIONS)} caught")
        if len(caught) != len(SUBSTITUTIONS):
            return 1
        for suite in ("review_mutations.py", "review_static_forms.py", "review_rereview_forms.py", "test_unsupported.py"):
            result = subprocess.run([sys.executable, "-I", "-B",
                                     str(Path(__file__).with_name(suite))], check=False)
            if result.returncode:
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
