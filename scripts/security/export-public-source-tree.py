#!/usr/bin/env python3
"""Export one exact commit as a history-free public candidate tree.

The exporter reads blobs of a full 40-hex commit (never the working tree) and
classifies every tracked path with an explicit, ordered rules file:

  a  include verbatim; any private denylist value refuses the export
  b  exclude (operational, evidence, host-specific or private material)
  c  include after the private deterministic rewrite map; any remaining
     denylist value refuses the export
  o  overlay: publish the reviewed bytes of `source` (a tracked file of the
     same commit that is itself excluded) verbatim at this exact path; any
     denylist value refuses the export. Used for public-only workflows and
     documents that replace private ones.

The first matching rule wins. A path that matches no rule is not exported,
is listed in the report and refuses the export (default deny). Symlinks,
gitlinks and unsafe paths refuse the export unless excluded. An included
workflow that names an excluded tracked path refuses the export.

The private denylist (JSON array of exact strings, the same file the public
tree verifier consumes) and the private rewrite map must live outside the
repository. Stdout carries counts only. The report and manifest are written
0600 outside the candidate and the repository; private values are redacted
from every report string. On success the candidate is written to a staging
directory next to --out and renamed into place; on failure nothing is left.

The report also previews which files the separate public-tree verifier
(check-public-source-tree.py) would flag, and which included text files
mention excluded tracked paths. Those previews are advisory: the verifier
remains the gate. Compressed-content denylist checks are mandatory and use
the same bounded readers as that gate. This tool performs no network access
and never publishes.
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile


RULES_SCHEMA = "aegis-public-export-rules/1"
REWRITES_SCHEMA = "aegis-public-export-rewrites/1"
REPORT_SCHEMA = "aegis-public-export-report/1"
CLASSES = ("a", "b", "c", "o")
MAX_CONTROL_BYTES = 4 * 1024 * 1024
MAX_DENYLIST_STRINGS = 1000
FULL_SHA = re.compile(r"[0-9a-f]{40}\Z")
LABEL = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
HEX_DIGEST = re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40})(?![0-9a-f])")
PATH_TOKEN = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.+/-]*/[A-Za-z0-9_.+/-]*")
MAX_REFERENCES_PER_FILE = 50
MAX_TOKEN_SAMPLES = 400
VERIFIER = Path(__file__).with_name("check-public-source-tree.py")
_CONTENT_SPEC = importlib.util.spec_from_file_location(
    "public_export_content", Path(__file__).with_name("public_export_content.py")
)
_content = importlib.util.module_from_spec(_CONTENT_SPEC)
_CONTENT_SPEC.loader.exec_module(_content)


class UsageError(Exception):
    """Fixed input-error class; never carries private values or paths."""


class Rule:
    __slots__ = ("index", "pattern", "cls", "reason", "decision", "regex", "hits", "source")

    def __init__(self, index, pattern, cls, reason, decision, source=None):
        self.index = index
        self.pattern = pattern
        self.cls = cls
        self.reason = reason
        self.decision = decision
        self.regex = glob_to_regex(pattern)
        self.hits = 0
        self.source = source


def glob_to_regex(pattern):
    """`**` spans whole path components, `*`/`?` stay inside one component."""
    if (
        not isinstance(pattern, str) or not pattern or pattern != pattern.strip()
        or pattern.startswith("/") or pattern.endswith("/") or "\\" in pattern
        or any(ord(c) < 32 or ord(c) == 127 or c in "[]" for c in pattern)
    ):
        raise UsageError("invalid-rule-pattern")
    parts = pattern.split("/")
    regex = ""
    for index, part in enumerate(parts):
        last = index == len(parts) - 1
        if part in {"", ".", ".."}:
            raise UsageError("invalid-rule-pattern")
        if part == "**":
            regex += ".+" if last else "(?:[^/]+/)*"
            continue
        if "**" in part:
            raise UsageError("invalid-rule-pattern")
        for char in part:
            regex += "[^/]*" if char == "*" else "[^/]" if char == "?" else re.escape(char)
        if not last:
            regex += "/"
    return re.compile(regex + r"\Z")


def _read_json(path, error):
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_CONTROL_BYTES + 1)
        if len(raw) > MAX_CONTROL_BYTES:
            raise UsageError(error)
        return json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, ValueError):
        raise UsageError(error) from None


def load_rules(path):
    data = _read_json(path, "invalid-rules")
    if (
        not isinstance(data, dict) or data.get("schema") != RULES_SCHEMA
        or not isinstance(data.get("rules"), list) or not data["rules"]
        or set(data) - {"schema", "description", "rules"}
    ):
        raise UsageError("invalid-rules")
    rules, seen = [], set()
    for index, item in enumerate(data["rules"], start=1):
        if (
            not isinstance(item, dict) or set(item) - {"match", "class", "reason", "decision", "source"}
            or item.get("class") not in CLASSES
            or not isinstance(item.get("reason"), str) or not item["reason"].strip()
            or not isinstance(item.get("decision", ""), str)
            or item.get("match") in seen
            or ("source" in item) != (item.get("class") == "o")
        ):
            raise UsageError("invalid-rules")
        source = item.get("source")
        if source is not None:
            # An overlay names one exact path and one distinct exact source.
            match = item.get("match")
            if (
                not isinstance(match, str) or not isinstance(source, str)
                or any(c in match + source for c in "*?") or source == match
                or not safe_tree_path(match) or not safe_tree_path(source)
            ):
                raise UsageError("invalid-rules")
        seen.add(item.get("match"))
        rules.append(Rule(index, item.get("match"), item["class"], item["reason"],
                          item.get("decision", ""), source))
    return rules


def load_denylist(path):
    values = _read_json(path, "invalid-denylist")
    if (
        not isinstance(values, list) or not 1 <= len(values) <= MAX_DENYLIST_STRINGS
        or any(not isinstance(v, str) or not v.strip() or "\x00" in v for v in values)
        or len(values) != len(set(values))
    ):
        raise UsageError("invalid-denylist")
    return values


def load_rewrites(path, denylist):
    data = _read_json(path, "invalid-rewrites")
    if (
        not isinstance(data, dict) or data.get("schema") != REWRITES_SCHEMA
        or not isinstance(data.get("rewrites"), list)
        or set(data) - {"schema", "description", "rewrites"}
    ):
        raise UsageError("invalid-rewrites")
    rewrites, ids, finds = [], set(), set()
    for item in data["rewrites"]:
        if (
            not isinstance(item, dict) or set(item) != {"id", "class", "find", "replace"}
            or not all(isinstance(item[key], str) for key in item)
            or not LABEL.match(item["id"]) or not LABEL.match(item["class"])
            or not item["find"] or not item["replace"] or "\x00" in item["find"]
            or item["id"] in ids or item["find"] in finds
        ):
            raise UsageError("invalid-rewrites")
        ids.add(item["id"])
        finds.add(item["find"])
        rewrites.append(item)
    for item in rewrites:
        # A replacement must never reintroduce a private value or feed another rule.
        if any(value in item["replace"] for value in denylist) or any(
            other["find"] in item["replace"] for other in rewrites
        ):
            raise UsageError("invalid-rewrites")
    return rewrites


def _git(repo, *args, data=None):
    try:
        return subprocess.run(
            ["git", "-C", repo, *args], input=data, check=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        raise UsageError("git-failure") from None


def resolve_commit(repo, commit):
    if not isinstance(commit, str) or not FULL_SHA.match(commit):
        raise UsageError("commit-must-be-full-sha")
    try:
        resolved = _git(repo, "rev-parse", "--verify", "--quiet", commit + "^{commit}")
    except UsageError:
        raise UsageError("unknown-commit") from None
    if resolved.decode().strip() != commit:
        raise UsageError("unknown-commit")
    return commit


def list_tree(repo, commit):
    entries = []
    for record in _git(repo, "ls-tree", "-r", "-z", "--full-tree", commit).split(b"\0"):
        if not record:
            continue
        meta, _, raw_path = record.partition(b"\t")
        mode, kind, oid = meta.decode().split(" ")
        try:
            path = raw_path.decode("utf-8")
        except UnicodeError:
            path = raw_path.decode("utf-8", "backslashreplace")
        entries.append((mode, kind, oid, path))
    return entries


def read_blobs(repo, oids):
    """Read many blobs through one `git cat-file --batch` process."""
    blobs = {}
    unique = list(dict.fromkeys(oids))
    if not unique:
        return blobs
    output = _git(repo, "cat-file", "--batch", data=("\n".join(unique) + "\n").encode())
    position = 0
    for oid in unique:
        header_end = output.index(b"\n", position)
        header = output[position:header_end].decode().split(" ")
        if len(header) != 3 or header[0] != oid or header[1] != "blob":
            raise UsageError("git-failure")
        size = int(header[2])
        start = header_end + 1
        blobs[oid] = output[start:start + size]
        position = start + size + 1
    return blobs


def safe_tree_path(path):
    parts = path.split("/")
    return not (
        path.startswith("/") or "\\" in path
        or any(part in {"", ".", ".."} or part.lower() == ".git" for part in parts)
        or any(ord(c) < 32 or ord(c) == 127 for c in path)
    )


def classify(path, rules):
    for rule in rules:
        if rule.regex.match(path):
            return rule
    return None


def _inside(child, parent):
    child, parent = os.path.realpath(child), os.path.realpath(parent)
    return os.path.commonpath([child, parent]) == parent


def _new_output_path(value, error):
    path = os.path.abspath(value)
    if os.path.lexists(path) or not os.path.isdir(os.path.dirname(path)):
        raise UsageError(error)
    return path


def _load_verifier():
    try:
        spec = importlib.util.spec_from_file_location("aegis_public_tree_gate", VERIFIER)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    except (OSError, ImportError, SyntaxError):
        return None


class Preview:
    """Advisory per-file view of what the separate verifier would flag."""

    def __init__(self, gate, approved_domains):
        self.gate = gate
        self.approved = approved_domains
        self.by_path = {}
        self.class_counts = {}
        self.total_text = 0
        self.domain_tokens = {}
        self.ipv4_tokens = {}

    def add(self, path, finding):
        if finding not in self.by_path.setdefault(path, set()):
            self.by_path[path].add(finding)
            self.class_counts[finding] = self.class_counts.get(finding, 0) + 1

    def inspect(self, path, data):
        gate = self.gate
        if gate is None:
            return
        if len(data) > gate.MAX_FILE_BYTES:
            self.add(path, "too-large")
            return
        try:
            text = data.decode("utf-8")
        except UnicodeError:
            self.add(path, "binary-or-unsupported-text")
            return
        if any(ord(c) < 32 and c not in "\n\r\t" or ord(c) == 127 for c in text):
            self.add(path, "binary-or-unsupported-text")
            return
        self.total_text += len(data)
        if self.total_text > gate.MAX_TOTAL_BYTES:
            self.add(path, "total-text-budget-exceeded")
        for finding in sorted(gate.credential_classes(text)):
            self.add(path, finding)
        for finding in sorted(gate.network_identity_classes(text, self.approved)):
            self.add(path, finding)
        for value in gate.ipv4_forms(text):
            self.ipv4_tokens[value] = self.ipv4_tokens.get(value, 0) + 1
        for domain in gate.domain_forms(text):
            if domain not in self.approved:
                self.domain_tokens[domain] = self.domain_tokens.get(domain, 0) + 1

    def summary(self, manifest_count):
        gate = self.gate
        if gate is None:
            return {"available": False}
        by_top = {}
        for path, findings in self.by_path.items():
            top = path.split("/", 1)[0] if "/" in path else "(root)"
            for finding in findings:
                by_top.setdefault(finding, {}).setdefault(top, 0)
                by_top[finding][top] += 1

        def ranked(tokens):
            ordered = sorted(tokens.items(), key=lambda item: (-item[1], item[0]))
            return [[token, count] for token, count in ordered[:MAX_TOKEN_SAMPLES]]

        return {
            "available": True,
            "files_flagged": len(self.by_path),
            "files_by_class": dict(sorted(self.class_counts.items())),
            "files_by_class_and_top_directory": {
                key: dict(sorted(value.items())) for key, value in sorted(by_top.items())
            },
            "text_bytes": self.total_text,
            "limits": {
                "max_file_bytes": gate.MAX_FILE_BYTES, "max_total_bytes": gate.MAX_TOTAL_BYTES,
                "max_manifest_files": gate.MAX_MANIFEST_FILES, "max_tree_entries": gate.MAX_TREE_ENTRIES,
            },
            "manifest_over_limit": manifest_count > gate.MAX_MANIFEST_FILES,
            "distinct_unapproved_domain_forms": len(self.domain_tokens),
            "unapproved_domain_forms_top": ranked(self.domain_tokens),
            "distinct_public_ipv4_forms": len(self.ipv4_tokens),
            "public_ipv4_forms_top": ranked(self.ipv4_tokens),
            "paths": {path: sorted(findings) for path, findings in sorted(self.by_path.items())},
        }


def excluded_references(texts, excluded_files, excluded_dirs, included_files):
    """Map included text files to excluded tracked paths they mention."""
    result = {}
    for path, text in texts.items():
        base = posixpath.dirname(path)
        found = set()
        for match in PATH_TOKEN.finditer(text):
            token = match.group().rstrip("./-")
            while token.startswith("./"):
                token = token[2:]
            if not token:
                continue
            candidates = {token, posixpath.normpath(posixpath.join(base, token))}
            if candidates & included_files:
                continue
            found.update(c for c in candidates if c in excluded_files or c in excluded_dirs)
        if found:
            result[path] = sorted(found)[:MAX_REFERENCES_PER_FILE]
    return result


def pinned_rewrites(texts, original_digests):
    """Rewritten files whose original SHA-256 or Git blob id is pinned elsewhere.

    The rewrite changes those bytes, so the pin no longer matches in the
    candidate; such files need parameterisation or a reviewed public repin.
    """
    result = {}
    if not original_digests:
        return result
    for path, text in texts.items():
        for match in HEX_DIGEST.finditer(text):
            owner = original_digests.get(match.group())
            if owner is not None and owner != path:
                result.setdefault(owner, set()).add(path)
    return {path: sorted(users) for path, users in result.items()}


def rust_include_failures(outputs, redact):
    """Literal compile-time file inputs must survive the export, even in tests."""
    names = {path for _, path, _ in outputs}
    failures = []
    pattern = re.compile(r'\binclude_(?:str|bytes)!\s*\(\s*"([^"\n]+)"')
    for _, path, raw in outputs:
        if not path.endswith(".rs"):
            continue
        text = raw.decode("utf-8")
        for match in pattern.finditer(text):
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), match[1]))
            if not safe_tree_path(target) or target not in names:
                failures.append({"class": "rust-include-dependency-missing",
                                 "path": redact(path), "dependency": redact(target)})
    return failures


def python_import_failures(outputs, redact):
    spec = importlib.util.spec_from_file_location(
        'public_python_static', Path(__file__).with_name('public_python_static.py'))
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    return [{"class": "python-test-dependency-missing",
             **{key: redact(value) if isinstance(value, str) else value
                for key, value in row.items()}}
            for row in checker.check({path: data for _, path, data in outputs})]


def run_export(args):
    repo = _git(os.path.abspath(args.repo), "rev-parse", "--show-toplevel").decode().strip()
    for private in (args.denylist_file, args.rewrites_file):
        if _inside(private, repo):
            raise UsageError("private-control-inside-repository")
    out = _new_output_path(args.out, "output-exists-or-parent-missing")
    report_path = _new_output_path(args.report, "report-exists-or-parent-missing")
    manifest_path = _new_output_path(args.manifest_out, "manifest-exists-or-parent-missing")
    if _inside(out, repo):
        raise UsageError("output-inside-repository")
    for control in (report_path, manifest_path):
        if _inside(control, out) or _inside(control, repo):
            raise UsageError("control-output-location")
    if len({out, report_path, manifest_path}) != 3:
        raise UsageError("control-output-location")
    rules = load_rules(args.rules)
    denylist = load_denylist(args.denylist_file)
    rewrites = load_rewrites(args.rewrites_file, denylist)
    approved = set()
    if args.approved_domains_file:
        values = _read_json(args.approved_domains_file, "invalid-approved-domains")
        if not isinstance(values, list) or any(not isinstance(v, str) or v != v.lower() for v in values):
            raise UsageError("invalid-approved-domains")
        approved = set(values)
    commit = resolve_commit(repo, args.commit)
    commit_time = int(_git(repo, "show", "-s", "--format=%ct", commit).decode().strip())
    entries = list_tree(repo, commit)

    deny_bytes = [value.encode("utf-8") for value in denylist]
    deny_regex = re.compile(b"|".join(re.escape(v) for v in sorted(deny_bytes, key=len, reverse=True)))
    deny_index = {value: index for index, value in enumerate(deny_bytes, start=1)}
    rewrite_by_find = {item["find"]: item for item in rewrites}
    rewrite_regex = re.compile("|".join(
        re.escape(item["find"]) for item in sorted(rewrites, key=lambda r: (-len(r["find"]), r["id"]))
    )) if rewrites else None

    def denied_entries(data):
        # Overlapping values: also test each entry directly so none hides another.
        hits = {deny_index[m.group()] for m in deny_regex.finditer(data)}
        hits.update(index for value, index in deny_index.items() if index not in hits and value in data)
        return sorted(hits)

    def redact(text):
        for index, value in enumerate(denylist, start=1):
            text = text.replace(value, "<denylist-%d>" % index)
        return text

    failures, warnings = [], []
    counts = {"a": 0, "b": 0, "c": 0, "o": 0, "unclassified": 0}
    included, excluded, unclassified, overlays = [], [], [], []
    by_path = {path: (mode, kind, oid) for mode, kind, oid, path in entries}
    for mode, kind, oid, path in entries:
        rule = classify(path, rules)
        if rule is None:
            counts["unclassified"] += 1
            unclassified.append(path)
            failures.append({"class": "unclassified-path", "path": redact(path)})
            continue
        rule.hits += 1
        counts[rule.cls] += 1
        if rule.cls == "b":
            excluded.append(path)
            continue
        if rule.cls == "o":
            source = by_path.get(rule.source)
            source_rule = classify(rule.source, rules)
            if source is None or source[1] != "blob" or source[0] not in {"100644", "100755"}:
                failures.append({"class": "overlay-source-missing", "path": redact(path)})
                continue
            if source_rule is None or source_rule.cls != "b":
                failures.append({"class": "overlay-source-not-excluded", "path": redact(path)})
                continue
            overlays.append({"path": path, "source": rule.source})
            included.append((source[0], source[2], path, rule))
            continue
        if kind != "blob":
            failures.append({"class": "non-blob-entry", "path": redact(path)})
            continue
        if mode == "120000":
            failures.append({"class": "symlink", "path": redact(path)})
            continue
        if mode not in {"100644", "100755"} or not safe_tree_path(path):
            failures.append({"class": "unsafe-entry", "path": redact(path)})
            continue
        entries_hit = denied_entries(path.encode("utf-8"))
        if entries_hit:
            failures.append({"class": "denylist-path-match", "path": redact(path), "entries": entries_hit})
            continue
        included.append((mode, oid, path, rule))
    for rule in rules:
        if rule.cls == "o" and rule.hits == 0:
            failures.append({"class": "overlay-target-missing", "path": redact(rule.pattern)})

    blobs = read_blobs(repo, [oid for _, oid, _, _ in included])
    gate = _load_verifier()
    if gate is None:
        raise UsageError("verifier-required-for-content-scan")
    preview = Preview(gate, approved)
    rewrite_stats = {"files": 0, "occurrences": 0, "by_class": {}, "by_id": {}}
    rewrite_classes = {item["id"]: item["class"] for item in rewrites}
    outputs, texts, original_digests = [], {}, {}
    for mode, oid, path, rule in included:
        data = blobs[oid]
        if rule.cls == "c":
            try:
                text = data.decode("utf-8")
            except UnicodeError:
                failures.append({"class": "rewrite-requires-utf8-text", "path": path})
                continue
            applied = {}

            def substitute(match):
                item = rewrite_by_find[match.group()]
                applied[item["id"]] = applied.get(item["id"], 0) + 1
                return item["replace"]

            if rewrite_regex is not None:
                text = rewrite_regex.sub(substitute, text)
            if applied:
                git_blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
                original_digests[hashlib.sha256(data).hexdigest()] = path
                original_digests[git_blob] = path
                rewrite_stats["files"] += 1
                for rid, count in applied.items():
                    rewrite_stats["occurrences"] += count
                    rewrite_stats["by_id"][rid] = rewrite_stats["by_id"].get(rid, 0) + count
                    cls = rewrite_classes[rid]
                    rewrite_stats["by_class"][cls] = rewrite_stats["by_class"].get(cls, 0) + count
            else:
                warnings.append({"class": "rewrite-noop", "path": path})
            data = text.encode("utf-8")
        entries_hit = denied_entries(data)
        refusal = _content.failure(path, data, denylist, gate, entries_hit)
        if refusal is not None:
            failures.append(refusal)
            continue
        preview.inspect(path, data)
        try:
            texts[path] = data.decode("utf-8")
        except UnicodeError:
            pass
        outputs.append((mode, path, data))

    included_files = {path for _, path, _ in outputs}
    excluded_files = set(excluded) | set(unclassified)
    included_dirs = set()
    for path in included_files:
        parts = path.split("/")
        included_dirs.update("/".join(parts[:i]) for i in range(1, len(parts)))
    excluded_dirs = set()
    for path in excluded_files:
        parts = path.split("/")
        excluded_dirs.update(
            d for d in ("/".join(parts[:i]) for i in range(1, len(parts))) if d not in included_dirs
        )
    references = excluded_references(texts, excluded_files, excluded_dirs, included_files)
    for path in sorted(references):
        # A published workflow must run only files that exist in the candidate.
        if path.startswith(".github/workflows/"):
            failures.append({"class": "workflow-references-excluded-path", "path": path})
    pinned = pinned_rewrites(texts, original_digests)
    for path in sorted(pinned):
        warnings.append({"class": "rewritten-file-digest-pinned", "path": path})

    failures.extend(python_import_failures(outputs, redact))
    failures.extend(rust_include_failures(outputs, redact))

    status = "PASS" if not failures else "FAIL"
    report = {
        "schema": REPORT_SCHEMA,
        "status": status,
        "commit": commit,
        "commit_time": commit_time,
        "controls": {
            "rules_sha256": hashlib.sha256(Path(args.rules).read_bytes()).hexdigest(),
            "rules": len(rules), "denylist_entries": len(denylist), "rewrite_entries": len(rewrites),
        },
        "counts": counts,
        "included_bytes": sum(len(data) for _, _, data in outputs),
        "rule_hits": [
            {"index": r.index, "match": r.pattern, "class": r.cls, "files": r.hits,
             **({"decision": r.decision} if r.decision else {})}
            for r in rules
        ],
        "unused_rules": [r.index for r in rules if r.hits == 0],
        "unclassified": [redact(p) for p in unclassified],
        "excluded": [redact(p) for p in excluded],
        "rewrites": rewrite_stats,
        "overlays": overlays,
        "warnings": warnings,
        "failures": failures,
        "verifier_preview": preview.summary(len(outputs)),
        "excluded_references": {
            "files": len(references),
            "references": sum(len(v) for v in references.values()),
            "by_file": references,
        },
        "pinned_rewrites": pinned,
    }
    if status == "PASS":
        digest = write_candidate(out, outputs, commit_time)
        report["candidate"] = {"path": out, "files": len(outputs), "tree_sha256": digest}
        write_private_json(manifest_path, sorted(included_files))
    write_private_json(report_path, report, redact=redact, denylist=denylist)
    summary = {
        "status": status, "commit": commit, "counts": counts,
        "rewrites": {"files": rewrite_stats["files"], "occurrences": rewrite_stats["occurrences"]},
        "failures": len(failures),
        "failure_classes": sorted({f["class"] for f in failures}),
        "verifier_preview_files_flagged": report["verifier_preview"].get("files_flagged"),
        "excluded_reference_files": len(references),
    }
    print(json.dumps(summary, sort_keys=True))
    return 0 if status == "PASS" else 1


def write_private_json(path, value, redact=None, denylist=()):
    text = json.dumps(value, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    if redact is not None:
        text = redact(text)
        for item in denylist:
            text = text.replace(json.dumps(item, ensure_ascii=False)[1:-1], "<denylist>")
        if any(item in text for item in denylist):
            raise UsageError("report-redaction-failed")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(text)


def write_candidate(out, outputs, commit_time):
    parent = os.path.dirname(out)
    staging = tempfile.mkdtemp(prefix="." + os.path.basename(out) + ".partial-", dir=parent)
    digest = hashlib.sha256()
    try:
        os.chmod(staging, 0o755)
        directories = set()
        for mode, path, data in sorted(outputs, key=lambda item: item[1]):
            parts = path.split("/")
            for i in range(1, len(parts)):
                directory = os.path.join(staging, *parts[:i])
                if directory not in directories:
                    if not os.path.isdir(directory):
                        os.mkdir(directory, 0o755)
                        os.chmod(directory, 0o755)
                    directories.add(directory)
            target = os.path.join(staging, *parts)
            permissions = 0o755 if mode == "100755" else 0o644
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            with os.fdopen(os.open(target, flags, permissions), "wb") as handle:
                os.fchmod(handle.fileno(), permissions)
                handle.write(data)
            os.utime(target, (commit_time, commit_time), follow_symlinks=False)
            digest.update(path.encode("utf-8") + b"\0" + mode.encode() + b"\0")
            digest.update(hashlib.sha256(data).digest())
        for directory in sorted(directories, key=lambda d: d.count(os.sep), reverse=True):
            os.utime(directory, (commit_time, commit_time))
        os.utime(staging, (commit_time, commit_time))
        if os.path.lexists(out):
            raise UsageError("output-exists-or-parent-missing")
        os.rename(staging, out)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return digest.hexdigest()


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        print(json.dumps({"status": "FAIL", "error": "invalid-cli"}))
        raise SystemExit(2)


def main(argv=None):
    parser = QuietParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", required=True, help="private repository checkout (only Git objects are read)")
    parser.add_argument("--commit", required=True, help="full 40-hex commit to export")
    parser.add_argument("--rules", required=True, help="ordered classification rules JSON")
    parser.add_argument("--denylist-file", required=True, help="private JSON array of forbidden exact strings")
    parser.add_argument("--rewrites-file", required=True, help="private JSON rewrite map for class c files")
    parser.add_argument("--out", required=True, help="new candidate directory outside the repository")
    parser.add_argument("--report", required=True, help="new private JSON report path (0600)")
    parser.add_argument("--manifest-out", required=True, help="new verifier manifest path (0600), written on PASS")
    parser.add_argument("--approved-domains-file", help="optional owner-reviewed domains for the advisory preview")
    args = parser.parse_args(argv)
    try:
        return run_export(args)
    except UsageError as error:
        print(json.dumps({"status": "FAIL", "error": str(error)}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
