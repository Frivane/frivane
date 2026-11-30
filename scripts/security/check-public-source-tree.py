#!/usr/bin/env python3
"""Verify a separately staged text-only public tree; never export or alter it.

Both mandatory control files are UTF-8 JSON arrays. The manifest lists exact
relative POSIX file paths. The private denylist lists case-sensitive strings
forbidden anywhere in a candidate path or file, including reviewed binaries,
gzip members and byte-identical vendored upstream files. Diagnostics never
contain source text, denylist values, or control-file paths. This is not a
history/secret audit.

Optional owner-reviewed external controls narrow the heuristic detectors only:
approved exact domain names (domain forms are examined in URL authorities,
host-keyed values, host flags and mailbox/SSH hosts, not in code identifiers),
and a reviewed-exceptions object with exact approved IPv4 forms, binary files
by SHA-256, fixture files whose listed key/credential-URL forms are admitted by
SHA-256, and vendored roots whose UPSTREAM.json is pinned by SHA-256. Files
byte-identical to their recorded upstream checksum skip the heuristics and the
text budget; patched, added and unrecorded files are scanned as ordinary text.
Every exception entry must be used, or the verification fails.
V2 controls require per-entry owner/expiry/reason reviews, including every
externally approved domain. Legacy controls fail until explicitly migrated.
"""

import argparse
import errno
import gzip
import hashlib
import ipaddress
import importlib.util
import json
import zlib
import os
from pathlib import Path
import re
import stat
import sys
from urllib.parse import parse_qsl, urlsplit


MAX_INPUT_BYTES = 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_FILES = 10000
MAX_DENYLIST_STRINGS = 1000
MAX_TREE_ENTRIES = 20000
MAX_FINDINGS = 100
MAX_VERIFIED_FILE_BYTES = 32 * 1024 * 1024
MAX_VERIFIED_TOTAL_BYTES = 256 * 1024 * 1024
MAX_GZIP_MEMBER_BYTES = 64 * 1024 * 1024
MAX_GZIP_MEMBERS = 64
MAX_EXCEPTION_ENTRIES = 2000
EXCEPTIONS_SCHEMA = "aegis-public-tree-exceptions/2"
EXCEPTION_SECTIONS = {"approved_ipv4", "binary_files", "fixture_files", "vendored_roots"}
REVIEW_SECTIONS = EXCEPTION_SECTIONS | {"approved_domains"}
# Token forms are never admissible: only fixture key/credential-URL shapes are.
FIXTURE_CLASSES = {"private-key-form", "credential-url-form", "malformed-url-form"}
UPSTREAM_RECORD = "UPSTREAM.json"
SHA256_HEX = re.compile(r"[0-9a-f]{64}\Z")
VCS_COMPONENTS = {".git", ".hg", ".svn", ".bzr"}
PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
)
HOME_FIXTURES = Path(__file__).with_name("fleet-home-fixtures.json")
_fleet_spec = importlib.util.spec_from_file_location(
    'public_fleet_boundary', Path(__file__).with_name('check-fleet-scrub.py'))
_fleet_boundary = importlib.util.module_from_spec(_fleet_spec)
_fleet_spec.loader.exec_module(_fleet_boundary)
_reviews_spec = importlib.util.spec_from_file_location(
    'public_tree_exception_reviews', Path(__file__).with_name('public_tree_exception_reviews.py'))
_reviews = importlib.util.module_from_spec(_reviews_spec)
_reviews_spec.loader.exec_module(_reviews)
IPV4 = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w.])")
DOMAIN = re.compile(r"(?<![\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![\w.-])")
DOMAIN_CANDIDATE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*")
RESERVED_DOMAINS = {"example.com", "example.net", "example.org"}


# Domain forms are examined only where a name denotes a network host: URL
# authorities (any scheme), host-keyed assignments, host-selecting flags and
# mailbox/SSH user@host forms. Dotted code identifiers (`json.dumps`) are not
# host contexts; exact private names stay covered everywhere by the denylist.
# Every quantifier is bounded so megabytes of dotted text stay linear.
HOST_TOKEN = r"([A-Za-z0-9][A-Za-z0-9.-]{0,253})"
URL_AUTHORITY = re.compile(
    r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,31}://"
    r"(?:[^\s/?#@\"'`<>\\\[\]]{0,256}@)?" + HOST_TOKEN
)
HOST_KEYS = (
    r"host|hostname|hosts|server_?name|server-name|servername|sni|fqdn|domain|domains"
    r"|origin|front|fronts|fronting|relay|upstream|resolver|authority|endpoint"
)
HOST_ASSIGNMENT = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,32}[_-]){0,3}(?:" + HOST_KEYS + r")"
    r"(?:[_-][A-Za-z0-9]{1,32}){0,2}[\"']?([ \t]{0,8}[:=][ \t]{0,8})\[?[ \t]{0,8}"
    r"([\"'`]?)" + HOST_TOKEN
)
# Local file and systemd unit suffixes that are not IANA top-level domains.
NON_TLD_SUFFIXES = (
    ".service", ".socket", ".timer", ".mount", ".slice", ".json", ".pem", ".toml",
    ".yml", ".yaml", ".txt", ".conf", ".log", ".crt", ".der", ".plist", ".lock",
    ".diff", ".patch",
)
HOST_FLAG = re.compile(
    r"(?<![A-Za-z0-9-])--?(?:" + HOST_KEYS.replace("_?", "[_-]?") + r")[ =][\"']?" + HOST_TOKEN
)
MAILBOX_HOST = re.compile(r"(?<=[A-Za-z0-9._%+-])@" + HOST_TOKEN)
CODE_ATTRIBUTE_ROOTS = {
    "self", "cls", "args", "opts", "options", "config", "cfg", "settings", "params",
    "request", "req", "response", "resp", "url", "uri", "parsed", "ctx", "context",
    "env", "os", "sys", "record", "result", "item", "value", "data", "state", "spec",
    "endpoint", "target", "peer", "remote", "server", "client", "relay", "host",
}


def _domain(candidate):
    candidate = candidate.rstrip(".")
    if len(candidate) > 253 or DOMAIN.fullmatch(candidate) is None:
        return None
    domain = candidate.lower()
    if domain.endswith((".invalid", ".test", ".localhost", ".example") + NON_TLD_SUFFIXES) or any(
        domain == reserved or domain.endswith("." + reserved)
        for reserved in RESERVED_DOMAINS
    ):
        return None
    return domain


def domain_forms(text):
    """Yield normalized domain names that appear in host contexts."""
    for pattern in (URL_AUTHORITY, HOST_FLAG, MAILBOX_HOST):
        for match in pattern.finditer(text):
            domain = _domain(match.group(1))
            if domain is not None:
                yield domain
    for match in HOST_ASSIGNMENT.finditer(text):
        separator, quote, candidate = match.group(1), match.group(2), match.group(3)
        if not quote:
            # Unquoted host values occur in YAML/HTTP (`key: value` at line
            # end) and shell/INI (`KEY=value`). A spaced `=` assignment, or a
            # value followed by code punctuation or rooted at a common
            # variable name, is a dotted code expression rather than a host.
            end = match.end(3)
            following = text[end:end + 1]
            operator = text[end:end + 12].lstrip(" \t")[:1]
            if (
                ("=" in separator and separator != "=")
                or following not in ("", "\n", "\r", " ", "\t", "#", "/", ":")
                or (following in (" ", "\t") and operator in tuple("=!&|+-*<>?"))
                or candidate.split(".", 1)[0].lower() in CODE_ATTRIBUTE_ROOTS
            ):
                continue
        domain = _domain(candidate)
        if domain is not None:
            yield domain


def ipv4_forms(text):
    for match in IPV4.finditer(text):
        try:
            if ipaddress.IPv4Address(match.group()).is_global:
                yield match.group()
        except ipaddress.AddressValueError:
            continue


def network_identity_classes(text, approved_domains=(), approved_ipv4=()):
    findings = set()
    if any(value not in approved_ipv4 for value in ipv4_forms(text)):
        findings.add("public-ipv4-form")
    if any(domain not in approved_domains for domain in domain_forms(text)):
        findings.add("unapproved-domain-form")
    return findings
TOKEN = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{20,}|"
    r"cfat_[A-Za-z0-9_-]{32,}|"
    r"sk-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_])"
)
URL = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)
URL_SECRET_KEYS = {
    "access_token", "api_key", "apikey", "auth", "authorization", "credential",
    "key", "password", "secret", "sig", "signature", "token", "x-amz-signature",
}


class GateError(Exception):
    """A static finding class; deliberately carries no input or OS message."""


def credential_classes(text):
    findings = set()
    if PRIVATE_KEY.search(text):
        findings.add("private-key-form")
    if TOKEN.search(text):
        findings.add("token-form")
    for match in URL.finditer(text):
        try:
            url = urlsplit(match.group())
            if url.username is not None or any(
                key.casefold() in URL_SECRET_KEYS and value
                for key, value in parse_qsl(url.query, keep_blank_values=True)
            ):
                findings.add("credential-url-form")
        except ValueError:
            # A malformed apparent URL is not safe to silently admit.
            findings.add("malformed-url-form")
    return findings


def _safe_absolute(value):
    if not value or not value.strip() or any(
        ord(c) < 32 or ord(c) == 127 or 0xD800 <= ord(c) <= 0xDFFF for c in value
    ):
        raise GateError("unsafe-input-path")
    # Normalizing a symlink/.. pair can select a different tree or control file.
    if ".." in Path(value).parts:
        raise GateError("unsafe-input-path")
    return os.path.abspath(value)


def _require_platform():
    if (
        not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY")
        or os.open not in os.supports_dir_fd or os.stat not in os.supports_dir_fd
        or os.scandir not in os.supports_fd
    ):
        raise GateError("unsupported-safe-filesystem-api")


def _open_component(name, parent_fd, directory):
    info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    if stat.S_ISLNK(info.st_mode):
        raise GateError("symlink")
    if directory and not stat.S_ISDIR(info.st_mode):
        raise GateError("invalid-directory")
    if not directory and not stat.S_ISREG(info.st_mode):
        raise GateError("non-regular-file")
    if not info.st_mode & 0o444 or directory and not info.st_mode & 0o111:
        raise GateError("unreadable")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    if directory:
        flags |= os.O_DIRECTORY
    else:
        # A file replaced by a FIFO must not turn verification into a wait.
        flags |= getattr(os, "O_NONBLOCK", 0)
    fd = os.open(name, flags, dir_fd=parent_fd)
    try:
        opened = os.fstat(fd)
        if (directory and not stat.S_ISDIR(opened.st_mode)) or (
            not directory and not stat.S_ISREG(opened.st_mode)
        ) or (info.st_dev, info.st_ino) != (opened.st_dev, opened.st_ino) or (
            not directory and _signature(info) != _signature(opened)
        ):
            raise GateError("filesystem-changed")
    except Exception:
        os.close(fd)
        raise
    return fd


def _open_absolute(path, directory):
    """Open each component relative to a held directory fd, without symlinks."""
    parts = Path(path).parts
    current = os.open(parts[0], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for index, component in enumerate(parts[1:], start=1):
            child = _open_component(
                component, current, directory or index < len(parts) - 1
            )
            os.close(current)
            current = child
        result = current
        current = None
        return result
    finally:
        if current is not None:
            os.close(current)


def _signature(info):
    return (
        info.st_dev, info.st_ino, info.st_mode, info.st_size,
        info.st_mtime_ns, info.st_ctime_ns,
    )


def _read_bounded(fd, limit):
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode):
        raise GateError("non-regular-file")
    if not before.st_mode & 0o444:
        raise GateError("unreadable")
    if before.st_size > limit:
        raise GateError("too-large")
    chunks = []
    size = 0
    while size <= limit:
        chunk = os.read(fd, min(65536, limit + 1 - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    if size > limit:
        raise GateError("too-large")
    if _signature(before) != _signature(os.fstat(fd)):
        raise GateError("filesystem-changed")
    return b"".join(chunks), (before.st_dev, before.st_ino)


def _read_array(path, category, maximum):
    fd = None
    try:
        fd = _open_absolute(path, directory=False)
        raw, identity = _read_bounded(fd, MAX_INPUT_BYTES)
        values = json.loads(raw.decode("utf-8-sig"))
        if (
            not isinstance(values, list) or not 1 <= len(values) <= maximum
            or any(not isinstance(value, str) or not value.strip() for value in values)
            or any(0xD800 <= ord(c) <= 0xDFFF for value in values for c in value)
            or len(values) != len(set(values))
        ):
            raise GateError("invalid-" + category)
        return values, identity
    except (UnicodeError, ValueError, TypeError, OSError, GateError):
        raise GateError("invalid-" + category) from None
    finally:
        if fd is not None:
            os.close(fd)


def _manifest_paths(values):
    for value in values:
        parts = value.split("/")
        if (
            len(value) > 4096 or len(parts) > 64 or "\\" in value
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or any(part in {"", ".", ".."} or part in VCS_COMPONENTS for part in parts)
            or any(any(c in part for c in "*?[]") for part in parts)
        ):
            raise GateError("invalid-manifest-path")
    return set(values)


def _read_object(path, category):
    fd = None
    try:
        fd = _open_absolute(path, directory=False)
        raw, identity = _read_bounded(fd, MAX_INPUT_BYTES)
        value = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_reviews.unique_object)
        return value, identity
    except (UnicodeError, ValueError, TypeError, OSError, GateError):
        raise GateError("invalid-" + category) from None
    finally:
        if fd is not None:
            os.close(fd)


def _exceptions(value, approved_domains=(), now=None):
    """Validate the reviewed-exceptions object; any defect is an input failure."""
    def bad():
        return GateError("invalid-reviewed-exceptions")

    if (
        not isinstance(value, dict) or value.get("schema") != EXCEPTIONS_SCHEMA
        or set(value) - EXCEPTION_SECTIONS - {"schema", "description", "reviews"}
        or not isinstance(value.get("description", ""), str)
    ):
        raise bad()
    ipv4 = value.get("approved_ipv4", [])
    if (not isinstance(ipv4, list) or len(ipv4) > MAX_EXCEPTION_ENTRIES
            or any(not isinstance(address, str) for address in ipv4) or len(ipv4) != len(set(ipv4))):
        raise bad()
    for address in ipv4:
        try:
            if not isinstance(address, str) or str(ipaddress.IPv4Address(address)) != address:
                raise bad()
        except ipaddress.AddressValueError:
            raise bad() from None
    sections = {}
    for name in ("binary_files", "fixture_files", "vendored_roots"):
        section = value.get(name, {})
        if not isinstance(section, dict) or len(section) > MAX_EXCEPTION_ENTRIES:
            raise bad()
        try:
            _manifest_paths(list(section))
        except GateError:
            raise bad() from None
        sections[name] = section
    for digest in sections["binary_files"].values():
        if not isinstance(digest, str) or SHA256_HEX.match(digest) is None:
            raise bad()
    for entry in sections["fixture_files"].values():
        if (
            not isinstance(entry, dict) or set(entry) != {"sha256", "classes"}
            or not isinstance(entry["sha256"], str) or SHA256_HEX.match(entry["sha256"]) is None
            or not isinstance(entry["classes"], list) or not entry["classes"]
            or len(entry["classes"]) != len(set(entry["classes"]))
            or not set(entry["classes"]) <= FIXTURE_CLASSES
        ):
            raise bad()
    roots = sections["vendored_roots"]
    for root, digest in roots.items():
        if not isinstance(digest, str) or SHA256_HEX.match(digest) is None or any(
            other != root and (other + "/").startswith(root + "/") for other in roots
        ):
            raise bad()
    overlap = set(sections["binary_files"]) & set(sections["fixture_files"])
    if overlap:
        raise bad()
    _reviews.check_reviews(value.get("reviews"), REVIEW_SECTIONS, ipv4, approved_domains, sections, now, bad)
    return set(ipv4), sections["binary_files"], sections["fixture_files"], roots


def _vendored_record(raw):
    """Parse an UPSTREAM.json already bound to its reviewed digest."""
    record = json.loads(raw.decode("utf-8"))
    upstream = record.get("upstream_files_sha256") if isinstance(record, dict) else None
    local = record.get("local_modifications", []) if isinstance(record, dict) else None
    if (
        not isinstance(upstream, dict) or not upstream or not isinstance(local, list)
        or any(not isinstance(item, str) for item in local)
        or any(not isinstance(d, str) or SHA256_HEX.match(d) is None for d in upstream.values())
        or len(upstream) > MAX_TREE_ENTRIES
    ):
        raise GateError("invalid-vendored-record")
    _manifest_paths(list(upstream) + list(local))
    return upstream, set(local)


def _denylisted_bytes(raw, denylist, extra_check=None):
    """Scan raw bytes and every bounded gzip member; reject an opaque tail."""
    for value in denylist:
        for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
            if value.encode(encoding, "surrogatepass") in raw:
                return True
    if extra_check is not None and extra_check(raw):
        return True
    if raw[:2] == b"\x1f\x8b":
        remaining = raw
        decoded_bytes = 0
        members = 0
        while remaining:
            if not remaining.startswith(b"\x1f\x8b"):
                raise GateError("unreadable-compressed-binary")
            members += 1
            if members > MAX_GZIP_MEMBERS:
                raise GateError("too-large")
            try:
                inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
                member = inflater.decompress(
                    remaining, MAX_GZIP_MEMBER_BYTES - decoded_bytes + 1
                )
            except zlib.error:
                raise GateError("unreadable-compressed-binary") from None
            decoded_bytes += len(member)
            if decoded_bytes > MAX_GZIP_MEMBER_BYTES or inflater.unconsumed_tail:
                raise GateError("too-large")
            if not inflater.eof:
                raise GateError("unreadable-compressed-binary")
            # Nested gzip is outside the reviewed fixture format. A second
            # concatenated member is handled by the outer loop instead.
            if member.startswith(b"\x1f\x8b") or _denylisted_bytes(member, denylist, extra_check):
                return True
            remaining = inflater.unused_data
    return False


def check_tree(tree, manifest_file, denylist_file, approved_domains_file=None,
               exceptions_file=None):
    """Return bounded, content-free diagnostics and an exit code (0, 1, or 2)."""
    result = {"status": "FAIL", "checked_files": 0, "findings": []}
    root_fd = None
    denylist = []
    omitted = 0
    approved_domains = set()
    approved_ipv4, binary_files, fixture_files, vendored_roots = set(), {}, {}, {}
    vendored = {}
    used = set()

    def finding(category, path=None):
        nonlocal omitted
        if len(result["findings"]) >= MAX_FINDINGS:
            omitted += 1
            return
        item = {"class": category}
        if path is not None:
            # All paths are opaque: even an otherwise harmless filename may
            # carry an identity that a narrow detector does not recognize.
            item["file_index"] = len(result["findings"]) + 1
        result["findings"].append(item)

    def finish(code):
        if omitted:
            result["omitted_findings"] = omitted
        return result, code

    try:
        _require_platform()
        home_fixtures = json.loads(HOME_FIXTURES.read_text(encoding='utf-8'))
        tree = _safe_absolute(tree)
        manifest_file = _safe_absolute(manifest_file)
        denylist_file = _safe_absolute(denylist_file)
        controls = [manifest_file, denylist_file]
        if approved_domains_file is not None:
            approved_domains_file = _safe_absolute(approved_domains_file)
            controls.append(approved_domains_file)
        if exceptions_file is not None:
            exceptions_file = _safe_absolute(exceptions_file)
            controls.append(exceptions_file)
        if tree == os.path.abspath(os.sep) or len(controls) != len(set(controls)):
            raise GateError("unsafe-control-inputs")
        if any(os.path.commonpath([tree, control]) == tree
               for control in controls):
            raise GateError("control-input-inside-tree")
        denylist, denylist_identity = _read_array(
            denylist_file, "denylist", MAX_DENYLIST_STRINGS
        )
        if any("\x00" in value or len(value) > MAX_INPUT_BYTES for value in denylist):
            raise GateError("invalid-denylist")
        manifest_values, manifest_identity = _read_array(
            manifest_file, "manifest", MAX_MANIFEST_FILES
        )
        manifest = _manifest_paths(manifest_values)
        control_identities = {manifest_identity, denylist_identity}
        if approved_domains_file is not None:
            domains, domain_identity = _read_array(
                approved_domains_file, "approved-domains", MAX_DENYLIST_STRINGS
            )
            if any(len(domain) > 253 or DOMAIN.fullmatch(domain) is None or domain != domain.lower()
                   for domain in domains):
                raise GateError("invalid-approved-domains")
            approved_domains = set(domains)
            control_identities.add(domain_identity)
        if exceptions_file is not None:
            value, exceptions_identity = _read_object(exceptions_file, "reviewed-exceptions")
            approved_ipv4, binary_files, fixture_files, vendored_roots = _exceptions(value, approved_domains)
            control_identities.add(exceptions_identity)
        elif approved_domains_file is not None:
            # An approved-domain list is also a heuristic exception: its exact
            # members require the same per-entry owner/expiry/reason coverage.
            raise GateError("invalid-reviewed-exceptions")
        expected_dirs = set()
        for path in manifest:
            parts = path.split("/")
            expected_dirs.update("/".join(parts[:i]) for i in range(1, len(parts)))
        for root, reviewed in vendored_roots.items():
            record_path = root + "/" + UPSTREAM_RECORD
            if record_path not in manifest:
                finding("unused-reviewed-exception", root)
                continue
            fd = None
            try:
                fd = _open_absolute(os.path.join(tree, *record_path.split("/")), directory=False)
                raw, _ = _read_bounded(fd, MAX_INPUT_BYTES * 8)
                if hashlib.sha256(raw).hexdigest() != reviewed:
                    finding("vendored-record-mismatch", root)
                    continue
                vendored[root] = _vendored_record(raw)
            except (UnicodeError, ValueError, GateError):
                finding("invalid-vendored-record", root)
            except OSError:
                finding("unreadable", root)
            finally:
                if fd is not None:
                    os.close(fd)
        root_fd = _open_absolute(tree, directory=True)
        seen = set()
        total_bytes = 0
        verified_bytes = 0
        entries = 0

        def vendored_entry(relative):
            for root, (upstream, local) in vendored.items():
                if relative.startswith(root + "/"):
                    return relative[len(root) + 1:], upstream, local, root
            return None

        def scan_file(relative, raw):
            """All findings for one manifest file; raw bytes are already bounded."""
            nonlocal total_bytes, verified_bytes
            admitted_forms = home_fixtures.get(relative, {}).get('forms', ())
            fleet_findings = _fleet_boundary.classes(raw, denylist, admitted_forms)
            if (_denylisted_bytes(raw, denylist) or
                    {'private-fleet-value', 'private-pcap-address', 'private-binary-address',
                     'private-address-literal'} & fleet_findings):
                finding("denylist-content-match", relative)
            # An incomplete inner scan is a refusal, even if raw outer bytes
            # and a reviewed binary digest contain no direct denylist match.
            if fleet_findings & {'zip-unreadable-or-oversized',
                                  'gzip-unreadable-or-oversized',
                                  'base64-unreadable-or-oversized',
                                  'nested-unreadable-or-oversized',
                                  'unsupported-nested-container',
                                  'text-unreadable-or-oversized'}:
                finding('unreadable-compressed-binary', relative)
            # Only exact synthetic forms in the trusted verifier's own reviewed
            # fixture control are admissible, never a candidate-supplied list.
            # The private denylist above takes precedence over every fixture.
            admitted = {value.encode('utf-8') for value in
                        home_fixtures.get(relative, {}).get('forms', ())}
            if ('personal-home-path' in fleet_findings or _denylisted_bytes(raw, (), lambda body: any(
                    match.group() not in admitted for match in
                    _fleet_boundary.home_matches(body.replace(b'\0', b''))))):
                finding("personal-home-path", relative)
            digest = hashlib.sha256(raw).hexdigest()
            entry = vendored_entry(relative)
            if entry is not None:
                sub, upstream, local, root = entry
                used.add(("vendored", root))
                if sub in upstream and sub not in local:
                    if upstream[sub] == digest:
                        verified_bytes += len(raw)
                        if verified_bytes > MAX_VERIFIED_TOTAL_BYTES:
                            raise GateError("too-large")
                        return
                    finding("vendored-unrecorded-change", relative)
                    return
            if relative in binary_files:
                used.add(("binary", relative))
                if binary_files[relative] != digest:
                    finding("reviewed-digest-mismatch", relative)
                    return
                verified_bytes += len(raw)
                if verified_bytes > MAX_VERIFIED_TOTAL_BYTES:
                    raise GateError("too-large")
                return
            if len(raw) > MAX_FILE_BYTES or total_bytes + len(raw) > MAX_TOTAL_BYTES:
                raise GateError("too-large")
            total_bytes += len(raw)
            text = raw.decode("utf-8")
            if any(ord(c) < 32 and c not in "\n\r\t" or ord(c) == 127 for c in text):
                raise GateError("binary-or-unsupported-text")
            result["checked_files"] += 1
            classes = credential_classes(text)
            fixture = fixture_files.get(relative)
            if fixture is not None:
                used.add(("fixture", relative))
                if fixture["sha256"] != digest:
                    finding("reviewed-digest-mismatch", relative)
                else:
                    admitted = set(fixture["classes"])
                    if not admitted <= classes:
                        finding("unused-reviewed-exception", relative)
                    classes -= admitted
            for category in sorted(classes):
                finding(category, relative)
            for category in sorted(network_identity_classes(text, approved_domains, approved_ipv4)):
                finding(category, relative)

        def walk(directory_fd, prefix=""):
            nonlocal total_bytes, entries
            before = os.fstat(directory_fd)
            try:
                with os.scandir(directory_fd) as listing:
                    for entry in listing:
                        entries += 1
                        if entries > MAX_TREE_ENTRIES:
                            raise GateError("tree-entry-limit")
                        relative = prefix + entry.name
                        info = entry.stat(follow_symlinks=False)
                        if any(value in relative for value in denylist):
                            finding("denylist-path-match", relative)
                        for category in sorted(credential_classes(relative)):
                            finding(category, relative)
                        # Domain syntax in file extensions is ambiguous; path
                        # identities are covered by the mandatory exact denylist.
                        if any(value not in approved_ipv4 for value in ipv4_forms(relative)):
                            finding("public-ipv4-form", relative)
                        if stat.S_ISLNK(info.st_mode):
                            finding("symlink", relative)
                            continue
                        if entry.name in VCS_COMPONENTS:
                            finding("version-control-metadata", relative)
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            if relative not in expected_dirs:
                                finding("unlisted-directory", relative)
                                continue
                            child = None
                            try:
                                child = _open_component(entry.name, directory_fd, True)
                                walk(child, relative + "/")
                            except (OSError, GateError) as error:
                                finding(str(error) if isinstance(error, GateError) else "unreadable", relative)
                            finally:
                                if child is not None:
                                    os.close(child)
                            continue
                        if relative not in manifest:
                            finding("unlisted-file", relative)
                            continue
                        seen.add(relative)
                        if not stat.S_ISREG(info.st_mode):
                            finding("non-regular-file", relative)
                            continue
                        fd = None
                        try:
                            fd = _open_component(entry.name, directory_fd, False)
                            # Only a reviewed binary or a vendored file may exceed the
                            # text limits, and only after its digest is verified.
                            reviewed = relative in binary_files or vendored_entry(relative) is not None
                            limit = (
                                min(MAX_VERIFIED_FILE_BYTES, MAX_VERIFIED_TOTAL_BYTES - verified_bytes)
                                if reviewed else min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - total_bytes)
                            )
                            raw, identity = _read_bounded(fd, max(limit, 0))
                            if identity in control_identities:
                                raise GateError("control-file-in-tree")
                            scan_file(relative, raw)
                        except UnicodeError:
                            finding("binary-or-unsupported-text", relative)
                        except (OSError, GateError) as error:
                            finding(str(error) if isinstance(error, GateError) else "unreadable", relative)
                        finally:
                            if fd is not None:
                                os.close(fd)
                if _signature(before) != _signature(os.fstat(directory_fd)):
                    finding("filesystem-changed", prefix.rstrip("/") or ".")
            except OSError:
                finding("unreadable-directory", prefix.rstrip("/") or ".")

        walk(root_fd)
        for missing in sorted(manifest - seen):
            finding("missing-manifest-file", missing)
        for root in sorted(vendored):
            if ("vendored", root) not in used:
                finding("unused-reviewed-exception", root)
        for kind, section in (("binary", binary_files), ("fixture", fixture_files)):
            for path in sorted(section):
                if (kind, path) not in used:
                    finding("unused-reviewed-exception", path)
        if not result["findings"] and not omitted:
            result["status"] = "PASS"
            return finish(0)
        return finish(1)
    except GateError as error:
        finding(str(error))
        return finish(2)
    except OSError as error:
        finding("symlink" if error.errno == errno.ELOOP else "unreadable-input")
        return finish(2)
    except Exception:
        # An unexpected failure must not expose paths or parser/source excerpts.
        finding("internal-verification-error")
        return finish(2)
    finally:
        if root_fd is not None:
            os.close(root_fd)


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        print(json.dumps({"status": "FAIL", "findings": [{"class": "invalid-cli"}]}))
        raise SystemExit(2)


def main(argv=None):
    parser = SafeArgumentParser(description=__doc__)
    parser.add_argument("--tree", required=True, help="separately staged candidate directory")
    parser.add_argument("--manifest-file", required=True, help="external JSON file of exact relative paths")
    parser.add_argument("--denylist-file", required=True, help="external private JSON file of forbidden strings")
    parser.add_argument("--approved-domains-file", help="external owner-reviewed JSON array of exact permitted domain names")
    parser.add_argument("--reviewed-exceptions-file", help="external v2 exceptions and mandatory owner/expiry/reason reviews (also for approved domains)")
    args = parser.parse_args(argv)
    result, code = check_tree(args.tree, args.manifest_file, args.denylist_file,
                              args.approved_domains_file, args.reviewed_exceptions_file)
    print(json.dumps(result, ensure_ascii=True, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
