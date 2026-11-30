#!/usr/bin/env python3
"""Reject private fleet values and personal home paths; never print input data.

The optional external denylist is UTF-8, one exact value per non-comment line
(or a JSON string array). An explicitly supplied unreadable/empty list refuses.
Without it only general home-path patterns are checked, with an explicit log.
Git history is deliberately outside this gate's scope.
"""
import argparse
import base64
import binascii
import gzip
import importlib.util
from functools import lru_cache
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import zlib
import zipfile
from urllib.parse import unquote_to_bytes

_spec = importlib.util.spec_from_file_location('f84_nested_content', Path(__file__).with_name('f84_nested_content.py'))
_nested = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_nested)


HOME = re.compile(rb"(?<![A-Za-z0-9_])/(?:Users|home)/[^/\s\x00\"'`<>\\;:()\[\]}*?${}=|&]+")
ALLOWLIST = Path(__file__).with_name('fleet-home-fixtures.json')
MAX_GZIP_BYTES = 64 * 1024 * 1024
MAX_ZIP_MEMBERS = 64
MAX_ZIP_BYTES = 64 * 1024 * 1024
MAX_BASE64_BYTES = 64 * 1024 * 1024
MAX_NESTED_BYTES = 64 * 1024 * 1024
MAX_NESTED_OBJECTS = 65536
MAX_DEPTH = 3
MAX_TRACKED_BYTES = 64 * 1024 * 1024
MAX_TRACKED_TOTAL_BYTES = 1024 * 1024 * 1024
PCAP_MAGICS = {b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4',
               b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d', b'\x0a\x0d\x0d\x0a'}


# Octet separators seen in source, logs and defanged notes: '.', '\.', '\\.',
# '[.]', '[\.]', '(.)', '{.}', '[dot]', '(dot)', ' dot ', and the escaped dot
# code points \x2e, \u002e, \056 (percent forms are decoded as text views).
SEPARATOR = (rb'(?:\\{0,4}\.|\[\\{0,2}\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\sdot\s|'
             rb'\\{1,4}(?:x2e|u002e|056))')


# Generic candidate shapes; each candidate is decoded and compared with the
# listed addresses, so one pass serves every value (fast on large trees).
DOTTED = re.compile(rb'(?<![0-9])(?=([0-9]{1,4}(?:' + SEPARATOR + rb'[0-9]{1,4}){3})(?![0-9]))',
                    re.I)
TUPLE = re.compile(rb'(?<![0-9])(?=([0-9]{1,4}(?:\s*[,;]\s*[0-9]{1,4}){3})(?![0-9]))')
DECIMAL = re.compile(rb'(?<![0-9])[0-9]{7,10}(?![0-9])')
HEXADECIMAL = re.compile(rb'(?<![0-9a-z])(?:0x)?0{0,8}([0-9a-f]{8})(?![0-9a-f])', re.I)
ESCAPED = re.compile(rb'(?:\\{1,4}x[0-9a-f]{2}){4,}', re.I)

# R6: octets also joined by '_', '-', '/', spaces, commas/semicolons or any
# mix of these and the reviewed dot separators (`ip-203-0-113-5`,
# `origin_203_0_113_5`, `203/0/113/5`). A run of digit groups is split into
# windows of four. A window inside a longer run counts only where it is set
# off from its neighbours: the neighbouring separator differs in kind from
# every separator inside the window, or the neighbouring group cannot be an
# octet (a port such as `_8443`, a year). Thus `1_2_3_4_5` (a version) has no
# window, `a_b_c_d_8443` and `x, a_b_c_d` have one. Exact listed values only.
EXTENDED_SEPARATOR = (rb'(?:' + SEPARATOR + rb'|[_/-]|[ \t]*[,;][ \t]*|[ \t]{1,4})')
EXTENDED_RUN = re.compile(rb'(?<![0-9])[0-9]{1,5}(?:' + EXTENDED_SEPARATOR +
                          rb'[0-9]{1,5}){3,}(?![0-9])', re.I)
EXTENDED_SPLIT = re.compile(rb'(' + EXTENDED_SEPARATOR + rb')', re.I)


def separator_kind(separator):
    stripped = separator.strip(b' \t')
    if not stripped:
        return b' '
    if stripped in (b',', b';'):
        return stripped
    if stripped in (b'_', b'-', b'/'):
        return stripped
    return b'.'


def extended_windows(run):
    """Four-group windows of one digit run that are set off from their neighbours."""
    parts = EXTENDED_SPLIT.split(run)
    groups, kinds = parts[0::2], [separator_kind(p) for p in parts[1::2]]
    if any(not g.isdigit() for g in groups):
        return
    for start in range(len(groups) - 3):
        inside = set(kinds[start:start + 3])
        left = (start == 0 or kinds[start - 1] not in inside or
                int(groups[start - 1]) > 255 or len(groups[start - 1]) > 4)
        end = start + 3
        right = (end == len(groups) - 1 or kinds[end] not in inside or
                 int(groups[end + 1]) > 255 or len(groups[end + 1]) > 4)
        window = groups[start:end + 1]
        if left and right and all(len(g) <= 4 and int(g) <= 255 for g in window):
            yield bytes(int(g) for g in window)


@lru_cache(maxsize=16)
def address_forms(values):
    """Network-order IPv4 octets of listed addresses, and other packed values."""
    ipv4, packed = set(), []
    for value in values:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        packed.append(address.packed)
        if address.version == 4:
            ipv4.add(address.packed)
            packed.append(address.packed[::-1])
    return frozenset(ipv4), tuple(packed)


def octets(candidate, separator):
    parts = [int(p) for p in re.split(separator, candidate)]
    if len(parts) == 4 and all(0 <= p <= 255 for p in parts):
        return bytes(parts)
    return None


def literal_ipv4(text, ipv4):
    """Every textual encoding of a listed IPv4 address in one text view.

    Dotted (any reviewed separator, zero-padded octets), octets joined by
    '_', '-', '/', spaces or a mix (R6), octet tuples/lists, u32 decimal and hexadecimal in network or little-endian order, and
    escaped bytes. Literal encodings of known values only, never execution.
    """
    if not ipv4:
        return False
    flipped = {item[::-1] for item in ipv4}
    for match in DOTTED.finditer(text):
        if octets(match.group(1), SEPARATOR) in ipv4:
            return True
    for match in TUPLE.finditer(text):
        if octets(match.group(1), rb'\s*[,;]\s*') in ipv4:
            return True
    for match in EXTENDED_RUN.finditer(text):
        if any(window in ipv4 for window in extended_windows(match.group())):
            return True
    for match in DECIMAL.finditer(text):
        number = int(match.group())
        if number < 2 ** 32 and number.to_bytes(4, 'big') in ipv4 | flipped:
            return True
    for match in HEXADECIMAL.finditer(text):
        if bytes.fromhex(match.group(1).decode()) in ipv4 | flipped:
            return True
    for match in ESCAPED.finditer(text):
        decoded = bytes(int(h, 16) for h in re.findall(rb'x([0-9a-fA-F]{2})', match.group()))
        if any(item in decoded for item in ipv4 | flipped):
            return True
    return False


# Per-character escapes of printable ASCII: JSON/Python \u00XX, \U000000XX,
# \xXX and HTML numeric references. A view decodes them so an address or path
# written one escaped character at a time is the same value (R4).
CHARACTER_ESCAPE = re.compile(
    rb'\\{1,4}(?:u00|U000000|x)([2-7][0-9a-fA-F])|&#(?:x([2-7][0-9a-fA-F])|(3[2-9]|[4-9][0-9]|1[01][0-9]|12[0-6]));')


def unescape_characters(raw):
    def replace(match):
        if match.group(3):
            return bytes([int(match.group(3))])
        return bytes([int(match.group(1) or match.group(2), 16)])
    return CHARACTER_ESCAPE.sub(replace, raw)


UNICODE_SPACES = '\u0085\u00a0\u1680' + ''.join(map(chr, range(0x2000, 0x200b))) + '\u2028\u2029\u202f\u205f\u3000'
UNICODE_MARKS = {ord(c): '.' for c in '\u2024\u3002\uff0e\uff61\u00b7\u22c5\u2219'}
UNICODE_MARKS.update({ord(c): '/' for c in '\u2044\u2215\uff0f\u29f8'})
UNICODE_ESCAPES = {n: chr(n) for n in (*UNICODE_MARKS, *map(ord, UNICODE_SPACES))}
UNICODE_SPACE_MAP = {ord(c): ' ' for c in UNICODE_SPACES}
UNICODE_HOME = re.compile(r'(?<!\w)/(Users|home)[' + UNICODE_SPACES + r']+')


def separator_views(raw):
    """Finite UTF8 separator folds, without evaluating source or merging words."""
    if raw.isascii() and b'\\u' not in raw and b'\\U' not in raw:
        return ()
    text = raw.decode('utf-8', 'surrogateescape')
    def escape(match):
        return UNICODE_ESCAPES.get(int(match.group(1) or match.group(2), 16), match.group())
    text = re.sub(r'\\{1,4}(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8}))', escape, text)
    text = text.translate(UNICODE_MARKS)
    # A Unicode space can replace the separator after an absolute home root.
    # Ordinary ASCII prose and relative lists are not promoted into paths.
    home = UNICODE_HOME.sub(r'/\1/', text)
    return tuple(value.translate(UNICODE_SPACE_MAP).encode('utf-8', 'surrogateescape')
                 for value in dict.fromkeys((text, home)))


def home_matches(raw):
    for match in HOME.finditer(raw):
        prefix = raw[max(0, match.start() - 4):match.start()].decode('utf-8', 'ignore')
        if not prefix or not (prefix[-1].isalnum() or prefix[-1] == '_'):
            yield match


def text_views(raw, issues=None):
    """NUL-interleaved text, JSON-escaped slashes, per-character escapes and
    bounded percent encoding, in either nesting order."""
    result = [raw]
    if b'\0' in raw:
        result.append(raw.replace(b'\0', b''))

    def add(view):
        if view not in result:
            result.append(view)

    def unescaped(view):
        if b'\\/' in view:
            add(re.sub(rb'\\+/', b'/', view))
        if b'\\' in view or b'&#' in view:
            decoded = unescape_characters(view)
            if decoded != view:
                add(decoded)
                if b'\\/' in decoded:
                    add(re.sub(rb'\\+/', b'/', decoded))

    for original in tuple(result):
        unescaped(original)
    for original in tuple(result):
        current = original
        for _ in range(4):
            if b'%' not in current:
                break
            decoded = unquote_to_bytes(current)
            if decoded == current:
                break
            add(decoded)
            unescaped(decoded)
            current = decoded
        if issues is not None and re.search(rb'%[0-9a-fA-F]{2}', current) and unquote_to_bytes(current) != current:
            issues.add('text-unreadable-or-oversized')
    for original in tuple(result):
        for view in separator_views(original):
            add(view)
    return result


# Base64 and base64url (R5). Also inspect a whitespace-compacted encoding view:
# wrapping/spacing is not a boundary that can hide a known value/container.
# A token of either alphabet with at least BASE64_MIN characters is decoded only when valid and
# canonical and is not hexadecimal or single-case (digests, identifiers).
# Decoded bytes are inspected again with every form, including gzip/zip and
# nested base64, to a bounded depth. Exact listed values are additionally
# matched as base64 substrings at each byte alignment, so a value inside a
# longer or misaligned encoding is found too.
BASE64_MIN = 8
BASE64_TOKEN = re.compile(rb'[A-Za-z0-9+/_-]{8,}={0,2}'
                          rb'(?:(?:\r?\n|(?:\\r)?\\n)[ \t]*[A-Za-z0-9+/_-]{4,}={0,2})*')
BASE64_BREAKS = re.compile(rb'\\r|\\n|[\r\n \t]')
URLSAFE = bytes.maketrans(b'-_', b'+/')


@lru_cache(maxsize=4096)
def encoded_container_prefix(body):
    prefix = body.translate(URLSAFE).split(b'=', 1)[0][:16]
    if len(prefix) % 4 == 1:
        prefix = prefix[:-1]
    try:
        raw = base64.b64decode(prefix + b'=' * (-len(prefix) % 4), validate=True)
    except (ValueError, binascii.Error):
        return False
    return _nested.recognised(raw)


def base64_decoded(text, maximum=None):
    """Every valid, canonical base64/base64url token of one text view."""
    maximum = MAX_BASE64_BYTES if maximum is None else min(maximum, MAX_BASE64_BYTES)
    result, used, seen_tokens = [], 0, set()
    for match in BASE64_TOKEN.finditer(text):
        token = BASE64_BREAKS.sub(b'', match.group())
        body = token.rstrip(b'=')
        if body in seen_tokens:
            continue
        seen_tokens.add(body)
        if (len(body) < BASE64_MIN or b'=' in body or
                re.fullmatch(rb'[0-9A-Fa-f]+', body) or
                not re.search(rb'[A-Z]', body) or not re.search(rb'[a-z]', body)):
            continue
        standard, urlsafe = re.search(rb'[+/]', body), re.search(rb'[-_]', body)
        if standard and urlsafe or len(body) % 4 == 1:
            if encoded_container_prefix(body[:16]):
                raise ValueError
            continue
        padded = body.translate(URLSAFE) + b'=' * (-len(body) % 4)
        if used + len(body) * 3 // 4 > maximum:
            raise ValueError
        try:
            raw = base64.b64decode(padded, validate=True)
        except (ValueError, binascii.Error):
            if encoded_container_prefix(body[:16]):
                raise ValueError
            continue
        if base64.b64encode(raw) == padded:
            result.append(raw)
            used += len(raw)
        elif _nested.recognised(raw):
            raise ValueError
    return result


@lru_cache(maxsize=16)
def base64_needles(values):
    """Base64/base64url substrings that only an exact listed value produces."""
    needles = set()
    for value in values:
        raw = value.encode('utf-8')
        for offset in range(3):
            encoded = base64.b64encode(b'\0' * offset + raw)
            start = (offset * 8 + 5) // 6
            end = (offset + len(raw)) * 8 // 6
            needle = encoded[start:end]
            if len(needle) >= 8:
                needles.add(needle)
                needles.add(needle.translate(bytes.maketrans(b'+/', b'-_')))
    return frozenset(needles)


def encoding_views(texts):
    """Encoding-only views; do not erase whitespace from ordinary path checks."""
    result = list(texts)
    for text in texts:
        compact = BASE64_BREAKS.sub(b'', text)
        if compact != text and compact not in result:
            result.append(compact)
    return result


@lru_cache(maxsize=16)
def listed_encoding_needles(values):
    """Known bytes only: unframed hex/base32 is ambiguous, not a new decoder."""
    needles = set()
    # Packed IPv4 already has a boundary-sensitive hex classifier; do not
    # turn it into an arbitrary digest-prefix match (existing neighbour tests).
    for raw in [v.encode('utf-8') for v in values]:
        encoded = raw.hex().encode('ascii')
        if len(encoded) >= 8:
            needles.add(encoded)
        for offset in range(5):
            encoded = base64.b32encode(b'\0' * offset + raw)
            needle = encoded[(offset * 8 + 4) // 5:(offset + len(raw)) * 8 // 5]
            if len(needle) >= 8:
                needles.add(needle.lower())
    return frozenset(needles)


def listed_encoding_match(texts, values):
    needles = listed_encoding_needles(values)
    if not needles:
        return False
    return any(any(needle in lowered for needle in needles) for lowered in (text.lower() for text in texts))


def encoded_decoded(text, maximum, budget=None):
    """Explicit whole-object hex:/base32: frames, otherwise the base64 policy."""
    frame = text.strip()
    tag = next((tag for tag in (b'hex:', b'base32:') if frame.startswith(tag)), None)
    if tag is None:
        decoded = base64_decoded(text, maximum)
        return decoded + _nested.hex_objects(text, maximum - sum(map(len, decoded)), budget)
    body = BASE64_BREAKS.sub(b'', frame[len(tag):])
    limit = min(maximum, MAX_BASE64_BYTES)
    if not body:
        raise ValueError
    if tag == b'hex:':
        if len(body) % 2 or len(body) // 2 > limit or not re.fullmatch(rb'[0-9a-fA-F]+', body):
            raise ValueError
        return [bytes.fromhex(body.decode('ascii'))]
    content = body.rstrip(b'=').upper()
    if len(content) * 5 // 8 > limit:
        raise ValueError
    decoded = base64.b32decode(content + b'=' * (-len(content) % 8))
    canonical = base64.b32encode(decoded)
    if body.upper() not in (canonical, canonical.rstrip(b'=')):
        raise ValueError
    return [decoded]


@lru_cache(maxsize=16)
def packed_base64(values):
    """Exact full-token encodings of listed packed IPs, including six symbols.

    Do not reinterpret every short source word or random binary substring as
    an encoded container merely because its decoded prefix has two magic bytes.
    """
    _ipv4, packed = address_forms(values)
    alternatives = set()
    for item in packed:
        encoded = base64.b64encode(item).rstrip(b'=')
        alternatives.add(re.escape(encoded))
        alternatives.add(re.escape(encoded.translate(bytes.maketrans(b'+/', b'-_'))))
    if not alternatives:
        return None
    return re.compile(rb'(?<![A-Za-z0-9+/_-])(?:' + b'|'.join(sorted(alternatives)) + rb')(?![A-Za-z0-9+/_-])')


def is_binary(raw):
    if re.search(rb'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', raw[:8192]):
        return True
    try:
        raw.decode('utf-8')
    except UnicodeError:
        return True
    return False


def mapped_ipv4(raw):
    """Recognize dotted and hexadecimal IPv4-mapped IPv6 without DNS."""
    result = set()
    if b'ffff' not in raw.lower():
        return result
    for match in re.finditer(rb'[0-9A-Fa-f:.]{2,64}', raw):
        token = match.group()
        if b':' not in token or b'ffff' not in token.lower():
            continue
        try:
            address = ipaddress.IPv6Address(token.decode('ascii')).ipv4_mapped
        except ValueError:
            continue
        if address is not None:
            result.add(address.packed)
    return result


def load_denylist(path):
    raw = Path(path).read_bytes()
    if len(raw) > 1024 * 1024:
        raise ValueError
    text = raw.decode('utf-8')
    values = (json.loads(text) if text.lstrip().startswith('[') else
              [line.strip() for line in text.splitlines()
               if line.strip() and not line.lstrip().startswith('#')])
    if (not isinstance(values, list) or not values or len(values) > 1000 or
            any(not isinstance(v, str) or not v or '\0' in v for v in values)):
        raise ValueError
    return values


def classes(raw, values=(), allowed=(), _depth=0, _budget=None):
    found = set()
    _budget = [MAX_NESTED_BYTES, MAX_NESTED_OBJECTS, {}] if _budget is None else _budget
    if _budget[1] <= 0:
        return {'nested-unreadable-or-oversized'}
    _budget[1] -= 1
    # Inspect binary files too, including UTF-16 source/evidence strings.
    for encoding in ('utf-8', 'utf-16-le', 'utf-16-be'):
        if any(v.encode(encoding) in raw for v in values):
            found.add('private-fleet-value')
    texts = text_views(raw, found)
    ipv4, packed = address_forms(tuple(values))
    for text in texts:
        if any(value.encode() in text for value in values):
            found.add('private-fleet-value')
        if literal_ipv4(text, ipv4) or (ipv4 & mapped_ipv4(text)):
            found.add('private-address-literal')
        # Packed octets are meaningful only outside text (pcap, binaries).
        if packed and is_binary(text) and any(item in text for item in packed):
            found.add('private-pcap-address' if raw[:4] in PCAP_MAGICS else
                      'private-binary-address')
    admitted = {v.encode('utf-8') for v in allowed}
    if any(m.group() not in admitted for text in texts for m in home_matches(text)):
        found.add('personal-home-path')
    encoded_texts = encoding_views(texts)
    needles = base64_needles(tuple(values))
    if needles and any(n in text for text in encoded_texts for n in needles):
        found.add('private-fleet-value')
    if listed_encoding_match(encoded_texts, tuple(values)):
        found.add('private-fleet-value')
    packed_pattern = packed_base64(tuple(values))
    if packed_pattern and any(packed_pattern.search(text) for text in encoded_texts):
        found.add('private-fleet-value')
    decoded, seen, size = [], set(), 0
    try:
        for text in encoded_texts:
            for item in encoded_decoded(text, min(MAX_BASE64_BYTES - size, _budget[0] - size), _budget):
                if item not in seen:
                    seen.add(item)
                    decoded.append(item)
                    size += len(item)
    except (ValueError, binascii.Error):
        found.add('base64-unreadable-or-oversized')
    if decoded:
        if _depth >= MAX_DEPTH or size > MAX_BASE64_BYTES:
            found.add('base64-unreadable-or-oversized')
        else:
            for item in decoded:
                if len(item) > _budget[0] or _budget[1] <= 0:
                    found.add('nested-unreadable-or-oversized')
                    break
                _budget[0] -= len(item)
                found |= classes(item, values, allowed, _depth + 1, _budget)
    children, issues = _nested.children(raw, _depth, min(MAX_GZIP_BYTES, MAX_ZIP_BYTES, _budget[0]), MAX_ZIP_MEMBERS, MAX_DEPTH)
    found |= issues
    for body in children:
        if len(body) > _budget[0] or _budget[1] <= 0:
            found.add('nested-unreadable-or-oversized')
            break
        _budget[0] -= len(body)
        found |= classes(body, values, allowed, _depth + 1, _budget)
    return found


def _tracked_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _tracked_snapshot(root_fd, name, maximum):
    """Read one tracked object, never follow an in-tree parent or leaf link."""
    parts = name.split('/')
    if (not name or len(parts) > 64 or len(name) > 4096 or '\\' in name
            or any(p in ('', '.', '..', '.git', '.hg', '.svn') for p in parts)):
        raise ValueError
    held, file_fd = [root_fd], None
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        for part in parts[:-1]:
            held.append(os.open(part, flags | os.O_DIRECTORY, dir_fd=held[-1]))
        before = os.stat(parts[-1], dir_fd=held[-1], follow_symlinks=False)
        if not 0 <= before.st_size <= maximum:
            raise ValueError
        if stat.S_ISLNK(before.st_mode):
            # Git tracks symlink text, not the object it designates.
            raw = os.fsencode(os.readlink(parts[-1], dir_fd=held[-1]))
        elif stat.S_ISREG(before.st_mode):
            file_fd = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=held[-1])
            opened = os.fstat(file_fd)
            if _tracked_identity(before) != _tracked_identity(opened):
                raise ValueError
            chunks, size = [], 0
            while True:
                chunk = os.read(file_fd, min(65536, maximum + 1 - size))
                if not chunk:
                    break
                size += len(chunk)
                if size > maximum:
                    raise ValueError
                chunks.append(chunk)
            raw = b''.join(chunks)
            if len(raw) != before.st_size or _tracked_identity(before) != _tracked_identity(os.fstat(file_fd)):
                raise ValueError
        else:
            raise ValueError
        named = os.stat(parts[-1], dir_fd=held[-1], follow_symlinks=False)
        if len(raw) > maximum or _tracked_identity(before) != _tracked_identity(named):
            raise ValueError
        for index in range(1, len(held)):
            named = os.stat(parts[index - 1], dir_fd=held[index - 1], follow_symlinks=False)
            opened = os.fstat(held[index])
            if (named.st_dev, named.st_ino) != (opened.st_dev, opened.st_ino):
                raise ValueError
        return raw
    finally:
        if file_fd is not None:
            os.close(file_fd)
        for fd in reversed(held[1:]):
            os.close(fd)


def scan(root, names, values=(), allowlist=None):
    findings = []
    allowlist = {} if allowlist is None else allowlist
    # --root is the trusted caller-selected Git anchor (like git -C); resolve
    # it once, then scan only through held descriptors beneath that anchor.
    root_fd = os.open(Path(root).resolve(strict=True), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        used = 0
        for index, name in enumerate(names, 1):
            found = classes(name.encode('utf-8'), values)
            try:
                raw = _tracked_snapshot(root_fd, name, min(MAX_TRACKED_BYTES, MAX_TRACKED_TOTAL_BYTES - used))
                used += len(raw)
                found |= classes(raw, values, allowlist.get(name, {}).get('forms', ()))
            except (OSError, ValueError):
                found.add('tracked-file-unreadable')
            findings.extend({'file_index': index, 'class': kind} for kind in sorted(found))
    finally:
        os.close(root_fd)
    return findings


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError


def main(argv=None):
    try:
        parser = SafeParser(description=__doc__)
        parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[2])
        parser.add_argument('--denylist-file', default=os.environ.get('AEGIS_FLEET_DENYLIST_FILE') or None)
        parser.add_argument('--minimum-denylist-values', type=int, default=0)
        args = parser.parse_args(argv)
        values = load_denylist(args.denylist_file) if args.denylist_file is not None else []
        if (not 0 <= args.minimum_denylist_values <= 1000 or
                len(set(values)) < args.minimum_denylist_values):
            raise ValueError
        print('fleet-scrub: private denylist enabled' if values else
              'fleet-scrub: no private denylist supplied; ONLY general home-path patterns checked')
        allowlist = json.loads(ALLOWLIST.read_text(encoding='utf-8'))
        result = subprocess.run(['git', 'ls-files', '-z'], cwd=args.root,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
        names = [p.decode('utf-8') for p in result.stdout.split(b'\0') if p]
        findings = scan(args.root, names, values, allowlist)
        print(json.dumps({'gate': 'fleet-scrub', 'tracked_files': len(names), 'findings': findings}))
        return int(bool(findings))
    except (OSError, ValueError, TypeError, AttributeError, UnicodeError, subprocess.SubprocessError):
        print('{"gate":"fleet-scrub","error":"invalid-or-unreadable-input"}')
        return 2


if __name__ == '__main__':
    sys.exit(main())
