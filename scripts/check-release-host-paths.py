#!/usr/bin/env python3
"""Refuse a finished release file that names the machine it was built on.

A release file must not carry the home path or the account name of a build
host. Two sources are checked:

  * this host: its home, CARGO_HOME, RUSTUP_HOME, account name and host name
    (plus --home/--user of another host that took part in the build);
  * any host: a cargo registry, cargo git or rustup toolchain path below a home,
    and any /home/NAME/ or /Users/NAME/ path that is not a documentation
    placeholder.

Every file is read through its containers: tar, gzip, xz, bzip2, zstd, zip,
ar (DEB, static libraries), cpio and RPM. Member names, link targets, tar owner
names and the RPM build host are part of the file and are checked too, and so is
everything a container holds outside its members. Text is also read as UTF-16 and
UTF-32. A container that cannot be read, or whose format is not one of these, is a
refusal, not a pass.

  check-release-host-paths.py [--home DIR]... [--user NAME]... FILE-OR-DIR...

Exit status: 0 clean, 1 a host path or name was found, 2 not checked.
"""

from __future__ import annotations

import argparse
import bz2
import io
import itertools
import lzma
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tarfile
import zipfile
import zlib


MAX_DEPTH = 8
MAX_BYTES = 2 * 1024 * 1024 * 1024
MAX_FINDINGS = 40
SHOWN_PER_RULE = 3
# Account names that say nothing about a person and are ordinary words of the
# product, of its documents or of every Linux system. They are still refused
# as a home directory (/home/NAME/...), never as a bare word.
GENERIC_NAMES = frozenset((
    "admin", "administrator", "aegis", "builder", "build", "debian", "daemon", "docker",
    "fedora", "github", "guest", "home", "host", "linux", "localhost", "macos", "nobody",
    "root", "runner", "runneradmin", "server", "service", "system", "test", "tester",
    "ubuntu", "user", "users", "vagrant", "worker"))
# Directory names below /home and /Users that are documentation placeholders or
# system directories, not an account of a build host.
PLACEHOLDER_HOMES = frozenset((
    b"user", b"username", b"your-user", b"youruser", b"you", b"name", b"alice", b"bob",
    b"operator", b"example", b"Shared", b"Guest", b"linuxbrew"))
# The name ends at a separator of paths, text or shell; it may be any other bytes.
# A repeated slash names the same directory, here and in every rule below.
ANY_HOME = re.compile(
    rb"/(?:home|Users)/+([^/\x00-\x20\"'`<>|:;,()\[\]{}$*?\\]{1,64})")
# Classify once, then search for literal six-character prefixes. This gives
# the regex engine a fixed prefix to skip to, even in large binary files.
WIDE_CLASSES = bytes(0 if i == 0 else 1 if 32 <= i <= 126 else 2 for i in range(256))


def wide_pattern(encoding):
    # One printable ASCII byte (class 1) and the encoding's zero padding.
    unit = "\x01".encode(encoding)
    return re.compile(unit * 6 + b"(?:" + unit + b")*")


WIDE_TEXT = tuple((encoding, wide_pattern(encoding))
                  for encoding in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"))
TOOL_STATE = re.compile(
    rb"(?:/(?:home|Users)/+[^/\x00\s\"']{1,64}|/root)"
    rb"/+\.(?:cargo/+(?:registry|git|bin)|rustup/+toolchains)/")
# Containers no release file uses: never mistaken for plain bytes.
FOREIGN_CONTAINERS = (b"7z\xbc\xaf\x27\x1c", b"LZIP", b"\x04\x22\x4d\x18", b"xar!", b"MSCF",
                      b"hsqs", b"sqsh", b"070707", b"\xc7\x71", b"\x71\xc7", b"Rar!\x1a\x07",
                      b"\x5d\x00\x00", b"\x1f\x9d", b"\x1f\xa0", b"!<thin>\n")
RPM_MAGIC = b"\xed\xab\xee\xdb"


class Unreadable(ValueError):
    """The file could not be checked to the end."""


def path_pattern(path, encoding="utf-8"):
    """The bytes of a path in one encoding, with any number of slashes for one."""
    parts = [re.escape(part.encode(encoding, "surrogateescape" if encoding == "utf-8" else "strict"))
             for part in path.split("/") if part]
    slash = b"(?:" + re.escape("/".encode(encoding)) + b")+"
    return slash + slash.join(parts)


class Scanner:
    def __init__(self, homes, users, hosts):
        self.findings = []
        self.files = 0
        # A required literal lets bytes.find discard impossible matches before
        # the regex engine tries variable-width slashes at every byte.
        self.rules = [(b"/", "any-host tool path", TOOL_STATE)]
        for home in sorted(homes):
            component = "/" + max(home.split("/"), key=len)
            self.rules.append((component.encode("utf-8", "surrogateescape"), "build-host home", re.compile(
                path_pattern(home) + rb"(?![A-Za-z0-9._-])")))
            for encoding, _ in WIDE_TEXT:
                self.rules.append((component.encode(encoding), f"build-host home in {encoding}",
                                   re.compile(path_pattern(home, encoding))))
        self.owners = {os.fsencode(name) for name in users}
        for name in sorted(users):
            raw = re.escape(os.fsencode(name))
            self.rules.append((os.fsencode(name), "build-host account", re.compile(
                rb"/(?:home|Users)/+" + raw + rb"(?![A-Za-z0-9._-])")))
            if len(name) >= 4 and name.lower() not in GENERIC_NAMES:
                self.rules.append((os.fsencode(name), "build-host account", re.compile(
                    rb"(?<![A-Za-z0-9])" + raw + rb"(?![A-Za-z0-9])")))
        # The RPM header names the build host. A host name can be an ordinary
        # word, so it is compared with that header only.
        self.hosts = {os.fsencode(name) for name in hosts}

    def report(self, where, rule, data, start):
        if len(self.findings) >= MAX_FINDINGS:
            return
        left = max(0, start - 24)
        context = re.sub(rb"[^\x20-\x7e]", b".", data[left:start + 72]).decode("ascii")
        line = f"{where}: {rule} at byte {start}: {context}"
        if line not in self.findings:
            self.findings.append(line)

    def scan(self, where, data):
        self.scan_bytes(where, data)
        classes = data.translate(WIDE_CLASSES)
        for encoding, pattern in WIDE_TEXT:
            for match in pattern.finditer(classes):
                text = data[match.start():match.end()].decode(encoding)
                self.scan_bytes(f"{where} ({encoding})", text.encode("ascii"))
            # A name outside ASCII: whatever follows the directory of homes.
            for parent in ("/home/", "/Users/"):
                for match in re.finditer(re.escape(parent.encode(encoding)), data):
                    text = data[match.start():match.start() + 4 * 80].decode(encoding, "ignore")
                    self.scan_bytes(f"{where} ({encoding})", text.encode("utf-8", "ignore"))

    def scan_bytes(self, where, data):
        for literal, rule, pattern in self.rules:
            if literal not in data:
                continue
            for match in itertools.islice(pattern.finditer(data), SHOWN_PER_RULE):
                self.report(where, rule, data, match.start())
        named = [match for match in ANY_HOME.finditer(data)
                 if match.group(1) not in PLACEHOLDER_HOMES]
        for match in named[:SHOWN_PER_RULE]:
            self.report(where, "any-host home", data, match.start())
        if data[:4] == RPM_MAGIC:
            start, host = rpm_build_host(where, data)
            if host in self.hosts:
                self.report(where, "RPM build host", data, start)

    def name(self, where, name):
        self.scan(where + " (name)", os.fsencode(name))

    def blob(self, where, data, depth=0):
        if depth > MAX_DEPTH:
            raise Unreadable(f"{where}: containers nested deeper than {MAX_DEPTH}")
        if len(data) > MAX_BYTES:
            raise Unreadable(f"{where}: larger than {MAX_BYTES} bytes")
        self.files += 1
        self.scan(where, data)
        for label, child in contents(self, where, data):
            self.name(where, label)
            self.blob(f"{where}!{label}", child, depth + 1)

    def path(self, path):
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode):
            self.scan(f"{path} (link)", os.fsencode(os.readlink(path)))
        elif stat.S_ISDIR(info.st_mode):
            for entry in sorted(os.listdir(path)):
                # Only names inside the release file count, not where it lies.
                self.name(str(path), entry)
                self.path(os.path.join(path, entry))
        elif stat.S_ISREG(info.st_mode):
            if info.st_size > MAX_BYTES:
                raise Unreadable(f"{path}: larger than {MAX_BYTES} bytes")
            self.blob(str(path), Path(path).read_bytes())
        else:
            raise Unreadable(f"{path}: not a regular file, directory or link")


def bounded_decompress(where, data, decompressor, member=lambda data: None):
    """Read every concatenated member; trailing padding after one ends it."""
    out = bytearray()
    while data:
        engine = decompressor()
        start = data
        try:
            out += engine.decompress(data)
        except (OSError, EOFError, ValueError, lzma.LZMAError, zlib.error) as error:
            if out and not data.strip(b"\x00"):
                break
            raise Unreadable(f"{where}: damaged compressed data: {error}") from None
        if len(out) > MAX_BYTES:
            raise Unreadable(f"{where}: expands past {MAX_BYTES} bytes")
        if not engine.eof:
            raise Unreadable(f"{where}: truncated compressed data")
        member(start)
        data = engine.unused_data
    return bytes(out)


def gzip_members(where, data):
    """The stream, and what the header of each member holds beside it."""
    notes = []

    def header(member):
        flags, at = member[3], 10
        if flags & 4:
            size = struct.unpack("<H", member[10:12])[0]
            notes.append(("extra", member[12:12 + size]))
            # Subfields have their own length; the last one may be padding.
            extra = member[12:12 + size]
            while len(extra) > 4:
                part = struct.unpack("<H", extra[2:4])[0]
                notes.append(("extra field", extra[4:4 + part]))
                extra = extra[4 + part:]
            at = 12 + size
        for flag, label in ((8, "name"), (16, "comment")):
            if flags & flag:
                end = member.index(b"\x00", at)
                notes.append((label, member[at:end]))
                at = end + 1

    stream = bounded_decompress(where, data, lambda: zlib.decompressobj(31), header)
    return [("gunzip", stream), *((label, note) for label, note in notes if note)]


def zstd_frames(where, data):
    """Refuse a skippable frame: the decoder drops it and no release file has one."""
    at = 0
    while at < len(data):
        if data[at:at + 4] != b"\x28\xb5\x2f\xfd" or at + 5 > len(data):
            raise Unreadable(f"{where}: zstd data outside an ordinary frame")
        descriptor = data[at + 4]
        single = descriptor >> 5 & 1
        at += 5 + (1 - single) + (0, 1, 2, 4)[descriptor & 3] + (single, 2, 4, 8)[descriptor >> 6]
        last = False
        while not last:
            block = int.from_bytes(data[at:at + 3], "little")
            last, kind = block & 1, block >> 1 & 3
            at += 3 + (1 if kind == 1 else block >> 3)
            if kind == 3 or at > len(data):
                raise Unreadable(f"{where}: damaged zstd frame")
        at += 4 * (descriptor >> 2 & 1)
    if at != len(data):
        raise Unreadable(f"{where}: damaged zstd frame")
    return run_tool(where, ["zstd", "-dcq"], data)


def run_tool(where, argv, data):
    if shutil.which(argv[0]) is None:
        raise Unreadable(f"{where}: {argv[0]} is needed to read this container")
    result = subprocess.run(argv, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=600, check=False)
    if result.returncode:
        raise Unreadable(f"{where}: {argv[0]} refused the container")
    return result.stdout


def rpm_build_host(where, data):
    """Offset and value of the build host tag in the main header of an RPM."""
    at = 96
    try:
        # The signature header is padded to eight bytes, the main one follows.
        for last in (False, True):
            magic, entries, size = struct.unpack(">4s4xII", data[at:at + 16])
            if magic != b"\x8e\xad\xe8\x01":
                raise Unreadable(f"{where}: damaged RPM header")
            store = at + 16 + 16 * entries
            if not last:
                at = (store + size + 7) & ~7
        for index in range(entries):
            tag, kind, offset, _ = struct.unpack_from(">IIII", data, at + 16 + 16 * index)
            if tag == 1007 and kind == 6:
                start = store + offset
                return start, data[start:data.index(b"\x00", start, store + size)]
    except (struct.error, ValueError):
        pass
    raise Unreadable(f"{where}: RPM header names no build host")


def tar_members(scanner, where, data):
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
        for member in archive:
            for owner in (member.uname, member.gname):
                if owner and owner != "root" and os.fsencode(owner) in scanner.owners:
                    scanner.report(where, "tar owner is the build-host account",
                                   os.fsencode(owner), 0)
            if member.issym() or member.islnk():
                scanner.scan(f"{where}!{member.name} (link)", os.fsencode(member.linkname))
            for key, value in member.pax_headers.items():
                scanner.scan(f"{where}!{member.name} (header)", os.fsencode(f"{key}={value}"))
            handle = archive.extractfile(member) if member.isreg() else None
            yield member.name, handle.read() if handle else b""
        yield from after_end(data, archive.offset)
    except (tarfile.TarError, EOFError) as error:
        raise Unreadable(f"{where}: damaged tar: {error}") from None


def after_end(data, offset):
    """What follows the end mark of an archive is padding, or one more member."""
    rest = data[offset:].lstrip(b"\x00")
    if rest:
        yield "after the end", rest


def ar_members(where, data):
    offset = 8
    while offset < len(data):
        header = data[offset:offset + 60]
        if len(header) < 60 or header[58:60] != b"`\n":
            raise Unreadable(f"{where}: damaged ar archive")
        size = int(header[48:58].decode("ascii").strip() or "-1")
        body = data[offset + 60:offset + 60 + size]
        if size < 0 or len(body) != size:
            raise Unreadable(f"{where}: damaged ar archive")
        yield os.fsdecode(header[:16].rstrip(b" /")), body
        offset += 60 + size + (size & 1)


def cpio_members(where, data):
    offset = 0
    while True:
        header = data[offset:offset + 110]
        if len(header) < 110 or header[:6] not in (b"070701", b"070702"):
            raise Unreadable(f"{where}: damaged cpio archive")
        fields = [int(header[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        size, name_size = fields[6], fields[11]
        name = data[offset + 110:offset + 110 + name_size].rstrip(b"\x00")
        body_at = (offset + 110 + name_size + 3) & ~3
        body = data[body_at:body_at + size]
        if len(body) != size:
            raise Unreadable(f"{where}: damaged cpio archive")
        if name == b"TRAILER!!!":
            yield from after_end(data, body_at + size)
            return
        yield os.fsdecode(name), body
        offset = (body_at + size + 3) & ~3


def zip_members(where, data):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for item in archive.infolist():
                if item.flag_bits & 1:
                    raise Unreadable(f"{where}: encrypted zip member")
                yield item.filename, archive.read(item)
            yield from zip_gaps(where, data, archive)
            yield from zip_notes(data, archive)
    except (zipfile.BadZipFile, NotImplementedError, EOFError, zlib.error) as error:
        raise Unreadable(f"{where}: damaged zip: {error}") from None


def zip_gaps(where, data, archive):
    """Bytes that belong to no listed member and no directory record."""
    position = 0
    for item in sorted(archive.infolist(), key=lambda item: item.header_offset):
        start = item.header_offset
        if data[start:start + 4] != b"PK\x03\x04" or start < position:
            raise Unreadable(f"{where}: zip members overlap or are misplaced")
        if data[position:start].strip(b"\x00"):
            yield "between members", data[position:start]
        name_size, extra_size = struct.unpack("<HH", data[start + 26:start + 30])
        position = start + 30 + name_size + extra_size + item.compress_size
        if item.flag_bits & 8:
            # Data descriptor: optional signature, CRC and two sizes.
            position += 4 if data[position:position + 4] == b"PK\x07\x08" else 0
            wide = data[position + 4:position + 20] == struct.pack(
                "<QQ", item.compress_size, item.file_size)
            position += 20 if wide else 12
    if position < archive.start_dir and data[position:archive.start_dir].strip(b"\x00"):
        yield "between members", data[position:archive.start_dir]


def zip_notes(data, archive):
    """Comments, extra fields and whatever follows the end record."""
    for item in archive.infolist():
        if item.comment:
            yield f"{item.filename} comment", item.comment
        start = item.header_offset
        name_size, extra_size = struct.unpack("<HH", data[start + 26:start + 30])
        local = data[start + 30 + name_size:start + 30 + name_size + extra_size]
        for extra in (item.extra, local):
            while len(extra) > 4:
                size = int.from_bytes(extra[2:4], "little")
                yield f"{item.filename} extra", extra[4:4 + size]
                extra = extra[4 + size:]
    end = data.rfind(b"PK\x05\x06")
    directory_end = archive.start_dir + struct.unpack("<L", data[end + 12:end + 16])[0]
    for label, note in (("comment", archive.comment), ("before the end record", data[directory_end:end]),
                        ("after the end record", data[end + 22 + len(archive.comment):])):
        if note:
            yield label, note


def is_tar(data):
    """A tar header of any dialect: the checksum, not the dialect's magic."""
    if data[257:262] == b"ustar":
        return True
    field = data[148:156].strip(b" \x00")
    if len(data) < 512 or not data[0] or not re.fullmatch(rb"[0-7]{1,7}", field):
        return False
    header = data[:148] + b" " * 8 + data[156:512]
    total = sum(header)
    # Old writers summed signed characters.
    return int(field, 8) in (total, total - 256 * sum(1 for value in header if value > 127))


def contents(scanner, where, data):
    """Members of a container, or nothing for a plain file."""
    if data[:2] == b"\x1f\x8b":
        return gzip_members(where, data)
    if data[:6] == b"\xfd7zXZ\x00":
        return [("unxz", bounded_decompress(where, data, lzma.LZMADecompressor))]
    if re.match(rb"BZh[1-9](?:1AY&SY|\x17\x72\x45\x38\x50\x90)", data):
        return [("bunzip2", bounded_decompress(where, data, bz2.BZ2Decompressor))]
    if data[:4] == b"\x28\xb5\x2f\xfd" or (data[1:4] == b"\x2a\x4d\x18" and data[0] >> 4 == 5):
        return [("unzstd", zstd_frames(where, data))]
    if data[:4] == RPM_MAGIC:
        return [("payload.cpio", run_tool(where, ["rpm2cpio", "-"], data))]
    if data[:8] == b"!<arch>\n":
        return ar_members(where, data)
    if data[:6] in (b"070701", b"070702"):
        return cpio_members(where, data)
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return zip_members(where, data)
    if is_tar(data):
        return tar_members(scanner, where, data)
    if len(data) >= 512 and not any(data[:512]):
        # An empty tar, or plain zeros: either way what follows is read by itself.
        return after_end(data, 0)
    if data.startswith(FOREIGN_CONTAINERS):
        raise Unreadable(f"{where}: a container format no release file uses")
    if zipfile.is_zipfile(io.BytesIO(data)):
        return zip_members(where, data)
    if data[-512:-508] == b"koly":
        raise Unreadable(f"{where}: check the contents of a disk image, not the image")
    return ()


def build_identity(args):
    account = pwd.getpwuid(os.getuid())
    homes = {account.pw_dir, os.path.expanduser("~")} | set(args.home)
    for variable in ("CARGO_HOME", "RUSTUP_HOME"):
        if os.environ.get(variable):
            homes.add(os.environ[variable])
    homes |= {os.path.realpath(home) for home in homes}
    # /root is a path of every Linux system; TOOL_STATE covers a root build.
    homes = {home.rstrip("/") for home in homes}
    homes = {home for home in homes if home.count("/") >= 2}
    users = {account.pw_name} | set(args.user)
    for variable in ("USER", "LOGNAME", "SUDO_USER"):
        if os.environ.get(variable):
            users.add(os.environ[variable])
    users.discard("root")
    host = socket.gethostname()
    return homes, users, {host, host.split(".")[0]} - {""}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--home", action="append", default=[])
    parser.add_argument("--user", action="append", default=[])
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args()
    scanner = Scanner(*build_identity(args))
    try:
        for path in args.paths:
            scanner.name("release file", os.path.basename(os.path.abspath(path)))
            scanner.path(path)
    except (OSError, Unreadable, subprocess.TimeoutExpired) as error:
        print(f"release file not checked for build-host paths: {error}", file=sys.stderr)
        return 2
    if scanner.findings:
        print("release file names the build host:", file=sys.stderr)
        for line in scanner.findings:
            print("  " + line, file=sys.stderr)
        return 1
    print(f"no build-host path or name in {scanner.files} checked files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
