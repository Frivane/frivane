"""Import gate for the dynamically linked Linux release ELFs.

The arm64 r1178 DEBs were linked against a jammy sysroot whose
``usr/lib/aarch64-linux-gnu/libm.so`` was the absolute Ubuntu symlink
``/lib/aarch64-linux-gnu/libm.so.6``. On the x86_64 build host that path does
not exist, so ``ld`` skipped the dangling ``libm.so`` and silently linked the
static ``libm.a`` of glibc 2.35 instead: ``pow``/``log``/``log1p``/``expm1``
were copied into the binary, and the copy reached ``errno`` through
``errno@GLIBC_PRIVATE`` (``R_AARCH64_TLS_TPREL64``). The ELF still started on
Ubuntu 22.04/24.04, so a GLIBC ceiling check alone accepted it.

This gate refuses, for one ELF at a time:

* any ``GLIBC_PRIVATE`` version the ELF needs (no ABI promise across glibc
  builds, and the marker of glibc-internal code linked statically);
* a libm function imported, bound to ``libm.so.6`` or defined by the ELF while
  ``libm.so.6`` is not ``DT_NEEDED``;
* a caller-required ``DT_NEEDED`` entry that is absent. The reviewed release
  binaries take ``pow``/``log``/``log1p``/``expm1`` from ``libm.so.6`` (x86_64
  r1178 shows the imports); a stripped binary that copied libm statically
  leaves no other trace, so the release callers require ``libm.so.6``;
* an ``e_machine`` that is not the caller's architecture, and an optional
  GLIBC version ceiling.

Only section headers, ``.dynamic``, ``.dynsym``/``.symtab`` and the GNU
version sections are read. The ELF is never executed.
"""

from __future__ import annotations

import hashlib
import re
import struct


SHT_SYMTAB = 2
SHT_DYNAMIC = 6
SHT_NOBITS = 8
SHT_DYNSYM = 11
SHT_GNU_VERNEED = 0x6FFFFFFE
SHT_GNU_VERSYM = 0x6FFFFFFF
DT_NULL = 0
DT_NEEDED = 1
SHN_UNDEF = 0
STT_FUNC = 2
STT_GNU_IFUNC = 10
LIBM = "libm.so.6"
PRIVATE = "GLIBC_PRIVATE"

MACHINES = {
    "amd64": 62,
    "x86_64": 62,
    "arm64": 183,
    "aarch64": 183,
    "armhf": 40,
    "armv7l": 40,
}
MACHINE_NAMES = {62: "x86_64", 183: "aarch64", 40: "arm"}

# Functions glibc exports only from libm.so.6. frexp/ldexp/modf/scalbn,
# copysign and the classification helpers are also libc.so.6 exports and are
# deliberately absent: importing them from libc is not a libm link.
_LIBM_STEMS = (
    "acos", "acosh", "asin", "asinh", "atan", "atan2", "atanh", "cbrt", "ceil",
    "cos", "cosh", "erf", "erfc", "exp", "exp10", "exp2", "expm1", "fdim",
    "floor", "fma", "fmax", "fmin", "fmod", "gamma", "hypot", "ilogb", "j0",
    "j1", "jn", "lgamma", "lgamma_r", "llrint", "llround", "log", "log10",
    "log1p", "log2", "logb", "lrint", "lround", "nearbyint", "nextafter",
    "nexttoward", "pow", "pow10", "remainder", "remquo", "rint", "round",
    "roundeven", "scalb", "sin", "sincos", "sinh", "sqrt", "tan", "tanh",
    "tgamma", "trunc", "y0", "y1", "yn",
)
LIBM_FUNCTIONS = frozenset(
    stem + suffix for stem in _LIBM_STEMS for suffix in ("", "f", "l")
)

_MAX_SECTIONS = 4096
_MAX_ENTRIES = 1 << 20
_VERSION = re.compile(r"GLIBC_([0-9]+(?:\.[0-9]+)+)")


class ElfRefused(ValueError):
    pass


def _version_key(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


class _Elf:
    def __init__(self, data: bytes):
        if len(data) < 52 or data[:4] != b"\x7fELF":
            raise ElfRefused("not an ELF file")
        if data[5] != 1:
            raise ElfRefused("ELF is not little-endian")
        if data[4] == 2:
            self.is64 = True
        elif data[4] == 1:
            self.is64 = False
        else:
            raise ElfRefused("ELF class is unknown")
        self.data = data

    def unpack(self, fmt: str, offset: int):
        size = struct.calcsize(fmt)
        if offset < 0 or offset + size > len(self.data):
            raise ElfRefused("ELF is truncated")
        return struct.unpack_from(fmt, self.data, offset)

    def blob(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise ElfRefused("ELF section is truncated")
        return self.data[offset:offset + size]


def _cstring(table: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(table):
        raise ElfRefused("ELF string offset is out of range")
    end = table.find(b"\0", offset)
    if end < 0:
        raise ElfRefused("ELF string is unterminated")
    return table[offset:end].decode("utf-8", "replace")


def _sections(elf: _Elf) -> tuple[int, list[dict]]:
    if elf.is64:
        machine, = elf.unpack("<H", 18)
        shoff, = elf.unpack("<Q", 40)
        shentsize, shnum = elf.unpack("<HH", 58)
        minimum = 64
    else:
        machine, = elf.unpack("<H", 18)
        shoff, = elf.unpack("<I", 32)
        shentsize, shnum = elf.unpack("<HH", 46)
        minimum = 40
    if shnum == 0 or shnum > _MAX_SECTIONS or shentsize < minimum:
        raise ElfRefused("ELF section headers are missing or implausible")
    if shoff + shnum * shentsize > len(elf.data):
        raise ElfRefused("ELF section headers are truncated")
    sections = []
    for index in range(shnum):
        base = shoff + index * shentsize
        if elf.is64:
            _, kind, _, _, offset, size, link, info, _, entsize = elf.unpack(
                "<IIQQQQIIQQ", base)
        else:
            _, kind, _, _, offset, size, link, info, _, entsize = elf.unpack(
                "<IIIIIIIIII", base)
        sections.append({
            "type": kind, "offset": offset, "size": size, "link": link,
            "info": info, "entsize": entsize,
        })
    return machine, sections


def _section_bytes(elf: _Elf, sections: list[dict], index: int) -> bytes:
    if index <= 0 or index >= len(sections):
        raise ElfRefused("ELF section link is out of range")
    section = sections[index]
    if section["type"] == SHT_NOBITS:
        return b""
    return elf.blob(section["offset"], section["size"])


def _symbols(elf: _Elf, sections: list[dict], section: dict) -> list[dict]:
    names = _section_bytes(elf, sections, section["link"])
    data = elf.blob(section["offset"], section["size"])
    width = 24 if elf.is64 else 16
    if len(data) % width or len(data) // width > _MAX_ENTRIES:
        raise ElfRefused("ELF symbol table size is implausible")
    rows = []
    for offset in range(0, len(data), width):
        if elf.is64:
            name, info, _, shndx, _, _ = struct.unpack_from("<IBBHQQ", data, offset)
        else:
            name, _, _, info, _, shndx = struct.unpack_from("<IIIBBH", data, offset)
        rows.append({
            "name": _cstring(names, name) if name else "",
            "type": info & 0xF,
            "bind": info >> 4,
            "defined": shndx != SHN_UNDEF,
        })
    return rows


def _verneed(elf: _Elf, sections: list[dict], section: dict) -> dict[int, tuple[str, str]]:
    names = _section_bytes(elf, sections, section["link"])
    data = elf.blob(section["offset"], section["size"])
    versions: dict[int, tuple[str, str]] = {}
    offset = 0
    seen = set()
    while True:
        if offset in seen or len(seen) > 256 or offset + 16 > len(data):
            raise ElfRefused("ELF verneed chain is malformed")
        seen.add(offset)
        _, count, file_name, aux, following = struct.unpack_from("<HHIII", data, offset)
        library = _cstring(names, file_name)
        cursor = offset + aux
        for _ in range(count):
            if cursor + 16 > len(data) or cursor < 0:
                raise ElfRefused("ELF vernaux is truncated")
            _, _, other, name, step = struct.unpack_from("<IHHII", data, cursor)
            versions[other & 0x7FFF] = (library, _cstring(names, name))
            if step == 0:
                break
            cursor += step
        if following == 0:
            return versions
        offset += following


def inspect(data: bytes) -> dict:
    """Return DT_NEEDED, versioned imports and defined functions of one ELF."""
    elf = _Elf(data)
    machine, sections = _sections(elf)
    needed: list[str] = []
    dynamic_seen = False
    dynsym = symtab = versym = verneed = None
    for section in sections:
        kind = section["type"]
        if kind == SHT_DYNAMIC:
            if dynamic_seen:
                raise ElfRefused("ELF has more than one dynamic section")
            dynamic_seen = True
            names = _section_bytes(elf, sections, section["link"])
            entries = elf.blob(section["offset"], section["size"])
            width = 16 if elf.is64 else 8
            fmt = "<qQ" if elf.is64 else "<iI"
            for offset in range(0, len(entries) - width + 1, width):
                tag, value = struct.unpack_from(fmt, entries, offset)
                if tag == DT_NULL:
                    break
                if tag == DT_NEEDED:
                    needed.append(_cstring(names, value))
        elif kind == SHT_DYNSYM:
            dynsym = section
        elif kind == SHT_SYMTAB:
            symtab = section
        elif kind == SHT_GNU_VERSYM:
            versym = section
        elif kind == SHT_GNU_VERNEED:
            verneed = section
    if dynsym is None or not dynamic_seen:
        raise ElfRefused("ELF is not dynamically linked (no .dynamic/.dynsym)")
    versions = _verneed(elf, sections, verneed) if verneed is not None else {}
    dynamic = _symbols(elf, sections, dynsym)
    indexes: list[int] = []
    if versym is not None:
        raw = elf.blob(versym["offset"], versym["size"])
        if len(raw) != 2 * len(dynamic):
            raise ElfRefused("ELF versym does not match .dynsym")
        indexes = [value & 0x7FFF for value, in struct.iter_unpack("<H", raw)]
    imports = []
    for position, symbol in enumerate(dynamic):
        if symbol["defined"] or not symbol["name"]:
            continue
        library, version = versions.get(indexes[position], (None, None)) if indexes else (None, None)
        imports.append({
            "name": symbol["name"], "version": version, "library": library,
            "type": symbol["type"],
        })
    defined = set()
    for table in (dynamic, _symbols(elf, sections, symtab) if symtab is not None else []):
        for symbol in table:
            if symbol["defined"] and symbol["type"] in (STT_FUNC, STT_GNU_IFUNC):
                defined.add(symbol["name"])
    glibc = sorted(
        {match.group(1) for _, name in versions.values()
         for match in [_VERSION.fullmatch(name)] if match},
        key=_version_key,
    )
    return {
        "machine": machine,
        "machine_name": MACHINE_NAMES.get(machine, str(machine)),
        "needed": needed,
        "imports": imports,
        "verneed": sorted(set(versions.values())),
        "defined_functions": sorted(defined),
        "has_symtab": symtab is not None,
        "max_glibc": glibc[-1] if glibc else None,
    }


def problems(info: dict, *, arch: str | None = None, require_needed=(),
             max_glibc: str | None = None) -> list[str]:
    """Every reason this ELF is refused; an empty list admits it."""
    found = []
    if arch is not None:
        if arch not in MACHINES:
            raise ElfRefused(f"unknown architecture {arch}")
        if info["machine"] != MACHINES[arch]:
            found.append(
                f"e_machine is {info['machine_name']}, expected {arch}")
    private = sorted({
        f"{row['name']}@{PRIVATE}" for row in info["imports"] if row["version"] == PRIVATE
    })
    private_needs = sorted({library for library, name in info["verneed"] if name == PRIVATE})
    if private or private_needs:
        detail = ", ".join(private) or "no symbol"
        found.append(
            f"imports {PRIVATE} ({detail}; verneed {', '.join(private_needs) or '-'})")
    has_libm = LIBM in info["needed"]
    if not has_libm:
        bound = sorted({
            f"{row['name']}@{row['version']}" for row in info["imports"]
            if row["library"] == LIBM
        })
        named = sorted({
            row["name"] for row in info["imports"] if row["name"] in LIBM_FUNCTIONS
        })
        static = sorted(set(info["defined_functions"]) & LIBM_FUNCTIONS)
        if any(library == LIBM for library, _ in info["verneed"]):
            found.append(f"needs a {LIBM} version but {LIBM} is not DT_NEEDED")
        if bound or named:
            found.append(
                f"imports libm functions without DT_NEEDED {LIBM}: "
                + ", ".join(sorted(set(bound) | set(named))))
        if static:
            found.append(
                f"defines libm functions without DT_NEEDED {LIBM} (static libm): "
                + ", ".join(static))
    for library in require_needed:
        if library not in info["needed"]:
            found.append(
                f"DT_NEEDED {library} is missing (needed: {', '.join(info['needed'])})")
    if max_glibc is not None:
        if not re.fullmatch(r"[0-9]+(\.[0-9]+)+", max_glibc):
            raise ElfRefused(f"invalid GLIBC ceiling {max_glibc}")
        worst = info["max_glibc"]
        if worst is not None and _version_key(worst) > _version_key(max_glibc):
            found.append(f"needs GLIBC_{worst}, ceiling is GLIBC_{max_glibc}")
    return found


def summary(label: str, data: bytes, info: dict) -> str:
    private = sorted({row["name"] for row in info["imports"] if row["version"] == PRIVATE})
    libm = sorted({
        f"{row['name']}@{row['version']}" for row in info["imports"] if row["library"] == LIBM
    })
    return (
        f"ELF {label} sha256={hashlib.sha256(data).hexdigest()} "
        f"machine={info['machine_name']} needed={','.join(info['needed'])} "
        f"max_glibc={info['max_glibc'] or '-'} glibc_private={','.join(private) or '-'} "
        f"libm_imports={','.join(libm) or '-'}"
    )
