"""Build-only bounded container readers. Never extract paths or print data."""
import bz2
import importlib.util
import io
from pathlib import Path
import re
import struct
import zipfile
import zlib

_spec = importlib.util.spec_from_file_location('f84_zstd_content', Path(__file__).with_name('f84_zstd_content.py'))
_zstd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_zstd)

OPAQUE = 'unsupported-nested-container'
INCOMPLETE = 'nested-unreadable-or-oversized'
HEX_OBJECT = re.compile(rb'(?<![A-Za-z0-9_])(?:0[xX])?([0-9a-fA-F]{8,})(?![A-Za-z0-9_])')


def zlib_frame(raw, budget):
    """Weak CMF/FLG is not magic: require a complete parsed stream/CRC.

    Probe output and even failed-probe allocation are charged to the shared
    allowance. Never turn a digest-prefix collision into a guessed container.
    """
    decoder, pending = zlib.decompressobj(), raw
    while pending:
        quota = min(65536, budget[0])
        if quota <= 0:
            raise ValueError
        budget[0] -= quota
        try:
            output = decoder.decompress(pending, quota)
        except zlib.error:
            return False
        budget[0] += quota - len(output)
        if decoder.eof:
            return True  # A trailing tail is rejected by the ordinary reader.
        pending = decoder.unconsumed_tail
    return False


def hex_objects(text, maximum, budget=None):
    budget = [maximum, 65536, {}] if budget is None else budget
    cache = budget[2] if len(budget) > 2 else {}
    result, seen, used = [], set(), 0
    for match in HEX_OBJECT.finditer(text):
        body = match.group(1)
        if len(body) % 2:
            continue
        prefix = bytes.fromhex(body[:32].decode('ascii'))
        weak = (len(prefix) >= 2 and prefix[0] & 15 == 8 and prefix[0] >> 4 <= 7 and
                int.from_bytes(prefix[:2], 'big') % 31 == 0)
        strong = recognised(prefix) and not weak
        if prefix.startswith(b'\x1f\x8b') and not prefix.startswith(b'\x1f\x8b\x08'):
            strong = False
        if not weak and not strong:
            continue
        if len(body) // 2 > min(maximum - used, budget[0]):
            raise ValueError
        raw = bytes.fromhex(body.decode('ascii'))
        if raw in seen:
            continue
        seen.add(raw)
        if weak:
            if raw not in cache:
                if len(cache) >= 65536:
                    raise ValueError
                cache[raw] = zlib_frame(raw, budget)
            if not cache[raw]:
                continue
        result.append(raw)
        used += len(raw)
    return result


def kind(raw):
    if raw.startswith(b'\x1f\x8b'):
        return 'gzip'
    if raw.startswith(b'BZh'):
        return 'bz2'
    if len(raw) >= 2 and raw[0] & 15 == 8 and raw[0] >> 4 <= 7 and int.from_bytes(raw[:2], 'big') % 31 == 0:
        # A two-byte CMF/FLG checksum is not a unique signature in ordinary
        # source text. E.g. some uppercase identifiers start with such bytes.
        # A wholly printable candidate is zlib only if the full stream proves it.
        if all(byte in (9, 10, 13) or 32 <= byte <= 126 for byte in raw):
            try:
                probe = zlib.decompressobj()
                body = probe.decompress(raw, 64 * 1024**2 + 1)
                if len(body) <= 64 * 1024**2 and not probe.eof:
                    return None
            except zlib.error:
                return None
        else:
            try:
                # CMF/FLG has only a weak16-bit checksum and collides with
                # opaque crypto vectors. Require a parseable DEFLATE prefix;
                # no-output truncated prefixes remain recognised/refused later.
                zlib.decompressobj().decompress(raw, 1)
            except zlib.error:
                return None
        return 'zlib'
    if raw.startswith(b'\x28\xb5\x2f\xfd'):
        return 'zstd'
    if raw.startswith((b'\xfd7zXZ\0', b'7z\xbc\xaf\x27\x1c', b'Rar!\x1a\x07', b'!<arch>\n')):
        return 'opaque'
    if len(raw) >= 4 and 0x184d2a50 <= int.from_bytes(raw[:4], 'little') <= 0x184d2a5f:
        return 'zstd'
    if raw.startswith(b'\x5d\0\0\x80\0') or raw[257:263] in (b'ustar\0', b'ustar '):
        return 'opaque'
    if raw.startswith((b'PK\x03\x04', b'PK\x01\x02', b'PK\x05\x06', b'PK\x07\x08')):
        return 'zip'
    if len(raw) >= 22 and b'PK\x05\x06' in raw[-65557:] and zipfile.is_zipfile(io.BytesIO(raw)):
        return 'zip'
    return None


def recognised(raw):
    try:
        return kind(raw) is not None
    except Exception:
        return True  # children() will surface the probe failure as incomplete.


def inflate(raw, codec, maximum, members):
    result, used, count = [], 0, 0
    while raw:
        count += 1
        if count > members or kind(raw) != codec:
            raise ValueError
        metadata = gzip_metadata(raw) if codec == 'gzip' else []
        used += sum(map(len, metadata))
        if used > maximum:
            raise ValueError
        decoder = bz2.BZ2Decompressor() if codec == 'bz2' else zlib.decompressobj(31 if codec == 'gzip' else 15)
        body = decoder.decompress(raw, maximum - used + 1)
        used += len(body)
        if used > maximum or not decoder.eof or getattr(decoder, 'unconsumed_tail', b''):
            raise ValueError
        result.extend(metadata)
        result.append(body)
        raw = decoder.unused_data
        if codec == 'zlib' and raw:
            raise ValueError  # No unframed/concatenated zlib tail contract.
    return result


def gzip_metadata(raw):
    """RFC1952 header objects, including each bounded FEXTRA subfield body."""
    if len(raw) < 10 or raw[2] != 8 or raw[3] & 0xe0:
        raise ValueError
    flags, at, result = raw[3], 10, []
    if flags & 4:
        if at + 2 > len(raw):
            raise ValueError
        size = int.from_bytes(raw[at:at + 2], 'little')
        at += 2
        if at + size > len(raw):
            raise ValueError
        extra = raw[at:at + size]
        result.append(extra)
        result.extend(extras(extra))
        at += size
    for bit in (8, 16):  # FNAME and FCOMMENT are independent NUL-delimited objects.
        if flags & bit:
            end = raw.find(b'\0', at)
            if end < 0:
                raise ValueError
            result.append(raw[at:end])
            at = end + 1
    if flags & 2 and at + 2 > len(raw):
        raise ValueError
    # gzip inflater below checks header CRC, DEFLATE stream, body CRC and ISIZE.
    return result


def extras(raw):
    result = []
    while raw:
        if len(raw) < 4 or len(result) >= 64:
            raise ValueError
        size = int.from_bytes(raw[2:4], 'little')
        if len(raw) < size + 4:
            raise ValueError
        result.append(raw[4:size + 4])
        raw = raw[size + 4:]
    return result


def local_span(raw, item):
    start = item.header_offset
    if raw[start:start + 4] != b'PK\x03\x04' or start + 30 > len(raw) or item.flag_bits & ~0x80e:
        raise ValueError
    if struct.unpack_from('<HH', raw, start + 6) != (item.flag_bits, item.compress_type):
        raise ValueError
    name, extra = struct.unpack_from('<HH', raw, start + 26)
    body_start = start + 30 + name + extra
    body_end = body_start + item.compress_size
    if body_end > len(raw):
        raise ValueError
    expected = (item.CRC, item.compress_size, item.file_size)
    if max(expected) >= 0xffffffff:
        raise ValueError  # ZIP64 is not part of this bounded classic-ZIP reader.
    if item.flag_bits & 8:
        end = body_end + (4 if raw[body_end:body_end + 4] == b'PK\x07\x08' else 0)
        if end + 12 > len(raw) or struct.unpack_from('<III', raw, end) != expected:
            raise ValueError
        end += 12
    else:
        if struct.unpack_from('<III', raw, start + 14) != expected:
            raise ValueError
        end = body_end
    return name, body_start, body_end, end


def central_metadata(raw, start, end, count):
    result = []
    for _ in range(count):
        if raw[start:start + 4] != b'PK\x01\x02' or start + 46 > end:
            raise ValueError
        name, extra, comment = struct.unpack_from('<HHH', raw, start + 28)
        cursor = start + 46
        if cursor + name + extra + comment > end:
            raise ValueError
        result.append(raw[cursor:cursor + name])
        result.extend(extras(raw[cursor + name:cursor + name + extra]))
        result.append(raw[cursor + name + extra:cursor + name + extra + comment])
        start = cursor + name + extra + comment
    if start != end:
        raise ValueError
    return result


def exact_zip_stream(raw, body, method, maximum):
    if method == zipfile.ZIP_STORED:
        if raw != body:
            raise ValueError
        return
    decoder = bz2.BZ2Decompressor() if method == zipfile.ZIP_BZIP2 else zlib.decompressobj(-15)
    decoded = decoder.decompress(raw, maximum + 1)
    if decoded != body or not decoder.eof or decoder.unused_data or getattr(decoder, 'unconsumed_tail', b''):
        raise ValueError


def unzip(raw, maximum, members):
    result, used = [], 0
    end = raw.rfind(b'PK\x05\x06', max(0, len(raw) - 65557))
    if end < 0 or end + 22 > len(raw) or end + 22 + int.from_bytes(raw[end + 20:end + 22], 'little') != len(raw):
        raise ValueError
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        items = archive.infolist()
        disk, cd_disk, count_disk, count, size, offset = struct.unpack_from('<HHHHII', raw, end + 4)
        if (disk or cd_disk or count_disk != len(items) or count != len(items) or
                size != end - archive.start_dir or offset != archive.start_dir):
            raise ValueError
        if len(items) > members or (items and min(item.header_offset for item in items) != 0):
            raise ValueError  # SFX/prefix bytes are not a supported ZIP member.
        result.append(archive.comment)
        result.extend(central_metadata(raw, archive.start_dir, end, len(items)))
        cursor = 0
        for item in sorted(items, key=lambda row: row.header_offset):
            if item.flag_bits & 1 or item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2):
                raise ValueError
            start = item.header_offset
            if start != cursor:
                raise ValueError
            name_size, local_end, body_end, cursor = local_span(raw, item)
            result.extend([item.filename.encode('utf-8'), item.comment, raw[start + 30:start + 30 + name_size]])
            result.extend(extras(item.extra))
            result.extend(extras(raw[start + 30 + name_size:local_end]))
            if item.file_size > maximum - used:
                raise ValueError
            with archive.open(item) as stream:
                body = stream.read(maximum - used + 1)
            exact_zip_stream(raw[local_end:body_end], body, item.compress_type, maximum - used)
            used += len(body)
            if used > maximum:
                raise ValueError
            result.append(body)
        if cursor != archive.start_dir:
            raise ValueError
    if sum(map(len, result)) > maximum:
        raise ValueError
    return result


def children(raw, depth, maximum, members, max_depth):
    codec = None
    try:
        codec = kind(raw)
        if codec is None:
            return [], set()
        if codec == 'opaque':
            return [], {OPAQUE}
        if depth >= max_depth:
            raise ValueError
        if codec == 'zstd':
            body = _zstd.frames(raw, maximum, members)
        else:
            body = unzip(raw, maximum, members) if codec == 'zip' else inflate(raw, codec, maximum, members)
        return body, set()
    except Exception:
        category = codec + '-unreadable-or-oversized' if codec in ('gzip', 'zip') else INCOMPLETE
        return [], {category}
