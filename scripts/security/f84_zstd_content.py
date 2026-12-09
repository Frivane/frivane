"""Build-only bounded zstd reader using the system libzstd, without extraction."""
import ctypes
import ctypes.util
from functools import lru_cache


@lru_cache(maxsize=1)
def library():
    name = ctypes.util.find_library('zstd')
    if not name:
        raise ValueError('zstd decoder unavailable')
    codec = ctypes.CDLL(name)
    for symbol, arguments, result in (
        ('ZSTD_findFrameCompressedSize', [ctypes.c_void_p, ctypes.c_size_t], ctypes.c_size_t),
        ('ZSTD_getFrameContentSize', [ctypes.c_void_p, ctypes.c_size_t], ctypes.c_ulonglong),
        ('ZSTD_decompress', [ctypes.c_void_p, ctypes.c_size_t,
                             ctypes.c_void_p, ctypes.c_size_t], ctypes.c_size_t),
        ('ZSTD_isError', [ctypes.c_size_t], ctypes.c_uint),
    ):
        function = getattr(codec, symbol)
        function.argtypes, function.restype = arguments, result
    return codec


def frames(raw, maximum, members):
    """Return every frame body, including skippable payloads, within one budget.

    The single-pass decoder uses our bounded destination as its window; unlike
    streaming decoding it does not allocate the advertised window size. Frame
    sizes, output sizes and checksums are still validated by libzstd. Unknown
    output sizes receive only the remaining allowance, never an unbounded read.
    """
    codec = library()
    result, used = [], 0
    while raw:
        if len(result) >= members:
            raise ValueError
        size = codec.ZSTD_findFrameCompressedSize(raw, len(raw))
        if codec.ZSTD_isError(size) or not 0 < size <= len(raw):
            raise ValueError
        frame, raw = raw[:size], raw[size:]
        magic = int.from_bytes(frame[:4], 'little')
        if 0x184d2a50 <= magic <= 0x184d2a5f:
            body = frame[8:]
        elif magic == 0xfd2fb528:
            declared = codec.ZSTD_getFrameContentSize(frame, len(frame))
            if declared == 2**64 - 2:
                raise ValueError
            capacity = maximum - used if declared == 2**64 - 1 else declared
            if not 0 <= capacity <= maximum - used:
                raise ValueError
            destination = ctypes.create_string_buffer(capacity)
            written = codec.ZSTD_decompress(destination, capacity, frame, len(frame))
            if codec.ZSTD_isError(written) or written > capacity:
                raise ValueError
            body = destination.raw[:written]
        else:
            raise ValueError
        used += len(body)
        if used > maximum:
            raise ValueError
        result.append(body)
    return result
