"""Keep streamed-source read instrumentation separate from the native CLI."""
import os
from unittest import mock


def bounded_source_reads(path, reads, wrapper):
    original = os.fdopen
    identity = path.stat()

    def opened(fd, *args, **kwargs):
        info = os.fstat(fd)
        stream = original(fd, *args, **kwargs)
        if (info.st_dev, info.st_ino) == (identity.st_dev, identity.st_ino):
            return wrapper(stream, reads)
        return stream

    return mock.patch.object(os, 'fdopen', side_effect=opened)
