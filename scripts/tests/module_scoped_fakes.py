"""Fakes that only the module under test can see.

``mock.patch.object(module.os, 'close')`` does not patch the module under
test: ``module.os`` is the interpreter-wide ``os`` module, so until the patch
ends every caller in the process gets the fake. A descriptor released there by
unrelated code is recorded as a close made by the code under test, and it is
never really closed.

The usual unrelated caller is the cyclic collector. An exited
``multiprocessing`` child that an earlier test left as garbage keeps two pipe
ends, and ``multiprocessing.util.close_fds`` closes them through ``os.close``
whenever a full collection happens to run. Any other thread is the second one.

``scoped`` rebinds the module's own global name instead. Only code that reads
that name, the module under test, reaches the fake. Everything else keeps the
real function, and a close made by the module is still recorded whatever
descriptor it names.
"""
import contextlib
from unittest import mock


class ScopedModule:
    """Stand-in for an imported module: the listed names are fakes, the rest is real."""

    def __init__(self, real, **fakes):
        self.__dict__.update(fakes, _real=real)

    def __getattr__(self, name):
        return getattr(self._real, name)


def scoped(module, name, **fakes):
    """Patcher that rebinds ``module.<name>`` to a stand-in carrying ``fakes``."""
    return mock.patch.object(module, name, ScopedModule(getattr(module, name), **fakes))


@contextlib.contextmanager
def scoped_mock(module, name, attribute, **options):
    """``mock.patch.object(module.<name>, attribute, **options)`` for that module only."""
    fake = mock.MagicMock(name=attribute, **options)
    with scoped(module, name, **{attribute: fake}):
        yield fake
