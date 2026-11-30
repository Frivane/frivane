"""Exact local TOML reader for protected Linux helpers.

Python 3.11+ keeps its standard-library parser.  The system Python 3.9 on
AlmaLinux loads only the pinned, pure-Python Tomli 2.3.1 files beside this
helper.  No site package, PYTHONPATH, network or package-manager lookup is
part of installed admission.
"""

import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import sys


INSTALLED = Path("/usr/local/lib/aegis/helpers/lib")
PACKAGE = "aegis_gateway_tomli"
# PyPI tomli-2.3.1-py3-none-any.whl, SHA-256
# 94004df25851c4e811a5135545a470a823f9e31418ea3eb07c9440aec09c4369.
FILES = {
    "__init__.py": "aacd12e34a097e45c84249dc7586733fcc587f4a5425bd7cd31192de340f5ed7",
    "_parser.py": "dc5162e65002cfd79fe268d8296e12c38f1ed7986f76000e204bc500d51c7edf",
    "_re.py": "9fcf88a3c64ad54f85ea3ce583b3da6dce3484b149b1ac04dae34b287f70ee25",
    "_types.py": "f864c6d9552a929c7032ace654ee05ef26ca75d21b027b801d77e65907138b74",
    "LICENSE": "b80816b0d530b8accb4c2211783790984a6e3b61922c2b5ee92f3372ab2742fe",
    "py.typed": "f0f8f2675695a10a5156fb7bd66bafbaae6a13e8d315990af862c792175e6e67",
}


class TomlSourceRefused(RuntimeError):
    pass


def _checked_dir(path, uid):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or
            info.st_mode & 0o022):
        os.close(fd)
        raise TomlSourceRefused("protected TOML directory custody changed")
    return fd


def _checked_file(dir_fd, name, uid, digest):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != uid or
                before.st_nlink != 1 or before.st_mode & 0o022 or
                before.st_size > 65536):
            raise TomlSourceRefused("protected TOML file custody changed")
        raw = os.read(fd, 65537)
        after = os.fstat(fd)
        if (len(raw) != before.st_size or
                (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) or
                (digest is not None and hashlib.sha256(raw).hexdigest() != digest)):
            raise TomlSourceRefused("protected TOML source hash changed")
    finally:
        os.close(fd)


def load(*, force_backport=False, source_uid=None):
    """Return tomllib semantics; force_backport is only for source parity QA."""
    root = Path(__file__).parent
    installed = root == INSTALLED
    if installed and (not sys.flags.isolated or sys.executable != "/usr/bin/python3"):
        raise TomlSourceRefused("installed TOML interpreter is not isolated /usr/bin/python3")
    if sys.version_info < (3, 9):
        raise TomlSourceRefused("protected TOML interpreter is unsupported")
    uid = (0 if installed else root.stat().st_uid) if source_uid is None else source_uid
    if installed and uid != 0:
        raise TomlSourceRefused("installed TOML source must be root-owned")
    parent = _checked_dir(root, uid)
    try:
        _checked_file(parent, Path(__file__).name, uid, None)
        package = _checked_dir(root / PACKAGE, uid)
        try:
            if set(os.listdir(package)) != set(FILES):
                raise TomlSourceRefused("protected TOML source roster changed")
            for name, digest in FILES.items():
                _checked_file(package, name, uid, digest)
        finally:
            os.close(package)
    finally:
        os.close(parent)
    if sys.version_info >= (3, 11) and not force_backport:
        import tomllib
        return tomllib
    expected = root / PACKAGE / "__init__.py"
    old = sys.modules.get(PACKAGE)
    if old is not None:
        if Path(getattr(old, "__file__", "")) != expected:
            raise TomlSourceRefused("protected TOML module origin changed")
        return old
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(
        PACKAGE, expected, submodule_search_locations=[str(root / PACKAGE)])
    if spec is None or spec.loader is None:
        raise TomlSourceRefused("protected TOML loader unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[PACKAGE] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[PACKAGE]
        raise
    if module.__version__ != "2.3.1" or Path(module.__file__) != expected:
        raise TomlSourceRefused("protected TOML version or origin changed")
    return module
