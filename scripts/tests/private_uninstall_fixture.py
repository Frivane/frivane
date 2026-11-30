"""A private copy of the Ubuntu uninstall wrapper and the module it sources.

The wrapper sources lib/aegis-ubuntu-manual-purge.sh only when every path
component is owned by root or by the caller and is not writable by group or
other, as in the trusted release directory. A root test over a checkout that
the CI runner user owns, or a checkout made under umask 0002, is refused by
that check. Tests run the same bytes from a 0700 copy the caller owns.
"""

import atexit
import os
import shutil
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COPIED = (
    ("aegis-ubuntu-uninstall.sh", 0o755),
    ("purge-installed-aegis.sh", 0o755),
    ("lib/aegis-ubuntu-manual-purge.sh", 0o644),
    ("lib/root-state.sh", 0o644),
)
_COPY = []


def private_uninstall():
    """Return the copied wrapper path; one copy per test process."""
    if not _COPY:
        holder = Path(os.path.realpath(tempfile.mkdtemp(prefix="aegis-uninstall-")))
        atexit.register(shutil.rmtree, holder, True)
        scripts = holder / "scripts"
        for directory in (scripts, scripts / "lib"):
            directory.mkdir()
            directory.chmod(0o755)
        for name, mode in COPIED:
            target = scripts / name
            target.write_bytes((ROOT / "scripts" / name).read_bytes())
            target.chmod(mode)
        _COPY.append(scripts / "aegis-ubuntu-uninstall.sh")
    return _COPY[0]
