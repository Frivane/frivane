"""Exercise the guard's embedded inactive-UFW admission without host changes."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]


class InactiveUfwTest(unittest.TestCase):
    def test_execstart_lib_alias_must_be_the_reviewed_init_inode(self):
        source = (ROOT / "scripts/aegis-device-egress-guard.sh").read_text()
        program = source.split("<<'PY_INACTIVE_UFW'\n", 1)[1].split("\nPY_INACTIVE_UFW", 1)[0]
        for exec_path in ("/lib/ufw/ufw-init", "/usr/lib/ufw/ufw-init"):
            for alias in ("same", "different", "missing"):
                with self.subTest(exec_path=exec_path, alias=alias), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp).resolve()
                    ns = {"__name__": "fixture"}
                    exec(compile(program, "inactive-ufw", "exec"), ns)
                    unit = "usr/lib/systemd/system/ufw.service"
                    init = "usr/lib/ufw/ufw-init"
                    files = {
                        unit: f"[Service]\nExecStart={exec_path} start quiet\n".encode(),
                        init: b"reviewed init\n", "etc/ufw/ufw.conf": b"ENABLED=no\n",
                    }
                    for name, data in files.items():
                        path = root / name
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(data)
                        path.chmod(0o600)
                    # The unit alias is valid even when the init alias is not.
                    unit_alias = root / "lib/systemd/system/ufw.service"
                    unit_alias.parent.mkdir(parents=True)
                    unit_alias.symlink_to(root / unit)
                    init_alias = root / "lib/ufw/ufw-init"
                    init_alias.parent.mkdir(parents=True)
                    if alias == "same":
                        init_alias.symlink_to(root / init)
                    elif alias == "different":
                        init_alias.write_bytes(files[init])  # Same bytes, different inode.
                    ns.update(ROOT=root, OWNER_UID=os.getuid(), DIGESTS={
                        name: hashlib.sha256(files[name]).hexdigest() for name in (unit, init)
                    })

                    def run(*args):
                        if args[0] == "systemctl":
                            return "FragmentPath=/lib/systemd/system/ufw.service\nDropInPaths=\nNeedDaemonReload=no"
                        return json.dumps({"nftables": []}) if args[0] == "nft" else ""

                    ns["run"] = run
                    with mock.patch("shutil.which", return_value="/fixture/tool"), contextlib.redirect_stdout(io.StringIO()):
                        if exec_path.startswith("/lib/") and alias != "same":
                            with self.assertRaises((ValueError, OSError)):
                                ns["main"]()
                        else:
                            ns["main"]()
