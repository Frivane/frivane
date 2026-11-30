#!/usr/bin/env python3
"""AlmaLinux may keep firewalld. The guard must not stop it."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD = (ROOT / "aegis-device-egress-guard.sh").read_text()


def main():
    start = GUARD.index("local firewalld_conflict=1")
    window = GUARD[start:start + 900]
    if "host firewalld-remains" not in window:
        raise SystemExit("firewalld exception is not the helper decision")
    if "firewalld.service" not in window.split("for unit in", 1)[1].split("\n", 1)[0]:
        raise SystemExit("firewalld left the conflict list")
    for unit in ("nftables.service", "ufw.service"):
        if unit not in window:
            raise SystemExit(f"{unit} is no longer a conflicting owner")
    if '[[ "$firewalld_conflict" == 0 && "$unit" == firewalld.service ]] && continue' not in window:
        raise SystemExit("the skip is not limited to firewalld.service")
    for banned in ("stop firewalld", "disable firewalld", "mask firewalld"):
        if banned in GUARD:
            raise SystemExit(f"guard contains {banned}")
    print("PASS: alma firewalld remains")


if __name__ == "__main__":
    main()
