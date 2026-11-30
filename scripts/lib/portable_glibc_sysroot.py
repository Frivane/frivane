"""Ubuntu 22.04 glibc sysroot for the portable release DEB.

The noble host libc binds four symbols the binary then requires forever:
``__isoc23_sscanf`` and ``__isoc23_strtol`` (GLIBC_2.38, from the host
headers) and ``pidfd_getpid`` / ``pidfd_spawnp`` (GLIBC_2.39, weak references
in libstd that the link editor resolves when the host libc provides them).
Ubuntu 22.04 is glibc 2.35. Debian 12 and Ubuntu 24.04 can run that baseline;
a 2.38 binary cannot start on either of the older two.

amd64 packages come from archive.ubuntu.com and arm64 packages from
ports.ubuntu.com. ``gpgv`` checks InRelease against the reviewed Ubuntu
archive keyring and the 2018 archive signing key. The signed text selects
Packages.xz, and each .deb must be the locked version, not whatever is
newest that day. Linker scripts are rewritten so ``ld`` does not open the
absolute host paths baked into Ubuntu's ``libc.so``.

Ubuntu's libc6-dev also ships absolute *symlinks* such as
``usr/lib/aarch64-linux-gnu/libm.so -> /lib/aarch64-linux-gnu/libm.so.6``.
The kernel resolves those against the build host's root, not the sysroot: on
the x86_64 host the arm64 target is missing, ``ld`` skips the dangling
``libm.so`` and links the static ``libm.a`` instead (arm64 r1178 imported
``errno@GLIBC_PRIVATE``); for amd64 they reach the host's newer glibc.
Preparation rewrites every absolute link to a relative one inside the
sysroot, and admission refuses any absolute, dangling or escaping link.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess


BASELINE = "2.35"
ARCHIVE = "https://archive.ubuntu.com/ubuntu"
UBUNTU_ARCHIVES = {
    "amd64": "https://archive.ubuntu.com/ubuntu",
    "arm64": "https://ports.ubuntu.com/ubuntu-ports",
}
SUITES = ("jammy", "jammy-updates", "jammy-security")
PACKAGES = ("libc6", "libc6-dev", "linux-libc-dev")
LOCK_NAME = "portable-glibc-2.35.lock.json"
# Ubuntu republishes InRelease without Valid-Until. Date is the freshness
# signal: a missing, future, or month-old signature is not this review.
FRESHNESS = timedelta(days=30)
FUTURE_SKEW = timedelta(days=1)

_ARCH = {
    "amd64": {
        "compiler": "/usr/bin/gcc",
        "cxx": "/usr/bin/g++",
        "multiarch": "x86_64-linux-gnu",
        "interpreter": "/lib64/ld-linux-x86-64.so.2",
        "rust_triple": "x86_64-unknown-linux-gnu",
    },
    "arm64": {
        "compiler": "/usr/bin/aarch64-linux-gnu-gcc",
        "cxx": "/usr/bin/aarch64-linux-gnu-g++",
        "multiarch": "aarch64-linux-gnu",
        "interpreter": "/lib/ld-linux-aarch64.so.1",
        "rust_triple": "aarch64-unknown-linux-gnu",
    },
}


def _arch(arch: str) -> dict:
    try:
        return _ARCH[arch]
    except KeyError as exc:
        raise ValueError(f"unsupported portable arch {arch}") from exc


def compiler_path(arch: str) -> str:
    return _arch(arch)["compiler"]


def cxx_path(arch: str) -> str:
    return _arch(arch)["cxx"]


def multiarch(arch: str) -> str:
    return _arch(arch)["multiarch"]


def dynamic_linker(arch: str) -> str:
    return _arch(arch)["interpreter"]


def rust_triple(arch: str) -> str:
    return _arch(arch)["rust_triple"]


def rewrite_linker_script(text: str) -> str:
    """Drop absolute library paths. Keep the dynamic linker path absolute.

    The match is only ``/lib``, ``/lib64`` and ``/usr/lib``. A slash inside a
    C comment or an include (``bits/struct_sched_param.h``) is not a library
    path and must stay, or the jammy headers stop compiling.
    """
    import re

    def replace(match: re.Match) -> str:
        path = match.group(0)
        base = path.rsplit("/", 1)[-1]
        if base.startswith("ld-linux"):
            return path
        return base

    return re.sub(r"/(?:usr/lib(?:64)?|lib(?:64)?)/[^\s()]+", replace, text)


def _is_linker_script(path: Path, text: str) -> bool:
    if "include" in path.parts:
        return False
    head = text.lstrip()
    return head.startswith(("/* GNU ld script", "OUTPUT_FORMAT(", "GROUP", "INPUT"))


def rewrite_sysroot_scripts(sysroot: Path) -> list[Path]:
    changed = []
    for path in sorted(sysroot.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        data = path.read_bytes()
        if data.startswith(b"\x7fELF") or b"\0" in data[:256]:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not _is_linker_script(path, text):
            continue
        rewritten = rewrite_linker_script(text)
        if rewritten != text:
            path.write_text(rewritten)
            changed.append(path)
    return changed


def relativize_sysroot_symlinks(sysroot: Path) -> list[dict]:
    """Re-root absolute symlinks inside ``sysroot`` as relative links.

    ``/lib/<multiarch>/libm.so.6`` in a sysroot means ``<sysroot>/lib/...``;
    the relative spelling makes the kernel resolve it there. Returns one
    ``{path, was, now}`` row per rewritten link for the manifest.
    """
    root = Path(sysroot)
    changed = []
    for path in sorted(root.rglob("*")):
        if not path.is_symlink():
            continue
        target = os.readlink(path)
        if not target.startswith("/"):
            continue
        relative = os.path.relpath(root / target.lstrip("/"), path.parent)
        path.unlink()
        path.symlink_to(relative)
        changed.append({
            "path": path.relative_to(root).as_posix(),
            "was": target,
            "now": relative,
        })
    return changed


def sysroot_link_defects(sysroot: Path) -> list[str]:
    """Absolute, dangling or sysroot-escaping symlinks, one line each."""
    root = Path(sysroot)
    real_root = os.path.realpath(root)
    defects = []
    for path in sorted(root.rglob("*")):
        if not path.is_symlink():
            continue
        name = path.relative_to(root).as_posix()
        target = os.readlink(path)
        if target.startswith("/"):
            defects.append(f"{name} -> {target} is absolute")
            continue
        resolved = os.path.realpath(path)
        if resolved != real_root and not resolved.startswith(real_root + os.sep):
            defects.append(f"{name} -> {target} leaves the sysroot")
        elif not os.path.exists(resolved):
            defects.append(f"{name} -> {target} is dangling")
    return defects


def require_contained_links(sysroot: Path) -> None:
    """The linker follows links on the build host; each must stay inside."""
    defects = sysroot_link_defects(sysroot)
    if defects:
        shown = "; ".join(defects[:12])
        if len(defects) > 12:
            shown += f"; and {len(defects) - 12} more"
        raise ValueError(
            "sysroot links resolve on the build host instead of inside the "
            f"sysroot ({len(defects)}): {shown}; prepare the sysroot again"
        )


def require_bytes(payload: bytes, *, sha256: str, size: int, label: str) -> None:
    digest = hashlib.sha256(payload).hexdigest()
    if digest != sha256 or len(payload) != size:
        raise ValueError(
            f"{label} sha256/size mismatch: got {digest} {len(payload)} bytes, "
            f"expected {sha256} {size} bytes"
        )


def _release_time(raw: str, suite: str, label: str) -> datetime:
    try:
        parsed = parsedate_to_datetime(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{suite} {label} is unreadable: {raw}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def assert_not_expired(fields: dict, suite: str, now=None) -> None:
    """Require a fresh Date, and honor Valid-Until when the Release has one.

    Ubuntu's update-pocket InRelease files are signed without Valid-Until.
    Only pockets referenced by the lock are fetched and checked; the base
    release's Date may legitimately remain frozen at release time.
    Date is not optional: a snapshot with no Date, a Date in the future, or
    a Date older than 30 days is a different composition from this review.
    """
    raw_date = fields.get("Date", "")
    if not raw_date:
        raise ValueError(f"{suite} InRelease has no Date")
    issued = _release_time(raw_date, suite, "Date")
    current = datetime.now(timezone.utc) if now is None else now
    if issued > current + FUTURE_SKEW:
        raise ValueError(f"{suite} InRelease Date is in the future: {raw_date}")
    if issued < current - FRESHNESS:
        raise ValueError(f"{suite} InRelease Date is older than 30 days: {raw_date}")
    raw = fields.get("Valid-Until", "")
    if not raw:
        return
    expires = _release_time(raw, suite, "Valid-Until")
    if expires <= current:
        raise ValueError(f"{suite} InRelease expired at {raw}")


def assert_release_identity(fields: dict, suite: str) -> None:
    if suite not in SUITES:
        raise ValueError(f"unsupported suite {suite}")
    if fields.get("Origin") != "Ubuntu":
        raise ValueError(f"{suite} Origin is {fields.get('Origin')!r}, expected Ubuntu")
    if fields.get("Suite") != suite:
        raise ValueError(f"{suite} Suite is {fields.get('Suite')!r}")
    if fields.get("Codename") != "jammy":
        raise ValueError(f"{suite} Codename is {fields.get('Codename')!r}, expected jammy")


def index_entry(sha256_field: str, index_path: str) -> tuple[str, int]:
    rows = []
    for line in sha256_field.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[2] == index_path:
            rows.append((parts[0], int(parts[1])))
    if len(rows) != 1:
        raise ValueError(f"no unique {index_path} in InRelease")
    return rows[0]


def choose_versions(records: list[dict], arch: str, compare) -> dict:
    """Pick the newest libc6 and the libc6-dev of that exact version.

    The portable fetch does not call this. ``select_locked_versions`` is the
    admission path; newest-at-download-time is not a reviewed composition.
    """
    chosen: dict[str, dict] = {}
    for record in records:
        if record.get("Architecture") != arch or record.get("Package") not in PACKAGES:
            continue
        name = record["Package"]
        current = chosen.get(name)
        if current is None or compare(record["Version"], current["Version"]):
            chosen[name] = record
    missing = [name for name in PACKAGES if name not in chosen]
    if missing:
        raise ValueError("portable glibc packages are incomplete: " + ", ".join(missing))
    libc = chosen["libc6"]["Version"]
    dev = chosen["libc6-dev"]["Version"]
    if dev != libc:
        raise ValueError(f"libc6-dev {dev} does not match libc6 {libc}")
    return chosen


def parse_stanzas(text: str):
    for block in text.split("\n\n"):
        fields: dict[str, str] = {}
        key = None
        for line in block.splitlines():
            if line[:1] in (" ", "\t") and key:
                fields[key] += "\n" + line
            elif ":" in line:
                key, value = line.split(":", 1)
                fields[key] = value.strip()
        if fields:
            yield fields


def gpgv_verify(inrelease: Path, keyring: Path, signed_out: Path) -> list[str]:
    """Verify with gpgv. Only ``keyring`` is trusted; the user keyring is not."""
    if signed_out.exists():
        signed_out.unlink()
    home = signed_out.parent / ".gpgv-home"
    home.mkdir(mode=0o700, exist_ok=True)
    env = os.environ.copy()
    env["GNUPGHOME"] = str(home)
    result = subprocess.run(
        [
            "gpgv", "--status-fd", "2", "--keyring", str(keyring),
            "--output", str(signed_out), str(inrelease),
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "gpgv failed")
    return [line for line in result.stderr.splitlines() if line.strip()]


def validsig_primaries(lines) -> list[str]:
    """Primary fingerprints from gpgv status. The signing subkey is not enough."""
    found = []
    for line in lines:
        text = line.strip()
        if text.startswith("[GNUPG:] "):
            text = text[len("[GNUPG:] "):]
        if not text.startswith("VALIDSIG "):
            continue
        parts = text.split()
        if len(parts) != 11 or parts[0] != "VALIDSIG":
            raise ValueError("unreadable VALIDSIG")
        primary = parts[10]
        if len(primary) != 40 or any(char not in "0123456789ABCDEF" for char in primary):
            raise ValueError("unreadable VALIDSIG fingerprint")
        found.append(primary)
    return found


def require_reviewed_signer(lines, primary: str) -> list[str]:
    found = validsig_primaries(lines)
    if not found or any(item != primary for item in found):
        raise ValueError("InRelease signer is not the reviewed Ubuntu archive key")
    return found


def load_lock(path=None) -> dict:
    """The committed jammy glibc composition. Shape is checked; hashes live here."""
    lock_path = Path(path) if path is not None else Path(__file__).with_name(LOCK_NAME)
    document = json.loads(lock_path.read_text())
    if document.get("schema") != "aegis_portable_glibc_lock_v1" or document.get("baseline") != BASELINE:
        raise ValueError("unreviewed portable glibc lock")
    keyring = document.get("keyring")
    signer = document.get("signer")
    packages = document.get("packages")
    if (type(keyring) is not dict or type(keyring.get("sha256")) is not str
            or len(keyring["sha256"]) != 64 or type(keyring.get("bytes")) is not int
            or keyring["bytes"] <= 0):
        raise ValueError("unreviewed portable glibc keyring pin")
    if (type(signer) is not dict or type(signer.get("primary")) is not str
            or len(signer["primary"]) != 40):
        raise ValueError("unreviewed portable glibc signer pin")
    if type(packages) is not dict or set(packages) != set(UBUNTU_ARCHIVES):
        raise ValueError("unreviewed portable glibc arch set")
    for arch, archive in UBUNTU_ARCHIVES.items():
        entry = packages[arch]
        if type(entry) is not dict or entry.get("archive") != archive:
            raise ValueError(f"unreviewed portable glibc archive for {arch}")
        rows = entry.get("packages")
        if type(rows) is not dict or set(rows) != set(PACKAGES):
            raise ValueError(f"unreviewed portable glibc package set for {arch}")
        for name, pin in rows.items():
            filename = pin.get("filename") if type(pin) is dict else None
            if (type(pin) is not dict or type(pin.get("version")) is not str
                    or not pin["version"] or type(pin.get("sha256")) is not str
                    or len(pin["sha256"]) != 64 or type(pin.get("bytes")) is not int
                    or pin["bytes"] <= 0 or pin.get("suite") not in SUITES
                    or type(filename) is not str or filename.startswith("/")
                    or ".." in filename.split("/")):
                raise ValueError(f"unreviewed portable glibc pin {arch} {name}")
        if rows["libc6"]["version"] != rows["libc6-dev"]["version"]:
            raise ValueError(f"{arch} libc6-dev pin does not match libc6")
    return document


def require_keyring_bytes(payload: bytes, lock: dict) -> str:
    pin = lock["keyring"]
    digest = hashlib.sha256(payload).hexdigest()
    if digest != pin["sha256"] or len(payload) != pin["bytes"]:
        raise ValueError(
            f"archive keyring is not the reviewed Ubuntu keyring: "
            f"got {digest} {len(payload)} bytes"
        )
    return digest


def select_locked_versions(records: list[dict], arch: str, pinned: dict) -> dict:
    """Each locked deb must be the signed index row. A newer row is not a substitute."""
    chosen: dict[str, dict] = {}
    for name, pin in pinned.items():
        matches = []
        for record in records:
            filename = record.get("Filename")
            try:
                size = int(record.get("Size", -1))
            except (TypeError, ValueError):
                size = -1
            if (record.get("Package") == name and record.get("Architecture") == arch
                    and record.get("Version") == pin["version"]
                    and record.get("SHA256") == pin["sha256"]
                    and size == pin["bytes"] and record.get("_suite") == pin["suite"]
                    and filename == pin["filename"]):
                matches.append(record)
        if len(matches) != 1:
            raise ValueError(
                f"locked {name} {pin['version']} is not the signed {arch} index row"
            )
        chosen[name] = matches[0]
    libc = chosen["libc6"]["Version"]
    dev = chosen["libc6-dev"]["Version"]
    if dev != libc:
        raise ValueError(f"libc6-dev {dev} does not match libc6 {libc}")
    return chosen


def parse_marker(text: str) -> dict:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key in fields:
            raise ValueError(f"duplicate sysroot marker {key}")
        fields[key] = value
    return fields


def sysroot_tree_manifest(sysroot: Path) -> dict:
    """Inventory the rewritten tree without following symlinks.

    Include directories and link targets, not just regular-file bytes: added
    search-path entries or redirected links also change the linker's inputs.
    Build-generated compiler wrappers must live outside this tree.
    """
    root = Path(sysroot)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("sysroot tree root is not a directory")
    entries = {}
    for path in (root, *sorted(root.rglob("*"))):
        metadata = path.lstat()
        info = {"mode": stat.S_IMODE(metadata.st_mode)}
        if stat.S_ISLNK(metadata.st_mode):
            info.update(type="symlink", target=os.readlink(path))
        elif stat.S_ISDIR(metadata.st_mode):
            info.update(type="directory")
        elif stat.S_ISREG(metadata.st_mode):
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            info.update(type="file", bytes=metadata.st_size, sha256=digest.hexdigest())
        else:
            raise ValueError(f"unsupported sysroot tree entry: {path}")
        entries[path.relative_to(root).as_posix()] = info
    return entries


def verify_prepared_sysroot(sysroot: Path, lock_path=None) -> dict:
    """Refuse a directory that only claims baseline=2.35.

    The manifest next to the sysroot must name this lock, and the deb files
    next to it must still hash to that lock. Every entry in the actual tree
    must match the manifest recorded after rewriting the linker scripts.
    Old manifests without that inventory must be regenerated by the fetcher.
    No link may be absolute, dangling or leave the sysroot, and the manifest
    must record the links the fetcher relativized.
    """
    lock = load_lock(lock_path)
    root = Path(sysroot)
    manifest_path = root.parent / "manifest.json"
    if not manifest_path.is_file():
        raise ValueError("sysroot manifest.json is missing")
    try:
        manifest = json.loads(manifest_path.read_text())
    except json.JSONDecodeError as exc:
        raise ValueError("sysroot manifest.json is unreadable") from exc
    marker_path = root / "aegis-portable-glibc.txt"
    if not marker_path.is_file():
        raise ValueError("sysroot marker is missing")
    marker = parse_marker(marker_path.read_text())
    arch = marker.get("arch")
    if marker.get("baseline") != BASELINE or arch not in UBUNTU_ARCHIVES:
        raise ValueError("sysroot marker is not the locked glibc 2.35 profile")
    pinned_arch = lock["packages"][arch]
    pinned = pinned_arch["packages"]
    if (manifest.get("baseline") != BASELINE or manifest.get("arch") != arch
            or manifest.get("archive") != pinned_arch["archive"]):
        raise ValueError("sysroot manifest is not the locked glibc profile")
    keyring = manifest.get("keyring")
    signer = manifest.get("signer")
    if (type(keyring) is not dict or keyring.get("sha256") != lock["keyring"]["sha256"]
            or keyring.get("bytes") != lock["keyring"]["bytes"]):
        raise ValueError("sysroot manifest keyring is not the reviewed Ubuntu keyring")
    if type(signer) is not dict or signer.get("primary") != lock["signer"]["primary"]:
        raise ValueError("sysroot manifest signer is not the reviewed Ubuntu archive key")
    debs = manifest.get("debs")
    if type(debs) is not dict or set(debs) != set(pinned):
        raise ValueError("sysroot manifest package set differs from the lock")
    deb_dir = root.parent / "debs"
    for name, pin in pinned.items():
        info = debs[name]
        if (type(info) is not dict or info.get("version") != pin["version"]
                or info.get("sha256") != pin["sha256"] or info.get("bytes") != pin["bytes"]
                or info.get("suite") != pin["suite"]):
            raise ValueError(f"sysroot manifest {name} is not the locked deb")
        if marker.get(name) != pin["version"]:
            raise ValueError(f"sysroot marker {name} is not the locked version")
        blob = deb_dir / Path(pin["filename"]).name
        if not blob.is_file():
            raise ValueError(f"locked deb missing: {blob.name}")
        require_bytes(blob.read_bytes(), sha256=pin["sha256"], size=pin["bytes"], label=name)
    tree = manifest.get("tree")
    if type(tree) is not dict or not tree:
        raise ValueError("sysroot tree manifest is missing; prepare the sysroot again")
    if sysroot_tree_manifest(root) != tree:
        raise ValueError("sysroot tree differs from the prepared manifest")
    require_contained_links(root)
    relinked = manifest.get("relativized_symlinks")
    if type(relinked) is not list:
        raise ValueError(
            "sysroot manifest predates symlink relativization; prepare the sysroot again")
    for row in relinked:
        entry = tree.get(row.get("path")) if type(row) is dict else None
        if (type(entry) is not dict or entry.get("type") != "symlink"
                or type(row.get("was")) is not str or not row["was"].startswith("/")
                or row.get("now") != entry.get("target")):
            raise ValueError(f"sysroot manifest relativized link is not in the tree: {row!r}")
    return lock


def dpkg_newer(left: str, right: str) -> bool:
    result = subprocess.run(
        ["dpkg", "--compare-versions", left, "gt", right],
        capture_output=True,
        text=True,
    )
    if result.returncode not in (0, 1):
        detail = result.stderr.strip() or "dpkg --compare-versions failed"
        raise RuntimeError(detail)
    return result.returncode == 0
