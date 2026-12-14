#!/usr/bin/env python3
"""Non-interactive AEGIS own-server installer.

Runs on the VPS over the SSH session that uploaded it. SSH passwords and keys
never appear here: the client already authenticated, and this process is root
or was started through sudo. It prints JSON only. Public progress goes to
stderr. The client retains the invitation; this process only registers its hash.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


# Non-interactive root often has a PATH without sbin. nft and apt-get live there.
os.environ["PATH"] = "/usr/local/sbin:/usr/sbin:/sbin:" + os.environ.get(
    "PATH", "/usr/local/bin:/usr/bin:/bin"
)

ROOT = Path("/var/lib/aegis-own")
ETC = Path("/etc/aegis-own")
OPT = Path("/opt/aegis-own")
BIN = OPT / "bin" / "aegis-server"
JOURNAL = ROOT / "journal.json"
STATE = ROOT / "state.json"
# Group can read the registry. Other can traverse but not list: state.json is
# mode 0644 and the facts probe runs as the SSH admin, who is not in the relay
# group. 0750 makes that stat fail, and Python <= 3.12 re-raises EACCES from
# Path.is_file(), so reuse, update and remove die before sudo runs.
ROOT_MODE = 0o751
BUNDLE = ETC / "bundle"
TABLE = "aegis_own"
EGRESS_TABLE = "aegis_own_egress"
FIREWALL_UNIT = "aegis-own-firewall.service"
DISTRO_FIREWALL_UNITS = (
    "nftables.service",
    "netfilter-persistent.service",
    "ufw.service",
)
UFW_USER_FILES = (Path("/etc/ufw/user.rules"), Path("/etc/ufw/user6.rules"))
UFW_CONF = Path("/etc/ufw/ufw.conf")
SYSTEMD_DIR = Path("/etc/systemd/system")
OS_RELEASE = Path("/etc/os-release")
UFW_STATUS_TIMEOUT = 20
UFW_RELOAD_TIMEOUT = 75
# dpkg-query for the ufw package checksums during admission.
UFW_PACKAGE_TIMEOUT = 10
# Whole lines. The begin text is not a prefix of the end text, so a search
# cannot mistake one marker for the other.
UFW_BEGIN = "# AEGIS-OWN-BEGIN"
UFW_END = "# AEGIS-OWN-END"
# hexlify(b"aegis-own"). Jammy's ufw decodes a tuple comment with unhexlify
# and crashes on the plain word. A reload also deletes the marker lines and
# rewrites the iptables rule, and this comment is what it keeps.
UFW_TUPLE_COMMENT = "61656769732d6f776e"
RELAY_USER = "aegis-own-relay"
AUTH_USER = "aegis-own-auth"
SHARE_GROUP = "aegis-own"
AUTH_GROUP = "aegis-own-auth"
UNIT_NAMES = (
    "aegis-own-relay.service",
    "aegis-own-authority.service",
    "aegis-own-registry-refresh.service",
    "aegis-own-registry-refresh.timer",
)
# Owned by Rust lifecycle after commit, never disabled by Python rollback.
RUST_LIFECYCLE_UNITS = (
    "aegis-own-leaf-renewal.timer",
    "aegis-own-leaf-renewal.service",
)
FOREIGN_UNITS = (
    "aegis-server.service",
    "aegis-enrollment-authority.service",
    "aegis-server-v3.service",
)
MEMBERS = ("bundle.json", "outer-ca.pem", "inner-ca.pem", "device-ca.pem")
REGISTRY_FORMAT = "aegis-device-registry-v2"
# Per attempt; check_restored_registry tries twice.
RESTORED_CHECK_TIMEOUT = 20
# One `systemctl stop` of every unit during rollback, and the unit reload
# after restoring unit files.
ROLLBACK_STOP_TIMEOUT = 30
DAEMON_RELOAD_TIMEOUT = 30
REMOVE_WARNINGS: list[str] = []
PRIVATE_REGISTRY_MAINTENANCE = False


class Fail(Exception):
    def __init__(self, code: str, detail: str = "", rollback: bool = False):
        super().__init__(code)
        self.code = code
        self.detail = detail[:180]
        self.rollback = rollback


def progress(step: str) -> None:
    """Tell the client which step is running.

    A dropped SSH session closes stderr. That write must not become an
    exception: the commit handler would roll the server back, and the
    client has already been told the outcome is unknown.
    """
    try:
        sys.stderr.write(json.dumps({"progress": step}, sort_keys=True) + "\n")
        sys.stderr.flush()
    except BrokenPipeError:
        try:
            sys.stderr.close()
        except OSError:
            pass
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
    sys.stdout.flush()


def run(argv: list[str], timeout: int = 60, rollback: bool = True, detail: str = "") -> bytes:
    try:
        result = subprocess.run(
            argv, capture_output=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Fail("command_failed", detail or (argv[0] + " " + type(exc).__name__), rollback) from None
    if result.returncode != 0:
        raise Fail("command_failed", detail or ("child exit " + str(result.returncode)), rollback)
    return result.stdout


def which(name: str) -> bool:
    return shutil.which(name) is not None


def read_os_release() -> tuple[str, str]:
    values: dict[str, str] = {}
    path = OS_RELEASE
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise Fail("os_unreadable", exc.errno and str(exc.errno) or "os-release") from None
    for line in text.splitlines():
        if "=" not in line or line.startswith("#"):
            continue
        key, value = line.split("=", 1)
        values[key] = value.strip().strip('"')
    return values.get("ID", ""), values.get("VERSION_ID", "")


def normalize_arch(machine: str) -> str:
    if machine in ("x86_64", "amd64"):
        return "x86_64"
    if machine in ("aarch64", "arm64"):
        return "aarch64"
    return machine


def listening_tcp_ports() -> list[int]:
    ports: set[int] = set()
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(name).read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines[1:]:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "0A":
                continue
            local = fields[1]
            if ":" not in local:
                continue
            try:
                ports.add(int(local.rsplit(":", 1)[1], 16))
            except ValueError:
                continue
    return sorted(ports)


def udp_ports_from_proc(text: str) -> set[int]:
    """Local ports of every socket in a /proc/net/udp{,6} table. UDP has no
    listen state: a bound socket, connected or not, holds its port, and the
    relay's QUIC bind fails on any of them."""
    ports: set[int] = set()
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 2 or ":" not in fields[1]:
            continue
        try:
            ports.add(int(fields[1].rsplit(":", 1)[1], 16))
        except ValueError:
            continue
    return ports


def listening_udp_ports() -> list[int]:
    ports: set[int] = set()
    for name in ("/proc/net/udp", "/proc/net/udp6"):
        try:
            ports |= udp_ports_from_proc(Path(name).read_text(encoding="utf-8"))
        except OSError:
            continue
    return sorted(ports)


def sudo_mode(uid: int) -> str:
    if uid == 0:
        return "root"
    if not which("sudo"):
        return "no"
    env = dict(os.environ, LC_ALL="C", LANG="C")
    env.pop("LANGUAGE", None)
    result = subprocess.run(
        ["sudo", "-n", "true"], capture_output=True, timeout=15, check=False, env=env
    )
    if result.returncode == 0:
        return "passwordless"
    text = (result.stderr or b"").decode("utf-8", "replace").lower()
    # The second text is sudo-rs, the default sudo of Ubuntu 26.04.
    if "password is required" in text or "interactive authentication is required" in text:
        return "needs_password"
    return "no"


def systemd_present() -> bool:
    try:
        comm = Path("/proc/1/comm").read_text(encoding="utf-8").strip()
    except OSError:
        return False
    return comm == "systemd" and which("systemctl") and Path("/run/systemd/system").is_dir()


def foreign_units() -> list[str]:
    if not which("systemctl"):
        return []
    result = subprocess.run(
        ["systemctl", "list-unit-files", "--no-legend", "--type=service", "aegis*"],
        capture_output=True,
        timeout=20,
        check=False,
    )
    found = []
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        name = line.split()[0] if line.split() else ""
        if name in FOREIGN_UNITS or (
            name.startswith("aegis-") and not name.startswith("aegis-own-")
        ):
            found.append(name)
    return sorted(set(found))


class PrivilegeNeeded(Exception):
    """The SSH user may not look inside the state directory."""


def file_present(path: Path) -> bool:
    """``is_file`` that keeps EACCES apart from "absent".

    Python 3.13+ ``Path.is_file`` turns EACCES into False, so a server whose
    state dir is still 0750 (installed before it became 0751) would read as
    not installed or partial to the unprivileged facts probe.
    """
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except PermissionError:
        raise PrivilegeNeeded(str(path)) from None
    except (OSError, ValueError):
        return False


NEEDS_PRIVILEGED_PROBE = {"kind": "needs_privileged_probe"}


def installed_relay_port(state: dict) -> int | None:
    port = state.get("relay_port")
    if type(port) is int and 0 < port < 65536:
        return port
    return None


def existing_record() -> dict | None:
    """What is installed, or ``needs_privileged_probe`` when the SSH user
    cannot tell. That kind is unknown to older clients, which then refuse
    the facts instead of planning a fresh install over a live server."""
    try:
        state_present = file_present(STATE)
        journal_present = file_present(JOURNAL)
    except PrivilegeNeeded:
        return dict(NEEDS_PRIVILEGED_PROBE)
    if journal_present:
        try:
            JOURNAL.open("rb").close()
        except PermissionError:
            # Only root reads the journal; a committed one decides "own".
            return dict(NEEDS_PRIVILEGED_PROBE)
        except OSError:
            pass
    pending = committed_state(load_journal()) if journal_present else None
    if state_present or pending is not None:
        state = pending
        if state is None:
            try:
                state = json.loads(STATE.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                state = {}
        return {
            "kind": "own",
            "binary_sha256": state.get("binary_sha256", ""),
            "profile_sha256": state.get("profile_sha256", ""),
            "product_mode": state.get("product_mode", ""),
            # A state from before enrolled QUIC has no flag: TCP only.
            "quic": state.get("quic") is True,
            # A state from before the macOS packet section has no flag.
            "macos_packet": state.get("macos_packet") is True,
            # The relay's QUIC UDP port is its relay port. The client trusts
            # that this relay holds UDP only on this port, so an update that
            # moves it checks the new port like a new install.
            "relay_port": installed_relay_port(state),
        }
    residue = journal_present or ROOT.exists() or ETC.exists() or OPT.exists()
    if residue:
        return {"kind": "partial"}
    units = foreign_units()
    if units:
        return {"kind": "foreign", "units": units}
    return None


def preflight(admit: bool = False, registry_format: str = REGISTRY_FORMAT) -> dict:
    if admit:
        require_root()
        preflight_firewall()
        if STATE.is_file():
            require_registry_compatible(registry_format, json.loads(STATE.read_text(encoding="utf-8")))
        journal = load_journal()
        if journal_is_foreign(journal) and STATE.is_file():
            require_modern_journal(journal)
        # The client only needs the verdict, within its admit limit. The
        # facts below add up to another ~55s of probes it already has.
        os_id, version = read_os_release()
        parts = [(name, read_regular(BUNDLE / name, 65536)) for name in MEMBERS] if STATE.is_file() and all((BUNDLE / name).is_file() for name in MEMBERS) else []
        return {"admitted": True, "ok": True, "os_id": os_id, "os_version": version,
                "profile_b64": base64.b64encode(parts[0][1]).decode("ascii") if parts else "",
                "bundle_digest": profile_digest(parts) if parts else ""}
    os_id, version = read_os_release()
    free = shutil.disk_usage("/").free
    existing = existing_record()
    try:
        open_journal = file_present(JOURNAL)
    except PrivilegeNeeded:
        open_journal = False
    return {
        "arch": normalize_arch(os.uname().machine),
        "existing": existing,
        "free_bytes": free,
        "iptables": which("iptables"),
        "listening_tcp": listening_tcp_ports(),
        "listening_udp": listening_udp_ports(),
        "nft": which("nft"),
        "openssl": which("openssl"),
        "ufw": ufw_status(),
        "os_id": os_id,
        "os_version": version,
        "python3": True,
        "sudo": sudo_mode(os.geteuid()),
        "open_journal": open_journal,
        "systemd": systemd_present(),
        "uid": os.geteuid(),
    }


def profile_digest(parts: list[tuple[str, bytes]]) -> str:
    digest = hashlib.sha256()
    for name, data in parts:
        digest.update(name.encode("ascii"))
        digest.update(len(data).to_bytes(8, "little"))
        digest.update(data)
    return digest.hexdigest()


def load_journal() -> dict | None:
    if not JOURNAL.is_file():
        return None
    try:
        return json.loads(JOURNAL.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"armed": []}


def save_journal(journal: dict) -> None:
    ROOT.mkdir(parents=True, exist_ok=True)
    # The relay traverses this directory to read the registry. 0700 would
    # lock it out after the first journal write. Other stays execute-only so
    # the SSH admin can read state.json without joining the relay group.
    os.chmod(ROOT, ROOT_MODE)
    if group_exists(SHARE_GROUP):
        shutil.chown(ROOT, "root", SHARE_GROUP)
    raw = json.dumps(journal, sort_keys=True).encode("utf-8")
    fd = os.open(ROOT / "journal.tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(ROOT / "journal.tmp", JOURNAL)
    os.chmod(JOURNAL, 0o600)
    fsync_directory(ROOT)


def arm(step: str, **info: object) -> None:
    journal = load_journal() or {"armed": [], "decision": info.get("decision", "")}
    journal.setdefault("armed", []).append({"step": step, **info})
    save_journal(journal)


def journal_committed(journal: dict | None) -> bool:
    """A journal that already reached commit. The update finished.

    ``write_state`` runs after this step. A crash in that gap used to look
    like a failed update whose backup could never match the new state hash,
    so every later update rolled the live server back and failed the same way.
    """
    if not isinstance(journal, dict):
        return False
    armed = journal.get("armed")
    if not isinstance(armed, list):
        return False
    return any(isinstance(step, dict) and step.get("step") == "committed" for step in armed)


def committed_state(journal: dict | None) -> dict | None:
    if journal_committed(journal):
        for step in journal["armed"]:
            if isinstance(step, dict) and step.get("step") == "committed" and isinstance(step.get("state"), dict):
                return step["state"]
    return None


def journal_is_foreign(journal: dict | None) -> bool:
    """A journal left by a crashed run. Appending would replay its steps."""
    if journal_committed(journal):
        return False
    if not isinstance(journal, dict):
        return False
    armed = journal.get("armed")
    return isinstance(armed, list) and len(armed) > 0


def claim_journal(decision: str) -> str:
    """Start this run's journal, or refuse one that already has steps.

    ``arm`` appends. A failed update whose rollback died before shredding
    the journal would otherwise have its old steps replayed on the next
    failure, and ``install_binary`` would overwrite the only backup.
    A committed journal is a finished update whose shred was interrupted.

    Returns this client run's id. The run lock covers one command; the id
    ties the client's later commit to this claim (``require_run_owner``).
    """
    existing = load_journal()
    if journal_committed(existing):
        recover_committed_state(existing)
        shred(JOURNAL)
        existing = None
    if journal_is_foreign(existing):
        raise Fail("foreign_journal", "journal", False)
    run_id = os.urandom(16).hex()
    save_journal({"armed": [], "decision": decision, "run_id": run_id})
    return run_id


def require_run_owner(request: dict) -> None:
    """Commit only the journal this client's materials claimed.

    Another client can start between this client's materials and commit
    (each holds the run lock for one command), roll this journal back and
    claim its own. Committing over that would mix two runs. Nothing is
    written or rolled back here: the journal is the other run's.
    """
    journal = load_journal()
    claimed = journal.get("run_id") if isinstance(journal, dict) else None
    presented = request.get("run_id")
    if (
        not isinstance(presented, str)
        or not re.fullmatch(r"[0-9a-f]{32}", presented)
        or claimed != presented
    ):
        raise Fail("run_superseded", "another installer run claimed this server after this run's materials; nothing was changed", False)


def require_root() -> None:
    if os.geteuid() != 0:
        raise Fail("not_root", "installer must run as root", rollback=False)


def nologin() -> str:
    for path in ("/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin"):
        if Path(path).exists():
            return path
    return "/usr/sbin/nologin"


def group_exists(name: str) -> bool:
    try:
        result = subprocess.run(
            ["getent", "group", name], capture_output=True, timeout=10, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def user_exists(name: str) -> bool:
    return subprocess.run(["id", name], capture_output=True, check=False).returncode == 0


def ensure_accounts() -> None:
    created_groups = []
    created_users = []
    if not group_exists(SHARE_GROUP):
        run(["groupadd", "--system", SHARE_GROUP])
        created_groups.append(SHARE_GROUP)
    if not user_exists(RELAY_USER):
        run([
            "useradd", "--system", "--user-group", "--home-dir", str(ROOT),
            "--no-create-home", "--shell", nologin(), RELAY_USER,
        ])
        created_users.append(RELAY_USER)
    run(["usermod", "-a", "-G", SHARE_GROUP, RELAY_USER])
    if created_groups or created_users:
        arm("accounts", groups=created_groups, users=created_users)


def ensure_dirs() -> None:
    created = []
    for path in (ROOT, ETC, OPT, OPT / "bin", BUNDLE):
        if not path.exists():
            created.append(str(path))
        path.mkdir(parents=True, exist_ok=True)
    os.chmod(ROOT, ROOT_MODE)
    os.chmod(ETC, 0o755)
    os.chmod(BUNDLE, 0o755)
    os.chmod(OPT, 0o755)
    # umask 077 would leave this directory 0700. The relay user must be able
    # to traverse it or systemd reports 203/EXEC on the server binary.
    publish_executable_dir(OPT / "bin")
    if created:
        arm("dirs", paths=created)


def chown(path: Path, user: str, group: str, mode: int) -> None:
    shutil.chown(path, user, group)
    os.chmod(path, mode)


def publish_executable_dir(path: Path) -> None:
    """Create a directory the unprivileged relay user can traverse.

    The process umask is 077 so a private key created as 0666 lands at 0600.
    The same mask would make a new directory 0700, and the relay user then
    cannot execute the server binary (systemd 203/EXEC).
    """
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o755)


def apply_private_umask() -> None:
    """openssl creates a private key with mode 0666 masked by umask.

    A later chmod still leaves a window where the CA key is world-readable.
    """
    os.umask(0o077)


def require_ipv4(value: str) -> str:
    parts = value.split(".")
    if len(parts) != 4:
        raise Fail("bad_port", "advertise", False)
    numbers = []
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part.startswith("0")):
            raise Fail("bad_port", "advertise", False)
        number = int(part)
        if number > 255:
            raise Fail("bad_port", "advertise", False)
        numbers.append(str(number))
    return ".".join(numbers)


def require_device_id(value: str) -> str:
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
    if not 1 <= len(value) <= 64 or any(ch not in allowed for ch in value):
        raise Fail("request", "device-id", False)
    return value


def public_port(value: object) -> int:
    if isinstance(value, bool):
        raise Fail("bad_port", "port", True)
    try:
        port = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise Fail("bad_port", "port", True) from None
    if not 1 <= port <= 65535:
        raise Fail("bad_port", "port", True)
    return port


def read_regular(path: Path, limit: int) -> bytes:
    """Read one regular file without reopening the path.

    A same-user process can replace the directory entry after a hash check.
    The descriptor still names the inode that was opened.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise Fail("package_hash", str(exc.errno or "open"), True) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise Fail("package_hash", "server binary", True)
        data = bytearray()
        while len(data) < info.st_size:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            if len(data) + len(chunk) > limit:
                raise Fail("package_hash", "server binary", True)
            data.extend(chunk)
        if len(data) != info.st_size:
            raise Fail("package_hash", "server binary", True)
        return bytes(data)
    finally:
        os.close(fd)


def elf_machine(header: bytes) -> str | None:
    if header[:4] != b"\x7fELF" or len(header) < 20:
        return None
    machine = int.from_bytes(header[18:20], "little")
    return {0x3E: "x86_64", 0xB7: "aarch64"}.get(machine)


def install_binary(source: Path, expected_sha: str, arch: str) -> None:
    data = read_regular(source, 128 * 1024 * 1024)
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha:
        raise Fail("package_hash", "server binary hash", True)
    found = elf_machine(data)
    if found != arch:
        raise Fail("package_arch", found or "not-elf", True)
    backup = None
    backup_sha = None
    if BIN.exists():
        # Hash the bytes that were copied, not the hash in STATE. STATE is
        # rewritten only after commit, so a crash there must not make this
        # backup look corrupt.
        previous = read_regular(BIN, 128 * 1024 * 1024)
        backup_sha = hashlib.sha256(previous).hexdigest()
        backup_path = ROOT / "previous-server"
        place_file(backup_path, previous, 0o600, "command_failed", True)
        backup = str(backup_path)
    publish_executable_dir(OPT / "bin")
    # Replacing a running binary in place returns ETXTBSY. A new inode,
    # renamed over the path, leaves the running process on the old file.
    temporary = OPT / "bin" / ("aegis-server." + os.urandom(4).hex())
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o755)
        try:
            view = memoryview(data)
            offset = 0
            while offset < len(view):
                wrote = os.write(fd, view[offset:])
                if wrote <= 0:
                    raise OSError("short write")
                offset += wrote
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(temporary, 0o755)
        if os.geteuid() == 0:
            shutil.chown(temporary, "root", "root")
        os.replace(temporary, BIN)
        fsync_directory(BIN.parent)
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        reason = exc.strerror or type(exc).__name__
        raise Fail("command_failed", "install binary: " + reason, True) from None
    arm("binary", backup=backup, sha256=backup_sha)


def openssl_text(path: Path) -> str:
    return run(["openssl", "x509", "-in", str(path), "-noout", "-text"], timeout=20).decode(
        "utf-8", "replace"
    ).upper()


def generate_certs(advertise: str) -> list[str]:
    progress("certs")
    advertise = require_ipv4(advertise)
    apply_private_umask()
    material = json.loads(run([str(BIN), "installer-wire", "--directory", str(ETC),
                               "--advertise", advertise], timeout=90))
    for name in ("ca.pem", "server.pem"):
        os.chmod(ETC / name, 0o640)
        shutil.chown(ETC / name, "root", SHARE_GROUP)
    shutil.chown(ETC / "ca-key.pem", "root", "root")
    shutil.chown(ETC / "server-key.pem", RELAY_USER, RELAY_USER)
    fsync_files(ETC, ("ca.pem", "server.pem", "ca-key.pem", "server-key.pem", "wire.json"))
    arm("certs")
    return material["server_names"]


def fsync_path(path: Path, flags: int = os.O_DIRECTORY) -> None:
    # A directory fsync persists a create, rename or unlink; a file fsync its bytes.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def fsync_directory(path: Path) -> None:
    fsync_path(path)


def fsync_files(directory: Path, names: tuple[str, ...]) -> None:
    for name in names:
        fsync_path(directory / name, 0)
    fsync_path(directory)


def durable_replace(path: Path, data: bytes, mode: int) -> None:
    # New inode, fsync, rename, directory fsync: a power cut leaves the old or the
    # whole new file (0.3.52 kept a 0-byte authority key). Mode/owner are kept.
    temporary = path.parent / ("." + path.name + "." + os.urandom(4).hex())
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        info = os.lstat(path) if os.path.lexists(path) else None
        if info is not None and stat.S_ISREG(info.st_mode):
            os.fchmod(fd, stat.S_IMODE(info.st_mode))
            if os.geteuid() == 0:
                os.fchown(fd, info.st_uid, info.st_gid)
        view, offset = memoryview(data), 0
        while offset < len(view):
            offset += os.write(fd, view[offset:]) or _short_write()
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temporary, path)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        temporary.unlink(missing_ok=True)
        raise
    fsync_path(path.parent)


def _short_write() -> int:
    raise OSError("short write")


def write_exact(path: Path, data: bytes, mode: int) -> None:
    durable_replace(path, data, mode)






def retained_update_network(binary: Path, advertise: str, relay_port: int, enroll_port: int, digest: str) -> dict:
    """Admit only a provably compatible existing H configuration, never migrate it.

    Deliberately conservative: even harmless manual formatting changes require
    explicit maintenance. Exact renderer equality proves NAT denial, mounts,
    authority bind and sandbox/public-port agreement without another TOML parser.
    Both renderer commands are read-only; their output is never installed here.
    """
    network = json.loads(run([str(binary), "installer-enrollment", "plan", "--profile", str(BUNDLE / "bundle.json"), "--port", str(enroll_port)], timeout=30, rollback=False))
    wire = run([str(binary), "installer-wire-transport", "--profile", str(BUNDLE / "bundle.json"), "--authority-port", str(enroll_port)], timeout=30, rollback=False).decode("utf-8")
    authority = run([str(binary), "installer-enrollment", "authority", "--profile", str(BUNDLE / "bundle.json"), "--port", str(enroll_port),
                     "--config-root", str(ETC), "--state-root", str(ROOT), "--digest", digest], timeout=30, rollback=False)
    profile = read_regular(BUNDLE / "bundle.json", 65536)
    quic_port = profile_quic_port(profile, advertise, relay_port)
    if (read_regular(ETC / "server.toml", 65536) != server_toml(relay_port, quic_port, advertise, wire).encode("utf-8")
            or read_regular(ETC / "authority.toml", 65536) != authority):
        raise Fail("update_profile_changed", "profile_incompatible", False)
    # Require all plan fields now, before any install/restart, not via defaults.
    for key in ("public_ports", "public_enroll_port", "authority_sandbox", "refresh_sandbox"):
        if key not in network:
            raise Fail("update_profile_changed", "profile_plan_incomplete", False)
    maintain_private_registry(binary)
    run([str(binary), "--config", str(ETC / "server.toml"), "config-check"], timeout=30, rollback=False)
    run([str(binary), "enrollment", "check", "--config", str(ETC / "authority.toml")], timeout=30, rollback=False)
    return network


def precheck_retained_update(source: Path, expected_sha: str, arch: str, advertise: str, digest: str) -> None:
    # Execute an inode private to root, copied from hash-checked signed bytes.
    # Do not execute the mutable SSH-upload path or replace the installed BIN.
    data = read_regular(source, 128 * 1024 * 1024)
    if hashlib.sha256(data).hexdigest() != expected_sha or elf_machine(data) != arch:
        raise Fail("package_hash", "candidate identity", False)
    state = json.loads(read_regular(STATE, 65536))
    with tempfile.TemporaryDirectory(prefix="aegis-update-admit-") as temporary:
        binary = Path(temporary) / "candidate"
        binary.write_bytes(data)
        os.chmod(binary, 0o700)
        retained_update_network(binary, advertise, public_port(state["relay_port"]), public_port(state["enroll_port"]), digest)


def materials(source: Path, expected_sha: str, arch: str, advertise: str, decision: str, registry_format: str = REGISTRY_FORMAT, expected_bundle_digest: str = "") -> None:
    require_root()
    if decision != "reuse":
        preflight_firewall()
        if decision == "update" and STATE.is_file():
            require_registry_compatible(registry_format, json.loads(STATE.read_text(encoding="utf-8")))
    if decision == "update":
        try:
            ca = read_regular(ETC / "ca.pem", 65536)
            parts = [("bundle.json", read_regular(BUNDLE / "bundle.json", 65536))] + [(name, ca) for name in MEMBERS[1:]]
            unchanged = expected_bundle_digest and profile_digest(parts) == expected_bundle_digest
        except Fail:
            unchanged = False
        if not unchanged:
            raise Fail("update_profile_changed", "profile_prepare_started", False)
        precheck_retained_update(source, expected_sha, arch, advertise, expected_bundle_digest)
    progress("materials")
    run_id = ""
    if decision in ("install", "update"):
        # Before any backup is overwritten. A foreign journal keeps the
        # previous run's files so an explicit rollback can still restore them.
        run_id = claim_journal(decision)
    ensure_dirs()
    names = None
    if decision == "install":
        ensure_accounts()
        install_binary(source, expected_sha, arch)
        run([str(BIN), "publish-legal-notices"], timeout=30)
        names = generate_certs(advertise)
    elif decision == "update":
        ensure_accounts()
        install_binary(source, expected_sha, arch)
        run([str(BIN), "publish-legal-notices"], timeout=30)
        if not (ETC / "ca.pem").is_file():
            raise Fail("certs_missing", "update found no CA", True)
    elif decision == "reuse":
        if not STATE.is_file() or not (ETC / "ca.pem").is_file():
            raise Fail("not_installed", "reuse found no own-server", False)
    else:
        raise Fail("decision", decision, False)
    ca = (ETC / "ca.pem").read_bytes()
    emit({"ca_pem_b64": base64.b64encode(ca).decode("ascii"), "ok": True, "run_id": run_id,
          "wire_b64": base64.b64encode((ETC / "wire.json").read_bytes()).decode("ascii") if decision == "install" else "",
          "server_names": names, "profile_b64": base64.b64encode((BUNDLE / "bundle.json").read_bytes()).decode("ascii") if decision == "update" else ""})


# The relay's optional QUIC/H3 endpoint, where no profile uses it.
QUIC_LOOPBACK = "127.0.0.1:0"
# The fixed synthetic H3 CONNECT authority of the signed `masque_quic`
# route (aegis_core::carrier_program::SECURE_QUIC_AUTHORITY). It is never
# resolved or dialed; the relay answers it only for an enrolled device.
SECURE_QUIC_AUTHORITY = "device.aegis.invalid:443"
# The only carrier program this installer serves: enrolled QUIC on UDP at
# the relay port first, then direct H2 on TCP at the same port.
OWN_QUIC_ROUTES = [
    {"channel": "masque_quic", "endpoint_index": 1},
    {"channel": "direct_h2", "endpoint_index": 0},
]


def profile_quic_port(profile: bytes, advertise: str, relay_port: int) -> int | None:
    """The public UDP port the relay serves for this device profile.

    ``None``: the profile carries TCP carriers only (gRPC stream, with
    datagrams inside it). The relay's optional QUIC endpoint then stays on
    loopback instead of answering on public UDP, which UFW blocks and the
    nft path leaves open, and the firewall opens TCP only.

    The relay port: the profile is the own-server QUIC profile, enrolled
    QUIC (masque_quic) at ``advertise:relay_port`` first and direct H2 at
    the same socket as its fallback. The relay then listens for QUIC on
    that UDP port and the firewall opens exactly it.

    Any other carrier program is one this installer cannot serve, and it is
    refused before the bundle is written. An empty profile (the self-test
    commit fixtures) names no carrier at all.
    """
    if not profile:
        return None
    try:
        value = json.loads(profile.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Fail("profile", "json", True)
    if not isinstance(value, dict):
        raise Fail("profile", "json", True)
    if "carrier_program" not in value:
        return None
    try:
        socket_text = require_ipv4(advertise) + ":" + str(relay_port)
    except Fail:
        raise Fail("profile", "advertise", True) from None
    endpoint = {"server": socket_text, "server_name": value.get("outer_server_name")}
    if (
        value.get("carrier_program") != {"routes": OWN_QUIC_ROUTES}
        or value.get("relay_endpoints") != [endpoint, endpoint]
        or value.get("relay_server") != socket_text
        or not isinstance(value.get("outer_server_name"), str)
        or not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", value["outer_server_name"])
    ):
        raise Fail("profile", "carrier program this server cannot serve", True)
    return relay_port


# The only macOS packet section this installer serves (aegis-provision
# `profile.rs`): the network extension's in-tunnel DNS anchors, the public
# resolver the relay asks for them, the operator relays' MTU and limits.
OWN_MACOS_PACKET = {
    "dns_servers": ["198.19.255.2", "fd00:ae61::2"],
    "dns_upstream": "9.9.9.9:53",
    "idle_ms": 120000,
    "max_flows": 256,
    "mtu": 1280,
}


def profile_macos_packet(profile: bytes) -> bool:
    """Whether the device profile carries the macOS packet section.

    The relay serves it with what it already has: DNS to the upstream rides
    the device's UDP datagrams, which the public egress policy sends from this
    server. Any other section (another resolver, a loopback or relay-local
    one, other limits) or one on a profile without full-wide UDP is not the
    own-server profile, and it is refused before the bundle is written.
    """
    if not profile:
        return False
    try:
        value = json.loads(profile.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Fail("profile", "json", True)
    if not isinstance(value, dict):
        raise Fail("profile", "json", True)
    if "macos_packet" not in value:
        return False
    if (
        value.get("macos_packet") != OWN_MACOS_PACKET
        or value.get("schema") != "aegis_device_bundle_v4"
        or value.get("product_mode") != "full-wide-tun"
        or value.get("udp") is not True
    ):
        raise Fail("profile", "macos packet section this server cannot serve", True)
    return True


def server_toml(relay_port: int, quic_port: int | None = None, advertise: str | None = None, wire_transport: str = "") -> str:
    """The relay configuration. With ``quic_port`` the relay also serves
    enrolled QUIC on that public UDP port, and only the fixed device CONNECT
    authority is answered there. That QUIC is optional for the relay: a UDP
    port another program holds (an HTTP/3 server that started first after a
    reboot) or an endpoint that stops leaves TCP/H2 serving, and the relay
    binds the port again after a bounded delay. TCP is the devices' fallback
    route, so it must not depend on UDP."""
    if quic_port is None:
        quic = "quic_required = false\n" f'quic_listen = "{QUIC_LOOPBACK}"\n'
    else:
        quic = (
            "quic_required = false\n"
            f'quic_listen = "0.0.0.0:{quic_port}"\n'
            f'secure_quic_authority = "{SECURE_QUIC_AUTHORITY}"\n'
        )
    return (
        f'listen = "0.0.0.0:{relay_port}"\n'
        f'cert = "{ETC / "server.pem"}"\n'
        f'key = "{ETC / "server-key.pem"}"\n'
        'auth_token = ""\n'
        'fallback = "close"\n'
        "[target_policy]\n"
        'profile = "public_internet"\n'
        + 'blocked_addresses = ' + json.dumps([require_ipv4(advertise)] if advertise else []) + '\n'
        +
        "[transport]\n"
        + quic + wire_transport
        + "[transport.inner_tls]\n"
        f'cert = "{ETC / "server.pem"}"\n'
        f'key = "{ETC / "server-key.pem"}"\n'
        f'client_ca = "{ETC / "ca.pem"}"\n'
        f'device_registry = "{ROOT / "registry.json"}"\n'
    )


def authority_toml(enroll_port: int, digest: str) -> str:
    return run([str(BIN), "installer-enrollment", "authority", "--profile", str(BUNDLE / "bundle.json"), "--port", str(enroll_port),
                "--config-root", str(ETC), "--state-root", str(ROOT), "--digest", digest], timeout=30).decode("utf-8")


def unit(name: str, body: str) -> None:
    path = SYSTEMD_DIR / name
    write_exact(path, body.encode("utf-8"), 0o644)
    os.chmod(path, 0o644)
    shutil.chown(path, "root", "root")


# Same kernel boundary as packaging/systemd/aegis-server.service; strict mount
# protection additionally limits these services to their own state directory.
SERVICE_HARDENING = """LimitNOFILE=65536
NoNewPrivileges=true
UMask=0077
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictRealtime=true
RestrictSUIDSGID=true
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallFilter=@chown
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=true
PrivateDevices=true
ProtectKernelLogs=true
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
"""


def relay_unit_text(relay_port: int) -> str:
    """The relay listens only after the filter has loaded.

    ``After=`` alone still starts the unit when the oneshot fails, which
    leaves the relay open on a host whose rules never loaded. ``Requires=``
    keeps that boot fail-closed. The enrollment authority uses the same gate.
    """
    cap = (
        "AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n"
        if relay_port < 1024 else "AmbientCapabilities=\nCapabilityBoundingSet=\n"
    )
    return f"""[Unit]
Description=AEGIS own-server relay
After=network.target {FIREWALL_UNIT}
Requires={FIREWALL_UNIT}
[Service]
Type=simple
User={RELAY_USER}
Group={SHARE_GROUP}
WorkingDirectory={ROOT}
ExecStart={BIN} --config {ETC / "server.toml"}
Restart=on-failure
RestartSec=5
{cap}{SERVICE_HARDENING}ReadWritePaths={ROOT}
[Install]
WantedBy=multi-user.target
"""


AUTHORITY_CONFIG_EXIT = 78  # enrollment serve: empty/damaged key or certificate


def authority_unit_text(enroll_port: int = 9445, sandbox: str = "") -> str:
    cap = "CAP_NET_BIND_SERVICE" if enroll_port < 1024 else ""
    return f"""[Unit]
Description=AEGIS own-server enrollment authority
After=network.target {FIREWALL_UNIT}
Requires={FIREWALL_UNIT}
[Service]
Type=notify
NotifyAccess=main
TimeoutStartSec={AUTHORITY_START_SECONDS}
User=root
Group={SHARE_GROUP}
WorkingDirectory={ROOT}
ExecStart={BIN} enrollment serve --config {ETC / "authority.toml"}
Restart=on-failure
RestartSec=5
RestartPreventExitStatus={AUTHORITY_CONFIG_EXIT}
AmbientCapabilities={cap}
CapabilityBoundingSet={cap}
{SERVICE_HARDENING}{sandbox}ReadWritePaths={ROOT}
[Install]
WantedBy=multi-user.target
"""


def write_units(relay_port: int, enroll_port: int, record: bool, authority_sandbox: str = "", refresh_sandbox: str = "") -> None:
    unit("aegis-own-relay.service", relay_unit_text(relay_port))
    unit("aegis-own-authority.service", authority_unit_text(enroll_port, authority_sandbox))
    unit("aegis-own-registry-refresh.service", f"""[Unit]
Description=Refresh AEGIS own-server device policy
[Service]
Type=oneshot
User=root
Group={SHARE_GROUP}
AmbientCapabilities=
CapabilityBoundingSet=
{SERVICE_HARDENING}{refresh_sandbox}ReadWritePaths={ROOT}
ExecStart={BIN} device --registry {ROOT / "registry.json"} refresh-registry --ttl-secs 3600
""")
    unit("aegis-own-registry-refresh.timer", """[Unit]
Description=Refresh AEGIS own-server device policy
[Timer]
OnBootSec=1min
OnUnitActiveSec=20min
AccuracySec=1min
Persistent=true
[Install]
WantedBy=timers.target
""")
    run(["systemctl", "daemon-reload"], timeout=30)
    if record:
        arm("units", names=list(UNIT_NAMES))


def firewall_unit_text(exec_start: str, after_ufw: bool = False) -> str:
    """Boot loader for the filter this installer already wrote.

    /etc/nftables.conf belongs to the nftables package and starts with
    ``flush ruleset``. Including our table there would drop every other
    table, and a package update can put the stock file back. This unit
    loads only our table, after that distro unit when it is enabled. The
    saved rules already accept the operator SSH port, loopback and
    established flows, so a reboot restores the same policy and does not
    close SSH.

    When UFW is already active the unit only reloads UFW. UFW itself starts
    after the network, so this unit follows ufw.service instead of trying
    to run before network-pre.target.
    """
    if "\n" in exec_start or not exec_start.startswith("/") or "'" in exec_start:
        raise Fail("firewall", "unit", True)
    if after_ufw:
        order = (
            "After=local-fs.target ufw.service network.target\n"
            "After=nftables.service netfilter-persistent.service\n"
            "Before=aegis-own-relay.service\n"
        )
    else:
        order = (
            "After=local-fs.target nftables.service netfilter-persistent.service ufw.service\n"
            "Wants=network-pre.target\n"
            "Before=network-pre.target aegis-own-relay.service\n"
        )
    return (
        "[Unit]\n"
        "Description=AEGIS own-server packet filter\n"
        "DefaultDependencies=no\n"
        + order
        + "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        f"ExecStart={exec_start}\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def distro_firewall_dropin(exec_start: str) -> str:
    """Re-apply our table after a distro firewall start.

    ``nftables.service`` runs ``nft flush ruleset`` and
    ``netfilter-persistent`` restores its own rules. Either restart would
    delete ``aegis_own`` while the relay kept running. The drop-in loads
    only our saved rules and does not flush anything else.
    """
    if "\n" in exec_start or not exec_start.startswith("/") or "'" in exec_start:
        raise Fail("firewall", "dropin", True)
    return "[Service]\n" + "ExecStartPost=" + exec_start + "\n"


def distro_unit_present(name: str) -> bool:
    return any(
        (root / name).is_file()
        for root in (
            Path("/lib/systemd/system"),
            Path("/usr/lib/systemd/system"),
            SYSTEMD_DIR,
        )
    )


def install_distro_dropins(exec_start: str) -> None:
    text = distro_firewall_dropin(exec_start).encode("utf-8")
    for name in DISTRO_FIREWALL_UNITS:
        if not distro_unit_present(name):
            continue
        directory = SYSTEMD_DIR / (name + ".d")
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o755)
        path = directory / "aegis-own.conf"
        write_exact(path, text, 0o644)
        os.chmod(path, 0o644)


def install_firewall_unit(exec_start: str, dropins: bool = True) -> None:
    unit(FIREWALL_UNIT, firewall_unit_text(exec_start, after_ufw=not dropins))
    if dropins:
        install_distro_dropins(exec_start)
    else:
        install_distro_dropins(f"{BIN} installer-egress --config {ETC / 'server.toml'}")
    run(["systemctl", "daemon-reload"], timeout=30)
    run(["systemctl", "enable", FIREWALL_UNIT], timeout=30)


def disarm_firewall_unit() -> None:
    subprocess.run(
        ["systemctl", "disable", "--now", FIREWALL_UNIT],
        capture_output=True,
        timeout=30,
        check=False,
    )
    path = SYSTEMD_DIR / FIREWALL_UNIT
    if path.is_file():
        path.unlink()
    for name in DISTRO_FIREWALL_UNITS:
        dropin = SYSTEMD_DIR / (name + ".d") / "aegis-own.conf"
        if dropin.is_file():
            dropin.unlink()
    subprocess.run(
        ["systemctl", "daemon-reload"],
        capture_output=True,
        timeout=30,
        check=False,
    )


LAB_FAULTS = ("after-units", "authority-silent", "between-restarts", "hold-before-restart")


def lab_fault_name(request: dict) -> str | None:
    """Named lab abort. Inert unless this process was started with AEGIS_OWN_LAB=1."""
    if os.environ.get("AEGIS_OWN_LAB") != "1":
        return None
    fault = request.get("lab_fault")
    if fault in LAB_FAULTS:
        return str(fault)
    return None


def lab_fault_armed(request: dict) -> bool:
    """The abort hook is inert unless the lab set AEGIS_OWN_LAB=1 on this process."""
    return lab_fault_name(request) == "after-units"


def hold_for_lab_enrollment() -> None:
    """Keep the old authority up so a device can enroll, then fail the update.

    The file snapshot is already taken. Rollback has to leave that enrollment
    in the registry. Lab only: the wait ends when the test writes the release
    file, and it is bounded so a missed release still rolls back.
    """
    hold = ROOT / "lab-hold"
    release = ROOT / "lab-release"
    hold.write_text("hold\n", encoding="utf-8")
    deadline = time.monotonic() + 80
    while time.monotonic() < deadline:
        if release.is_file():
            break
        time.sleep(0.2)
    raise Fail("lab_fault", "hold-before-restart", True)


def iptables_restore_text(ports: list[int], udp_ports: list[int] | tuple = ()) -> str:
    listed = ",".join(str(port) for port in sorted(set(ports)))
    udp_listed = ",".join(str(port) for port in sorted(set(udp_ports)))
    lines = ["#!/bin/sh", "set -eu"]

    def one(tool: str) -> None:
        lines.extend([
            f"if ! {tool} -S AEGIS_OWN_IN >/dev/null 2>&1; then",
            f"  {tool} -N AEGIS_OWN_IN",
            "else",
            f"  {tool} -F AEGIS_OWN_IN",
            "fi",
            f"{tool} -A AEGIS_OWN_IN -i lo -j ACCEPT",
            f"{tool} -A AEGIS_OWN_IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
            f"{tool} -A AEGIS_OWN_IN -p tcp -m multiport --dports {listed} -j ACCEPT",
        ])
        if udp_listed:
            lines.append(f"{tool} -A AEGIS_OWN_IN -p udp -m multiport --dports {udp_listed} -j ACCEPT")
        lines.extend([
            f"{tool} -A AEGIS_OWN_IN -p tcp -j DROP",
            f"if ! {tool} -C INPUT -j AEGIS_OWN_IN >/dev/null 2>&1; then",
            f"  {tool} -I INPUT 1 -j AEGIS_OWN_IN",
            "fi",
        ])

    iptables = shutil.which("iptables")
    if not iptables:
        raise Fail("tool_missing", "iptables", True)
    one(iptables)
    ip6tables = shutil.which("ip6tables")
    if ip6tables:
        one(ip6tables)
    lines.append(f"exec {BIN} installer-egress --config {ETC / 'server.toml'}")
    return "\n".join(lines) + "\n"


def nft_boot_text(nft_bin: str, rules: Path) -> str:
    """Delete our table before loading it so a second start does not fail or duplicate."""
    if "\n" in nft_bin or "'" in nft_bin or "\n" in str(rules) or not nft_bin.startswith("/"):
        raise Fail("firewall", "nft", True)
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        + nft_bin + " delete table inet " + TABLE + " 2>/dev/null || true\n"
        + nft_bin + " -f " + str(rules) + "\n"
        + f"exec {BIN} installer-egress --config {ETC / 'server.toml'}\n"
    )


def nft_text(ports: list[int], udp_ports: list[int] | tuple = ()) -> str:
    """Our table: new TCP only to ``ports``; UDP keeps the host's policy.

    ``udp_ports`` (enrolled QUIC) get an explicit accept. Other UDP is not
    dropped here, as before: DHCP and the host's own services stay as the
    administrator set them.
    """
    listed = ", ".join(str(port) for port in sorted(set(ports)))
    udp = ""
    if udp_ports:
        udp_listed = ", ".join(str(port) for port in sorted(set(udp_ports)))
        udp = f"    udp dport {{ {udp_listed} }} accept\n"
    return (
        f"table inet {TABLE} {{\n"
        "  chain input {\n"
        "    type filter hook input priority -200; policy accept;\n"
        "    ct state invalid drop\n"
        '    iif "lo" accept\n'
        "    ct state established,related accept\n"
        f"    tcp dport {{ {listed} }} accept\n"
        + udp
        + "    meta l4proto tcp drop\n"
        "  }\n"
        "}\n"
    )


def choose_ssh_ports(session_sockets, daemon_ports, fallback) -> list[int]:
    """Ports the firewall must keep open so this SSH session can return.

    ``daemon_ports`` are the listeners of the sshd daemon itself, or of the
    systemd socket that starts it. All of them stay open: the nft rule is
    frozen into the boot loader, so a dropped 2222 would stay closed.
    A listening socket of the session (``-R`` or X11 forwarding) is never
    one of them. The session's established sockets add the dialed port only
    when none of them is a daemon port (NAT or an unreadable /proc), plus
    the port the operator dialed.
    """
    established: list[int] = []
    for item in session_sockets:
        if not isinstance(item, tuple) or len(item) != 2:
            continue
        port, state = item
        if isinstance(port, int) and 1 <= port <= 65535 and state == "01":
            established.append(port)
    known = {
        port for port in daemon_ports
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535
    }
    chosen = set(known)
    if not any(port in known for port in established):
        chosen.update(established)
    if isinstance(fallback, int) and 1 <= fallback <= 65535:
        chosen.add(fallback)
    return sorted(chosen)


def should_refresh_firewall(decision: str, present: bool) -> bool:
    return decision in ("install", "update") or not present


def firewall_keep(decision: str, present: bool) -> bool:
    """An update may refresh rules, but must not arm removal of a filter that
    was already enforcing them. Rollback would delete the unit the relay
    ``Requires=`` and the previous server would stay down.
    """
    return decision == "update" and present


def proc_comm(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def proc_ppid(pid: int) -> int | None:
    try:
        stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
    except OSError:
        return None
    end = stat_text.rfind(")")
    fields = stat_text[end + 2:].split() if end >= 0 else []
    if len(fields) < 2:
        return None
    try:
        return int(fields[1])
    except ValueError:
        return None


def socket_inodes(pid: int) -> list[str]:
    found = []
    try:
        fds = list(Path(f"/proc/{pid}/fd").iterdir())
    except OSError:
        return found
    for fd in fds:
        try:
            target = os.readlink(fd)
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            found.append(target[len("socket:["):-1])
    return found


def tcp_sockets() -> dict[str, tuple[int, str]]:
    found: dict[str, tuple[int, str]] = {}
    for name in ("tcp", "tcp6"):
        path = Path("/proc/net") / name
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines[1:]:
            fields = line.split()
            if len(fields) < 10 or ":" not in fields[1]:
                continue
            try:
                port = int(fields[1].rsplit(":", 1)[1], 16)
            except ValueError:
                continue
            if port:
                found[fields[9]] = (port, fields[3])
    return found


# OpenSSH 9.8 splits the per-connection process into sshd-session (and
# sshd-auth in 10.0). Older releases name every process sshd.
SSHD_COMMS = ("sshd", "sshd-session", "sshd-auth")
# Debian and Ubuntu name the socket unit ssh.socket; sshd.socket elsewhere.
SSH_SOCKET_UNITS = ("ssh.socket", "sshd.socket")


def proc_pids() -> list[int]:
    try:
        entries = list(Path("/proc").iterdir())
    except OSError:
        return []
    return sorted(int(entry.name) for entry in entries if entry.name.isdigit())


def session_socket_inodes() -> set[str]:
    """Sockets of every sshd ancestor of this process.

    The privilege-separation monitor, the user process and (pre-9.8) the
    listener are all ancestors. ``ssh_ports`` and ``session_endpoint`` use
    the same walk, so the port kept open is the port that was admitted.
    """
    pid = os.getpid()
    seen: set[int] = set()
    inodes: set[str] = set()
    while pid > 1 and pid not in seen:
        seen.add(pid)
        if proc_comm(pid) in SSHD_COMMS:
            inodes.update(socket_inodes(pid))
        parent = proc_ppid(pid)
        if parent is None:
            break
        pid = parent
    return inodes


# The distribution's sshd. The binary ssh.service/sshd.service starts is
# added at run time (systemctl_show_sshd_exec).
SYSTEM_SSHD_PATHS = ("/usr/sbin/sshd", "/sbin/sshd")


def proc_euid(pid: int) -> int | None:
    try:
        text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("Uid:"):
            fields = line.split()
            if len(fields) >= 3 and fields[2].isdecimal():
                return int(fields[2])
    return None


def proc_exe(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


def sshd_exec_paths(text: str) -> set[str]:
    """``path=`` of ExecStart from ``systemctl show -p ExecStart``."""
    return set(re.findall(r"\bpath=(/[^\s;]+)", text))


def systemctl_show_sshd_exec() -> str:
    if not which("systemctl"):
        return ""
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    try:
        result = subprocess.run(
            ["systemctl", "show", "--property=ExecStart", "--", "ssh.service", "sshd.service"],
            capture_output=True, timeout=15, check=False, env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (result.stdout or b"").decode("utf-8", "replace")


def sshd_daemon_pids() -> list[int]:
    """sshd listener processes: a root ``sshd`` whose parent is not sshd.

    Per-connection processes are children of the listener (or, under
    ``Accept=yes`` socket activation, ``sshd -i`` children of PID 1 whose
    user process is again an sshd child). ``-R`` and X11 listeners live in
    that user process, so they are never counted as daemon ports. The name
    alone proves nothing: a user's own ``sshd -p 4444`` or any binary
    called sshd must not open a port, so the effective uid must be 0 and
    /proc/<pid>/exe must be the system sshd or the one ssh.service runs.
    """
    allowed = {os.path.realpath(path) for path in SYSTEM_SSHD_PATHS}
    allowed.update(os.path.realpath(path) for path in sshd_exec_paths(systemctl_show_sshd_exec()))
    found = []
    for pid in proc_pids():
        if pid <= 1 or proc_comm(pid) != "sshd":
            continue
        parent = proc_ppid(pid)
        if parent is not None and parent > 1 and proc_comm(parent) in SSHD_COMMS:
            continue
        if proc_euid(pid) != 0:
            continue
        exe = proc_exe(pid)
        # A listener started before an openssh upgrade still runs the old inode.
        if exe is not None and exe.endswith(" (deleted)"):
            exe = exe[: -len(" (deleted)")]
        if exe is None or os.path.realpath(exe) not in allowed:
            continue
        found.append(pid)
    return found


def systemd_listen_ports(text: str) -> set[int]:
    """TCP ports from ``systemctl show -p Listen`` (one ``Listen=`` line each)."""
    ports: set[int] = set()
    for line in text.splitlines():
        if not line.startswith("Listen="):
            continue
        value = line[len("Listen="):].strip()
        if not value.endswith("(Stream)"):
            continue
        address = value[: -len("(Stream)")].strip()
        if not address or address.startswith(("/", "@", "vsock:")) or ":" not in address:
            continue
        port_text = address.rsplit(":", 1)[1].split("%", 1)[0]
        if port_text.isdecimal() and 1 <= int(port_text) <= 65535:
            ports.add(int(port_text))
    return ports


def systemctl_show_listen() -> str:
    if not which("systemctl"):
        return ""
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    try:
        result = subprocess.run(
            ["systemctl", "show", "--property=Listen", "--", *SSH_SOCKET_UNITS],
            capture_output=True, timeout=15, check=False, env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return (result.stdout or b"").decode("utf-8", "replace")


def ssh_socket_ports(sockets: dict[str, tuple[int, str]]) -> set[int]:
    """Ports of a socket-activated sshd that PID 1 is listening on.

    With ``Accept=yes`` (Debian's ssh.socket) no sshd holds the listener;
    systemd does. Only a port that the unit names and PID 1 actually holds
    in LISTEN counts, so another socket unit's port is never opened.
    """
    configured = systemd_listen_ports(systemctl_show_listen())
    if not configured:
        return set()
    held = set()
    for inode in socket_inodes(1):
        item = sockets.get(inode)
        if item and item[1] == "0A":
            held.add(item[0])
    return configured & held


def ssh_ports(fallback: int) -> list[int]:
    sockets = tcp_sockets()
    session_sockets = [sockets[inode] for inode in session_socket_inodes() if inode in sockets]
    daemon_ports: set[int] = set()
    for pid in sshd_daemon_pids():
        for inode in socket_inodes(pid):
            item = sockets.get(inode)
            if item and item[1] == "0A":
                daemon_ports.add(item[0])
    daemon_ports.update(ssh_socket_ports(sockets))
    return choose_ssh_ports(session_sockets, sorted(daemon_ports), fallback)


def apt_argv() -> list[list[str]]:
    """What the VPS's own apt runs when neither nft nor iptables is installed.

    nftables pulls libnftables1 and libjansson4. Recommends stay off so a
    cloud image does not gain a mailer or a documentation tree.
    """
    return [
        ["apt-get", "update", "-y"],
        [
            "apt-get",
            "install",
            "-y",
            "--no-install-recommends",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            "nftables",
        ],
    ]


def apt_purge_argv() -> list[str]:
    """Remove only the package this install tried to add.

    A failed ``apt-get install`` can leave nftables unpacked or
    half-configured. Purging that one package, without autoremove, puts
    dpkg back where it was. Dependencies that apt already unpacked belong
    to the distribution and are not part of the AEGIS journal.
    """
    return ["apt-get", "purge", "-y", "nftables"]


def apt_env() -> dict[str, str]:
    env = dict(os.environ)
    env["DEBIAN_FRONTEND"] = "noninteractive"
    env["APT_LISTCHANGES_FRONTEND"] = "none"
    env["NEEDRESTART_MODE"] = "a"
    return env


def output_tail(raw: bytes) -> str:
    lines = raw.decode("utf-8", "replace").splitlines()
    for line in reversed(lines):
        text = line.strip()
        if text:
            return text[:120]
    return "no output"


def ensure_firewall(kernel_empty: bool) -> None:
    """Install nftables for the owned UID egress guard when it is absent.

    nft is required even with UFW. Never run package service scripts over an
    existing firewall: the operator must provision nft via controlled maintenance.
    ``kernel_empty`` is the signed Rust probe's answer: no table in this kernel.
    The packages belong to the VPS, not to the AEGIS journal: a later
    rollback does not remove them. Failure leaves no AEGIS files behind
    because the client runs this before installing the server binary.
    """
    if which("nft"):
        emit({"firewall": "nft", "installed": False, "ok": True})
        return
    if which("ufw") or which("firewall-cmd") or not kernel_empty:
        raise Fail("packages_unavailable", "nft CLI required; preserve the existing firewall during controlled package maintenance.", False)
    if not which("apt-get"):
        raise Fail("packages_unavailable", "apt-get", False)
    progress("packages")
    env = apt_env()
    commands = apt_argv()
    update = subprocess.run(
        commands[0], capture_output=True, timeout=180, check=False, env=env
    )
    install = subprocess.run(
        commands[1], capture_output=True, timeout=300, check=False, env=env
    )
    if install.returncode != 0 or not which("nft"):
        detail = "nftables: " + output_tail(install.stderr or install.stdout)
        if update.returncode != 0:
            detail = "update " + output_tail(update.stderr or update.stdout) + "; " + detail
        if not which("nft"):
            subprocess.run(
                apt_purge_argv(),
                capture_output=True,
                timeout=180,
                check=False,
                env=env,
            )
        raise Fail("packages_unavailable", detail, False)
    emit({"firewall": "nft", "installed": True, "ok": True})


def ufw_status_text(text: str) -> str:
    """Read the first `Status:` line from `ufw status`."""
    for line in text.splitlines():
        if not line.lower().startswith("status:"):
            continue
        value = line.split(":", 1)[1].strip().lower()
        if value in ("active", "inactive"):
            return value
        return "unknown"
    return "unknown"


def ufw_enabled_conf(text: str) -> str:
    """ENABLED= from ufw.conf. A comment does not count."""
    for line in text.splitlines():
        bare = line.split("#", 1)[0].strip().lower()
        if bare == "enabled=yes":
            return "active"
        if bare == "enabled=no":
            return "inactive"
    return "unknown"


def ufw_status_from(command_text: str, command_error: bool, conf_text: str) -> str:
    """Prefer an English `ufw status`. A failed or localized command uses ufw.conf.

    Both failing is unknown. The caller refuses that instead of guessing.
    """
    if not command_error:
        parsed = ufw_status_text(command_text)
        if parsed in ("active", "inactive"):
            return parsed
    return ufw_enabled_conf(conf_text)


def ufw_status() -> str:
    if not which("ufw"):
        return "absent"
    command_text = ""
    command_error = False
    try:
        env = dict(os.environ)
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
        result = subprocess.run(
            ["ufw", "status"],
            capture_output=True,
            timeout=UFW_STATUS_TIMEOUT,
            check=False,
            env=env,
        )
        command_text = (result.stdout or result.stderr or b"").decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired):
        command_error = True
    conf_text = ""
    try:
        conf_text = UFW_CONF.read_text(encoding="utf-8", errors="replace")
    except OSError:
        conf_text = ""
    return ufw_status_from(command_text, command_error, conf_text)


def ufw_markers_well_formed(text: str) -> bool:
    """Markers are whole lines and form pairs. A longer line is not a marker."""
    depth = 0
    for line in text.splitlines():
        if line == UFW_BEGIN:
            if depth != 0:
                return False
            depth = 1
        elif line == UFW_END:
            if depth != 1:
                return False
            depth = 0
    return depth == 0


def ufw_tuple_is_ours(line: str) -> bool:
    """True for a tuple ufw kept after it deleted the marker comments."""
    fields = line.strip().split()
    return (
        line.strip().startswith("### tuple ###")
        and len(fields) == 11
        and fields[3:5] in (["allow", "tcp"], ["allow", "udp"])
        and fields[5].isdecimal()
        and fields[6:10] in (["0.0.0.0/0", "any", "0.0.0.0/0", "in"], ["::/0", "any", "::/0", "in"])
        and fields[10] == "comment=" + UFW_TUPLE_COMMENT
    )


def ufw_owned_rule(tuple_line: str, rule: str) -> bool:
    parts = tuple_line.split()
    chain = "ufw6-user-input" if parts[6] == "::/0" else "ufw-user-input"
    proto = parts[4]
    prefix = "-A " + chain + " -p " + proto + " "
    suffix = "--dport " + parts[5]
    return rule.strip() in (
        prefix + suffix + " -j ACCEPT",
        prefix + "-m " + proto + " " + suffix + " -j ACCEPT",
        prefix + suffix + " -m comment --comment aegis-own -j ACCEPT",
    )


def strip_ufw_block(text: str) -> str:
    """Drop our block. Markers count only as whole lines.

    A begin without its end, an end without its begin, or two begins in a
    row is a file we will not guess at. The begin marker is not a prefix of
    the end marker, so a search cannot confuse them.

    ufw reload deletes those marker lines and the iptables comment, then
    writes the tuple back with its comment and a blank line after the rule.
    That surviving tuple is the same block and has to go too, or the next
    install appends a second copy and removal leaves the ports open.
    """
    if not ufw_markers_well_formed(text):
        raise Fail("firewall", "UFW rules markers do not match", True)
    kept: list[str] = []
    skipping = False
    for line in text.splitlines(keepends=True):
        bare = line.rstrip("\r\n")
        if bare == UFW_BEGIN:
            skipping = True
            continue
        if bare == UFW_END:
            skipping = False
            continue
        if not skipping:
            kept.append(line)
    lines = "".join(kept).splitlines(keepends=True)
    kept = []
    index = 0
    while index < len(lines):
        if ufw_tuple_is_ours(lines[index]):
            owned_tuple = lines[index]
            # Never consume arbitrary adjacent '-' rules belonging to admin.
            if index + 1 >= len(lines) or not ufw_owned_rule(owned_tuple, lines[index + 1]):
                kept.append(lines[index])
                index += 1
                continue
            index += 2
            if index < len(lines) and lines[index].strip() == "":
                index += 1
            continue
        kept.append(lines[index])
        index += 1
    return "".join(kept)


def ufw_service_block(ports: list[int], ipv6: bool, udp_ports: list[int] | tuple = ()) -> str:
    """ACCEPT only the relay and enrollment ports. No SSH, no DROP.

    ``udp_ports`` (enrolled QUIC on the relay port) follow the TCP ports.
    UFW's own policy still decides everything else, including SSH.
    The tuple comment is hex: jammy's ufw decodes that field with
    unhexlify and crashes on the plain word. A reload drops the marker
    lines, so the comment is also how a later install finds these rules.
    """
    comment = UFW_TUPLE_COMMENT
    lines = [UFW_BEGIN]
    wanted = [("tcp", port) for port in sorted(set(ports))]
    wanted += [("udp", port) for port in sorted(set(udp_ports))]
    for proto, port in wanted:
        if ipv6:
            lines.append(
                "### tuple ### allow " + proto + " " + str(port)
                + " ::/0 any ::/0 in comment=" + comment
            )
            lines.append(
                "-A ufw6-user-input -p " + proto + " --dport " + str(port)
                + " -m comment --comment aegis-own -j ACCEPT"
            )
        else:
            lines.append(
                "### tuple ### allow " + proto + " " + str(port)
                + " 0.0.0.0/0 any 0.0.0.0/0 in comment=" + comment
            )
            lines.append(
                "-A ufw-user-input -p " + proto + " --dport " + str(port)
                + " -m comment --comment aegis-own -j ACCEPT"
            )
    lines.append(UFW_END)
    return "\n".join(lines) + "\n"


def merge_ufw_user_rules(existing: str, ports: list[int], ipv6: bool, udp_ports: list[int] | tuple = ()) -> str:
    text = strip_ufw_block(existing)
    block = ufw_service_block(ports, ipv6, udp_ports)
    marker = "\n### END RULES ###"
    at = text.find(marker)
    if at >= 0:
        return text[:at] + "\n" + block + text[at + 1:]
    commit = text.find("\nCOMMIT\n")
    if commit >= 0:
        return text[:commit] + "\n" + block + text[commit + 1:]
    if text and not text.endswith("\n"):
        text += "\n"
    return text + block


def ipv4_matches(client: str, source: str) -> bool:
    source = source.strip()
    lowered = source.lower()
    if lowered in ("anywhere", "any", "0.0.0.0/0"):
        return True
    if lowered.startswith("anywhere") or ":" in source:
        return False
    if "/" not in source:
        return client == source
    network, bits_text = source.split("/", 1)
    try:
        bits = int(bits_text)
    except ValueError:
        return False
    if not 0 <= bits <= 32:
        return False

    def pack(ip: str) -> int:
        parts = ip.split(".")
        if len(parts) != 4:
            raise ValueError
        value = 0
        for part in parts:
            number = int(part)
            if number > 255 or (len(part) > 1 and part.startswith("0")):
                raise ValueError
            value = (value << 8) | number
        return value

    try:
        mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF if bits else 0
        return (pack(client) & mask) == (pack(network) & mask)
    except ValueError:
        return False


def address_matches(client: str, network: str) -> bool:
    try:
        return ipaddress.ip_address(client) in ipaddress.ip_network(network, strict=False)
    except ValueError:
        return False


def port_matches(port: int, spec: str) -> bool:
    if spec == "any":
        return True
    matched = False
    for part in spec.split(","):
        bounds = part.split(":")
        if len(bounds) not in (1, 2) or not all(item.isdecimal() for item in bounds):
            raise ValueError("port expression")
        low, high = int(bounds[0]), int(bounds[-1])
        if not 1 <= low <= high <= 65535:
            raise ValueError("port range")
        if low <= port <= high:
            matched = True
    return matched


# Protocols UFW accepts besides tcp/any. None of them can match a TCP SSH
# packet, so a rule naming one is skipped, deny or allow alike.
UFW_NON_TCP = ("udp", "icmp", "ipv6-icmp", "esp", "ah", "gre", "igmp", "ipv6", "vrrp")


def ufw_rules_verdict(user_rules: str, port: int, client: str, local: str = "", peer_port: int = 0) -> str:
    """Use expanded UFW tuples; only a proven inbound allow grants admission.

    Returns ``allow``, ``deny`` (a deny/reject, or a rule we cannot prove
    harmless, matches first), ``scoped`` (only an interface- or
    address-limited allow matched), ``none`` or ``unparsed``.

    No default-policy grant: before/after rules and custom chains cannot be
    proven from tuples. Require an explicit, unambiguous user allow or LIMIT.
    Unproven allows cannot mask a later explicit allow; matching denials still
    fail closed, even if their interface constraints cannot be proven.
    ``route`` rules filter forwarded traffic only and never reach INPUT.
    """
    try:
        ipaddress.ip_address(client)
    except ValueError:
        return "unparsed"
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return "unparsed"
    scoped = False
    for line in user_rules.splitlines():
        if not line.startswith("### tuple ###"):
            continue
        # UFW 0.36.2 backend_iptables.py writes 7 fields, or 9 with dapp/sapp
        # BEFORE direction. Profiles are already expanded to numeric ports.
        # It also reads the legacy 6/8-field forms (implicit inbound direction).
        parts = line.split(" comment=", 1)[0].split()[3:]
        if len(parts) not in (6, 7, 8, 9):
            return "unparsed"
        action, proto, dest_port, dest, source_port, source = parts[:6]
        direction = parts[-1] if len(parts) in (7, 9) else "in"
        if action.startswith("route:"):
            continue
        grants = action in ("allow", "limit", "allow_log", "allow_log-all", "limit_log", "limit_log-all")
        if direction.startswith(("out", "fwd")) or proto in UFW_NON_TCP:
            continue
        if proto not in ("tcp", "any"):
            return "deny"
        try:
            ipaddress.ip_network(source, strict=False)
            ipaddress.ip_network(dest, strict=False)
            if not port_matches(port, dest_port) or not address_matches(client, source):
                continue
            if local:
                if not address_matches(local, dest):
                    continue
            elif dest not in ("0.0.0.0/0", "::/0"):
                if grants:
                    scoped = True
                    continue
                return "deny"
            if source_port != "any":
                if not peer_port:
                    if grants:
                        scoped = True
                        continue
                    return "deny"
                if not port_matches(peer_port, source_port):
                    continue
        except ValueError:
            return "unparsed"
        # Interface restrictions are not implied by an established socket.
        if grants and direction != "in":
            scoped = True
            continue
        return "allow" if grants else "deny"
    return "scoped" if scoped else "none"


def ufw_rules_permit(user_rules: str, port: int, client: str, local: str = "", peer_port: int = 0) -> bool:
    return ufw_rules_verdict(user_rules, port, client, local, peer_port) == "allow"


def ufw_session_verdict(status_verbose: str, user_rules: str, port: int, client: str, local: str = "", peer_port: int = 0) -> str:
    """Admission verdict for an active UFW. Any other status is ``status``."""
    if ufw_status_text(status_verbose) != "active":
        return "status"
    # Numeric tuples survive application-profile expansion and are ordered.
    # Never fall back to the lossy display table (OpenSSH, port lists, etc.).
    return ufw_rules_verdict(user_rules, port, client, local, peer_port)


def ufw_ssh_open(status_verbose: str, user_rules: str, port: int, client: str, local: str = "", peer_port: int = 0) -> bool:
    return ufw_session_verdict(status_verbose, user_rules, port, client, local, peer_port) == "allow"


def ufw_allow_advice(client: str, port: int, user_rules: str) -> str:
    """The command that puts an allow for this client before every rule.

    ``ufw allow`` appends, so after a matching deny it would never be
    reached; and an unrestricted ``ufw allow <port>/tcp`` would open SSH to
    everyone when the admin had it only on wg0 or tailscale0. ``insert 1``
    needs an existing rule, and IPv6 positions only exist after the IPv4
    rules, so IPv6 uses ``prepend``.
    """
    rule = "allow from " + client + " to any port " + str(port) + " proto tcp"
    if not any(line.startswith("### tuple ###") for line in user_rules.splitlines()):
        return "ufw " + rule
    if ipaddress.ip_address(client).version == 6:
        return "ufw prepend " + rule
    return "ufw insert 1 " + rule


UFW_REFUSAL_REASON = {
    "deny": "a UFW deny/reject for SSH port {port} comes first; run: ",
    "scoped": "the UFW allow for SSH port {port} is limited to an interface or address; run: ",
    "none": "no UFW allow for SSH port {port} from this client; run: ",
    "unparsed": "UFW rules for SSH port {port} could not be read; check them, then run: ",
}


def parse_proc_ipv4(address: str) -> str | None:
    """Linux /proc address, including tcp6 and IPv4-mapped IPv6."""
    ip_hex = address.split(":", 1)[0]
    if len(ip_hex) not in (8, 32):
        return None
    try:
        raw = bytes.fromhex(ip_hex)
        # /proc prints each native-endian u32, not a reversed IPv6 address.
        packed = b"".join(raw[i:i + 4][::-1] if sys.byteorder == "little" else raw[i:i + 4] for i in range(0, len(raw), 4))
        ip = ipaddress.ip_address(packed)
        return str(ip.ipv4_mapped or ip) if isinstance(ip, ipaddress.IPv6Address) else str(ip)
    except ValueError:
        return None


def session_endpoint() -> tuple[str, int, str, int] | None:
    """Unique established socket owned by this session's sshd ancestry.

    Inspect privilege-separation parents too. No SSH_CONNECTION/env fallback:
    a forwarding socket or ambiguous ancestry must not authorize an install.
    """
    inodes = session_socket_inodes()
    if not inodes:
        return None
    endpoints = set()
    listening = {port for port, state in tcp_sockets().values() if state == "0A"}
    for name in ("tcp", "tcp6"):
        path = Path("/proc/net") / name
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines[1:]:
            fields = line.split()
            if len(fields) < 10 or fields[9] not in inodes or fields[3] != "01":
                continue
            if ":" not in fields[2]:
                continue
            address = parse_proc_ipv4(fields[2])
            local = parse_proc_ipv4(fields[1])
            try:
                port = int(fields[1].rsplit(":", 1)[1], 16)
                peer_port = int(fields[2].rsplit(":", 1)[1], 16)
            except ValueError:
                continue
            if address and local and not ipaddress.ip_address(address).is_unspecified:
                endpoints.add((address, port, local, peer_port))
    if len(endpoints) > 1:
        endpoints = {item for item in endpoints if item[1] in listening}
    return next(iter(endpoints)) if len(endpoints) == 1 else None


UFW_ETC = Path("/etc/ufw")
UFW_DEFAULTS = Path("/etc/default/ufw")
# Debian installs before/after rules from these templates through ucf, whose
# hashfile records the packaged version; a dpkg conffile checksum also counts.
UFW_TEMPLATE_DIRS = (Path("/usr/share/ufw/iptables"), Path("/usr/share/ufw"))
UCF_HASHFILE = Path("/var/lib/ucf/hashfile")


def bytes_md5(data: bytes) -> str | None:
    """MD5 only as a package-identity fast path. A FIPS host refuses it."""
    try:
        return hashlib.md5(data, usedforsecurity=False).hexdigest()
    except (ValueError, TypeError):
        return None


def file_md5(path: Path) -> str | None:
    try:
        return bytes_md5(read_regular(path, 4 * 1024 * 1024))
    except (Fail, OSError):
        return None


def dpkg_conffile_md5() -> dict[str, str]:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    try:
        result = subprocess.run(
            ["dpkg-query", "-W", "-f=${Conffiles}\\n", "ufw"],
            capture_output=True, timeout=UFW_PACKAGE_TIMEOUT, check=False, env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    found = {}
    for line in (result.stdout or b"").decode("utf-8", "replace").splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0].startswith("/") and re.fullmatch(r"[0-9a-f]{32}", fields[1]):
            found[fields[0]] = fields[1]
    return found


def ucf_md5() -> dict[str, str]:
    try:
        text = UCF_HASHFILE.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    found = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 2 and re.fullmatch(r"[0-9a-f]{32}", fields[0]):
            found[fields[1]] = fields[0]
    return found


def ufw_ipv6_setting(text: str) -> str:
    value = ""
    for line in text.splitlines():
        bare = line.split("#", 1)[0].strip()
        if bare.startswith("IPV6="):
            value = bare[len("IPV6="):].strip().strip("\"'").lower()
    return value


# Targets that let the packet go on, or accept it. ACCEPT before the user
# rules can only widen what reaches SSH.
IPT_PASS_TARGETS = ("ACCEPT", "LOG", "NFLOG", "ULOG", "AUDIT")
IPT_TABLES = ("filter", "nat", "mangle", "raw", "security")
# Built-in chains an inbound packet for this host passes before ufw's own
# INPUT jumps. MARK, CT/NOTRACK, DNAT/REDIRECT and any jump there can steer
# or drop SSH, so only ACCEPT and logging pass.
IPT_INPUT_BUILTINS = {
    "raw": ("PREROUTING",),
    "mangle": ("PREROUTING", "INPUT"),
    "nat": ("PREROUTING", "INPUT"),
    "filter": ("INPUT",),
    "security": ("INPUT",),
}
# Built-in chains every SSH reply passes. nat POSTROUTING is not one: NAT
# rules see only a connection's first packet, and the SSH connection began
# inbound, so a VPN guide's MASQUERADE/SNAT never touches its replies.
IPT_OUTPUT_BUILTINS = {
    "raw": ("OUTPUT",),
    "mangle": ("OUTPUT", "POSTROUTING"),
    "nat": ("OUTPUT",),
    "filter": ("OUTPUT",),
    "security": ("OUTPUT",),
}


class RulesUnparsable(Exception):
    pass


def iptables_port_contains(spec: str, port: int) -> bool | None:
    """--dport/--dports value. None when a name or shape cannot be resolved."""
    found = False
    for part in spec.split(","):
        bounds = part.split(":")
        if len(bounds) not in (1, 2):
            return None
        numbers = []
        for index, item in enumerate(bounds):
            if item == "":
                numbers.append(0 if index == 0 else 65535)
            elif item.isdecimal():
                numbers.append(int(item))
            else:
                try:
                    numbers.append(socket.getservbyname(item, "tcp"))
                except OSError:
                    return None
        if numbers[0] <= port <= numbers[-1]:
            found = True
    return found


def iptables_rule_reaches(tokens: list[str], port: int, reply: bool = False) -> bool:
    """Could this rule match a TCP packet of the admitted session to ``port``?

    Unknown matches count as a match (fail closed). Only the protocol, the
    destination port, ``--dst-type``, a conntrack state of only INVALID and
    an IPv6 type-0 routing header are proven not to. For a ``reply`` (the
    server's packets back to the client) the SSH port is the source port
    and the destination is the client's varying port: only the protocol, a
    source port, INVALID-only state and RH0 prove anything there.
    """
    index = 0
    negate = False
    while index < len(tokens):
        token = tokens[index]
        value = tokens[index + 1] if index + 1 < len(tokens) else ""
        if token == "!":
            negate = True
            index += 1
            continue
        if token in ("-p", "--protocol"):
            tcp = value.lower() in ("tcp", "6", "all", "0")
            if tcp == negate and value.lower() not in ("all", "0"):
                return False
            if value.lower() in ("all", "0") and negate:
                return False
        # --ports matches the source OR the destination port, and the client's
        # source port is any ephemeral port, so neither it nor --sport/--sports
        # ever proves a rule harmless.
        elif token in ("--dport", "--destination-port", "--dports", "--destination-ports") and not reply:
            contains = iptables_port_contains(value, port)
            if contains is not None and contains == negate:
                return False
        elif token in ("--sport", "--source-port", "--sports", "--source-ports") and reply:
            contains = iptables_port_contains(value, port)
            if contains is not None and contains == negate:
                return False
        elif token in ("--ctstate", "--state"):
            states = {item.upper() for item in value.split(",")}
            if states == {"INVALID"} and not negate:
                return False
        elif token == "--dst-type" and not reply:
            local = "LOCAL" in {item.upper() for item in value.split(",")}
            if local == negate:
                return False
        elif token == "--rt-type" and value == "0" and not negate:
            return False
        negate = False
        index += 1
    return True


def iptables_target(tokens: list[str]) -> tuple[str, bool]:
    for index, token in enumerate(tokens[:-1]):
        if token in ("-j", "--jump"):
            return tokens[index + 1], False
        if token in ("-g", "--goto"):
            return tokens[index + 1], True
    return "", False


def table_rules(text: str) -> tuple[dict[tuple[str, str], list[tuple[str, list[str]]]], list[tuple[str, str, str, str]]]:
    """Rules of every table as {(table, chain): [(raw, body)]} in effective order,
    plus the chain policy lines as (table, chain, policy, raw).

    Raises RulesUnparsable for an unknown table, anything iptables-restore
    input should not contain, or an unbalanced table.
    """
    chains: dict[tuple[str, str], list[tuple[str, list[str]]]] = {}
    policies: list[tuple[str, str, str, str]] = []
    table = ""
    seen_filter = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*"):
            if table or line[1:].strip() not in IPT_TABLES:
                raise RulesUnparsable(number)
            table = line[1:].strip()
            seen_filter = seen_filter or table == "filter"
            continue
        if line == "COMMIT":
            if not table:
                raise RulesUnparsable(number)
            table = ""
            continue
        if not table:
            raise RulesUnparsable(number)
        if line.startswith(":"):
            fields = line[1:].split()
            if not fields:
                raise RulesUnparsable(number)
            policies.append((table, fields[0], fields[1] if len(fields) > 1 else "-", line))
            continue
        try:
            tokens = shlex.split(line)
        except ValueError:
            raise RulesUnparsable(number) from None
        if len(tokens) < 2 or tokens[0] not in ("-A", "--append", "-I", "--insert", "-N", "--new-chain"):
            raise RulesUnparsable(number)
        if tokens[0] in ("-N", "--new-chain"):
            continue
        body = tokens[2:]
        rows = chains.setdefault((table, tokens[1]), [])
        if tokens[0] in ("-I", "--insert"):
            if body and body[0].isdecimal():
                body = body[1:]
            rows.insert(0, (line, body))
        else:
            rows.append((line, body))
    if table or not seen_filter:
        raise RulesUnparsable(len(text.splitlines()))
    return chains, policies


def before_rules_blocker(text: str, port: int, ipv6: bool) -> str | None:
    """The first before-rule that could drop, steer or divert this SSH session.

    Fail closed over every table: raw/mangle/nat PREROUTING and INPUT and
    filter INPUT run before ufw's chains, ``ufw-before-logging-input`` runs
    before ``ufw-before-input``, and every chain reached from those (the
    logging chains, ``ufw-not-local`` up to its ``--dst-type LOCAL``
    RETURN) is followed. ``ufw-before-input`` is read up to the bare
    ``-j ufw-user-input`` only; a conditional jump returns and the scan goes
    on. A rule that cannot match TCP to ``port`` (other protocol, other
    destination port, multicast/broadcast destination, INVALID-only state)
    or that only accepts or logs passes. POSTROUTING/OUTPUT/FORWARD and
    chains reached only from them (a VPN guide's MASQUERADE) never see it.
    """
    prefix = "ufw6-" if ipv6 else "ufw-"
    head, user, not_local = prefix + "before-input", prefix + "user-input", prefix + "not-local"
    logging_in = prefix + "before-logging-input"
    log_chains = (prefix + "logging-deny", prefix + "logging-allow")
    chains, policies = table_rules(text)
    for table, chain, policy, raw in policies:
        on_path = chain in IPT_INPUT_BUILTINS.get(table, ()) or chain in IPT_OUTPUT_BUILTINS.get(table, ())
        if on_path and policy.upper() not in ("-", "ACCEPT"):
            return raw

    def shown(table: str, raw: str) -> str:
        return raw if table == "filter" else "*" + table + " " + raw

    def walk(table: str, chain: str, kind: str, seen: frozenset, reply: bool = False, end: str = user) -> str | None:
        if (table, chain) in seen:
            return None
        seen = seen | {(table, chain)}
        for raw, body in chains.get((table, chain), []):
            if not iptables_rule_reaches(body, port, reply):
                continue
            target, goto = iptables_target(body)
            if goto:
                return shown(table, raw)
            if kind == "head" and target == end:
                if body in (["-j", end], ["--jump", end]):
                    return None
                continue
            if target in IPT_PASS_TARGETS or target == "":
                continue
            if table == "filter" and (target in log_chains or (kind == "head" and target == not_local and not reply)):
                found = walk(table, target, "sub", seen, reply)
                if found:
                    return found
                continue
            if target == "RETURN":
                if chain == not_local and "!" not in body:
                    values = [body[i + 1] for i, item in enumerate(body[:-1]) if item == "--dst-type"]
                    if values and all("LOCAL" in value.upper().split(",") for value in values):
                        return None
                # Back to the caller; from a non-filter built-in, its ACCEPT policy.
                if kind in ("sub", "logging") or (kind == "builtin" and table != "filter"):
                    continue
            return shown(table, raw)
        return None

    for table, builtins in IPT_INPUT_BUILTINS.items():
        for chain in builtins:
            found = walk(table, chain, "builtin", frozenset())
            if found:
                return found
    found = walk("filter", logging_in, "logging", frozenset())
    if found:
        return found
    # ufw itself jumps to the logging chains (logged allows, log levels),
    # so a rule there counts even if no before-rule leads to it.
    for chain in log_chains:
        found = walk("filter", chain, "sub", frozenset())
        if found:
            return found
    found = walk("filter", head, "head", frozenset())
    if found:
        return found
    # The reply path: every SSH packet the server sends back.
    for table, builtins in IPT_OUTPUT_BUILTINS.items():
        for chain in builtins:
            found = walk(table, chain, "builtin", frozenset(), reply=True)
            if found:
                return found
    found = walk("filter", prefix + "before-logging-output", "logging", frozenset(), reply=True)
    if found:
        return found
    return walk("filter", prefix + "before-output", "head", frozenset(), reply=True, end=prefix + "user-output")


def before_output_accepts_replies(text: str, ipv6: bool) -> bool:
    """Whether ufw-before-output still has the stock ESTABLISHED accept.

    Without it, a deny-outgoing policy drops every SSH reply once a reload
    makes the file live.
    """
    chain = ("ufw6-" if ipv6 else "ufw-") + "before-output"
    chains, _policies = table_rules(text)
    for _raw, body in chains.get(("filter", chain), []):
        if len(body) == 6 and body[0] == "-m" and body[2] in ("--ctstate", "--state") and body[4:] in (["-j", "ACCEPT"], ["--jump", "ACCEPT"]):
            if body[1] in ("conntrack", "state") and "ESTABLISHED" in body[3].upper().split(","):
                return True
    return False


def ufw_output_policy() -> str:
    """DEFAULT_OUTPUT_POLICY from /etc/default/ufw (ufw's default is ACCEPT)."""
    try:
        text = UFW_DEFAULTS.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "UNKNOWN"
    value = "ACCEPT"
    for line in text.splitlines():
        bare = line.split("#", 1)[0].strip()
        if bare.startswith("DEFAULT_OUTPUT_POLICY="):
            value = bare[len("DEFAULT_OUTPUT_POLICY="):].strip().strip("\"'").upper()
    return value


def ufw_drift(ipv6: bool, port: int) -> list[str]:
    """Package files that decide this session's SSH before the user rules.

    Admission reads only the user tuples. ``before*.rules`` runs first, so a
    custom rule there can drop SSH ahead of them. A file that matches a ufw
    package checksum (dpkg conffile, ucf hashfile or the shipped template)
    is stock; any other file is analysed (``before_rules_blocker``) instead
    of refused, so a VPN NAT block or a Docker edit still admits. after.rules
    runs after the user ACCEPT and never decides. ``IPV6=no`` stops UFW from
    loading the IPv6 user rules, so an IPv6 session cannot be proven at all.
    """
    problems = []
    known_dpkg: dict[str, str] | None = None

    def references(path: Path, name: str) -> set:
        nonlocal known_dpkg
        if known_dpkg is None:
            known_dpkg = dpkg_conffile_md5()
        found = set()
        for table in (known_dpkg, ucf_md5()):
            if str(path) in table:
                found.add(table[str(path)])
        for directory in UFW_TEMPLATE_DIRS:
            if (directory / name).is_file():
                found.add(file_md5(directory / name))
        found.discard(None)
        return found

    # `ufw reload` runs these when executable, and they can run any iptables.
    for script_name in ("before.init", "after.init"):
        script = UFW_ETC / script_name
        try:
            executable = bool(script.stat().st_mode & 0o111)
        except OSError:
            continue
        if executable:
            current = file_md5(script)
            if current is None or current not in references(script, script_name):
                problems.append(script_name + " is executable and not the packaged script; ufw reload runs it, so SSH admission cannot be proven")
    name = "before6.rules" if ipv6 else "before.rules"
    path = UFW_ETC / name
    try:
        data = read_regular(path, 4 * 1024 * 1024)
        text = data.decode("utf-8")
    except (Fail, OSError, UnicodeError):
        problems.append(str(path) + " is unreadable, so SSH admission cannot be proven")
        data = None
    if data is not None:
        current = bytes_md5(data)
        if current is None or current not in references(path, name):
            try:
                blocker = before_rules_blocker(text, port, ipv6)
            except RulesUnparsable as exc:
                problems.append(str(path) + " could not be parsed (line " + str(exc.args[0] if exc.args else 0) + "), so SSH admission cannot be proven")
            else:
                if blocker:
                    shown = blocker if len(blocker) <= 70 else blocker[:67] + "..."
                    problems.append("custom rule in " + name + " blocks SSH port " + str(port) + ": " + shown + "; remove it or allow this client above it")
                elif not before_output_accepts_replies(text, ipv6) and ufw_output_policy() != "ACCEPT":
                    problems.append(name + " lost the ufw-before-output ESTABLISHED accept and outgoing is " + ufw_output_policy() + ", so SSH replies would drop; restore that rule")
    if ipv6:
        try:
            setting = ufw_ipv6_setting(UFW_DEFAULTS.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            setting = ""
        if setting != "yes":
            problems.append("IPV6 is not yes in /etc/default/ufw, so an IPv6 SSH session cannot be admitted")
    return problems


def require_ufw_session_ssh(session_ports: list[int] | None = None) -> None:
    """Refuse before any write when UFW does not already pass this session."""
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    try:
        result = subprocess.run(
            ["ufw", "status", "verbose"],
            capture_output=True,
            timeout=UFW_STATUS_TIMEOUT,
            check=False,
            env=env,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise Fail("ufw_ssh_not_allowed", "ufw status is unknown", False) from None
    text = (result.stdout or b"").decode("utf-8", "replace")
    if result.returncode != 0 or ufw_status_text(text) != "active":
        raise Fail("ufw_ssh_not_allowed", "ufw status is unknown", False)
    endpoint = session_endpoint()
    if endpoint is None:
        raise Fail("ufw_ssh_not_allowed", "SSH session socket is unknown; connect with a plain SSH login (no jump or multiplexed forward) and retry", False)
    client, port, local, peer_port = endpoint
    ipv6 = ipaddress.ip_address(client).version == 6
    path = UFW_USER_FILES[ipv6]
    try:
        rules = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        rules = ""
    drift = ufw_drift(ipv6, port)
    if drift:
        raise Fail("ufw_ssh_not_allowed", drift[0], False)
    verdict = ufw_session_verdict(text, rules, port, client, local, peer_port)
    if verdict == "status":
        raise Fail("ufw_ssh_not_allowed", "ufw status is unknown", False)
    if verdict != "allow":
        reason = UFW_REFUSAL_REASON[verdict].format(port=port)
        raise Fail("ufw_ssh_not_allowed", reason + ufw_allow_advice(client, port, rules), False)


def preflight_firewall() -> None:
    status = ufw_status()
    if status == "unknown":
        raise Fail("ufw_ssh_not_allowed", "ufw status is unknown", False)
    if status == "active":
        require_ufw_session_ssh()


def ufw_block_present() -> bool:
    for path in UFW_USER_FILES:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if any(line == UFW_BEGIN for line in text.splitlines()):
            return True
        if any(ufw_tuple_is_ours(line) for line in text.splitlines()):
            return True
    return False


def write_ufw_user_file(path: Path, ports: list[int], ipv6: bool, udp_ports: list[int] | tuple = ()) -> None:
    current = path.read_text(encoding="utf-8")
    merged = merge_ufw_user_rules(current, ports, ipv6, udp_ports)
    block = ufw_service_block(ports, ipv6, udp_ports)
    if "DROP" in block or "AEGIS_OWN_IN" in block:
        raise Fail("firewall", "drop", True)
    if merged == current:
        return
    mode = path.stat().st_mode & 0o777
    place_file(path, merged.encode("utf-8"), mode, "firewall", True)


def remove_ufw_service_block() -> None:
    changed = False
    for path in UFW_USER_FILES:
        if not path.is_file():
            continue
        try:
            current = path.read_text(encoding="utf-8")
            stripped = strip_ufw_block(current)
        except (OSError, UnicodeError, Fail) as exc:
            REMOVE_WARNINGS.append(str(path) + ": UFW rules not removed: " + (exc.detail if isinstance(exc, Fail) else type(exc).__name__))
            continue
        if any(ufw_tuple_is_ours(line) for line in stripped.splitlines()):
            REMOVE_WARNINGS.append(str(path) + ": unrecognized AEGIS tuple body; rules retained")
        if stripped == current:
            continue
        for line in current.splitlines():
            if ufw_tuple_is_ours(line):
                port = int(line.split()[5])
                proto = line.split()[4]
                equivalent = any(other.startswith("### tuple ###") and other.split()[3:10] == line.split()[3:10] for other in stripped.splitlines())
                if not equivalent:
                    warning = str(path) + ": removing AEGIS allow " + str(port) + "/" + proto + "; no equivalent administrator allow (shared comment may be ambiguous)"
                    if warning not in REMOVE_WARNINGS:
                        REMOVE_WARNINGS.append(warning)
        mode = path.stat().st_mode & 0o777
        try:
            place_file(path, stripped.encode("utf-8"), mode, "firewall", False)
        except (OSError, Fail):
            REMOVE_WARNINGS.append(str(path) + ": UFW rules could not be written")
            continue
        changed = True
    if changed and which("ufw"):
        try:
            subprocess.run(["ufw", "reload"], capture_output=True, timeout=UFW_RELOAD_TIMEOUT, check=False)
        except subprocess.TimeoutExpired:
            REMOVE_WARNINGS.append("ufw reload did not finish; AEGIS rules left the files, run: ufw reload")


def retire_overriding_filter() -> None:
    """Drop a filter whose final DROP would override the administrator's UFW allows."""
    if which("nft"):
        subprocess.run(
            ["nft", "delete", "table", "inet", TABLE],
            capture_output=True, timeout=20, check=False,
        )
    clear_iptables_chain()
    for name in DISTRO_FIREWALL_UNITS:
        dropin = SYSTEMD_DIR / (name + ".d") / "aegis-own.conf"
        if dropin.is_file():
            dropin.unlink()


def reload_retired_filter() -> None:
    """Load the AEGIS filter that ``retire_overriding_filter`` just removed.

    An update from the nft/iptables backend to an active UFW deletes the old
    table before writing UFW. If that write or the reload fails, the old
    table must come back now: the rollback finds its files unchanged and
    would leave every other TCP port open until the unit restarts.
    """
    nft_path = ETC / "firewall.nft"
    nft_bin = shutil.which("nft")
    if nft_path.is_file() and nft_bin:
        subprocess.run([nft_bin, "delete", "table", "inet", TABLE], capture_output=True, timeout=20, check=False)
        subprocess.run([nft_bin, "-f", str(nft_path)], capture_output=True, timeout=20, check=False)
        return
    script = ETC / "firewall.restore"
    if script.is_file():
        subprocess.run(["/bin/sh", str(script)], capture_output=True, timeout=20, check=False)


def ufw_boot_text() -> str:
    ufw_bin = shutil.which("ufw") or "/usr/sbin/ufw"
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        + 'if [ -x "' + ufw_bin + '" ]; then "' + ufw_bin + '" reload; fi\n'
        + f"exec {BIN} installer-egress --config {ETC / 'server.toml'}\n"
    )


def service_ports(ports: list[int], session_ports: list[int]) -> list[int]:
    skip = set(session_ports)
    return [port for port in ports if port not in skip]


def apply_active_ufw(ports: list[int], session_ports: list[int], keep: bool, udp_ports: list[int] | tuple = ()) -> None:
    """UFW is on, so UFW decides. We only allow the relay and enrollment
    ports, and the relay's UDP port when the profile offers enrolled QUIC."""
    service = service_ports(ports, session_ports)
    if not service:
        raise Fail("firewall", "ports", True)
    # Materials admitted the session minutes ago. The reload below makes
    # every rule in these files live, including any an admin changed since,
    # so admit the session again before anything here changes. A refusal
    # leaves the files and the live rules as they were; the rollback it
    # triggers finds nothing of ours to restore and reloads nothing.
    try:
        require_ufw_session_ssh()
    except Fail as exc:
        raise Fail(exc.code, exc.detail, True) from None
    user_rules, user6 = UFW_USER_FILES
    if not user_rules.is_file():
        raise Fail(
            "firewall",
            "UFW is active and has no user.rules",
            True,
        )
    previous = {path: path.read_bytes() for path in (user_rules, user6) if path.is_file()}
    retire_overriding_filter()
    try:
        write_ufw_user_file(user_rules, service, False, udp_ports)
        if user6.is_file():
            write_ufw_user_file(user6, service, True, udp_ports)
        run(["ufw", "reload"], timeout=UFW_RELOAD_TIMEOUT)
    except BaseException as exc:
        # Put back the exact bytes so the rollback has no UFW change of ours to
        # reload. A killed reload may have flushed the live rules: repeat it.
        for path, data in previous.items():
            try:
                if path.read_bytes() != data:
                    place_file(path, data, path.stat().st_mode & 0o777, "firewall", True)
            except (OSError, Fail):
                pass
        reload_retired_filter()
        if isinstance(exc, Fail) and exc.code == "command_failed":
            run(["ufw", "reload"], timeout=UFW_RELOAD_TIMEOUT)
        raise
    script = ETC / "firewall.ufw"
    place_file(script, ufw_boot_text().encode("utf-8"), 0o755, "firewall", True)
    install_firewall_unit("/bin/sh " + str(script), dropins=False)
    if keep:
        arm("firewall", backend="ufw", keep=True)
    else:
        arm("firewall", backend="ufw")


def apply_iptables_chain(ports: list[int], udp_ports: list[int] | tuple = ()) -> None:
    listed = ",".join(str(port) for port in sorted(set(ports)))
    udp_listed = ",".join(str(port) for port in sorted(set(udp_ports)))
    for tool in ("iptables", "ip6tables"):
        if not which(tool):
            continue
        probe = subprocess.run(
            [tool, "-S", "AEGIS_OWN_IN"], capture_output=True, timeout=15, check=False
        )
        if probe.returncode != 0:
            run([tool, "-N", "AEGIS_OWN_IN"], timeout=20)
        else:
            run([tool, "-F", "AEGIS_OWN_IN"], timeout=20)
        run([tool, "-A", "AEGIS_OWN_IN", "-i", "lo", "-j", "ACCEPT"])
        run([tool, "-A", "AEGIS_OWN_IN", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
        run([tool, "-A", "AEGIS_OWN_IN", "-p", "tcp", "-m", "multiport", "--dports", listed, "-j", "ACCEPT"])
        if udp_listed:
            run([tool, "-A", "AEGIS_OWN_IN", "-p", "udp", "-m", "multiport", "--dports", udp_listed, "-j", "ACCEPT"])
        run([tool, "-A", "AEGIS_OWN_IN", "-p", "tcp", "-j", "DROP"])
        jump = subprocess.run(
            [tool, "-C", "INPUT", "-j", "AEGIS_OWN_IN"],
            capture_output=True,
            timeout=15,
            check=False,
        )
        if jump.returncode != 0:
            run([tool, "-I", "INPUT", "1", "-j", "AEGIS_OWN_IN"])


def clear_iptables_chain() -> None:
    for tool, parent in (("iptables", "ufw-before-input"), ("ip6tables", "ufw6-before-input")):
        if not which(tool):
            continue
        for chain in ("INPUT", parent):
            subprocess.run(
                [tool, "-D", chain, "-j", "AEGIS_OWN_IN"],
                capture_output=True,
                timeout=20,
                check=False,
            )
        subprocess.run(
            [tool, "-F", "AEGIS_OWN_IN"], capture_output=True, timeout=20, check=False
        )
        subprocess.run(
            [tool, "-X", "AEGIS_OWN_IN"], capture_output=True, timeout=20, check=False
        )


def apply_firewall(ports: list[int], keep: bool = False, session_ports: list[int] | None = None, udp_ports: list[int] | tuple = ()) -> None:
    """TCP ``ports`` and, for a profile with enrolled QUIC, ``udp_ports``."""
    progress("firewall")
    session = list(session_ports or [])
    status = ufw_status()
    if status == "unknown":
        raise Fail(
            "firewall",
            "ufw status is unknown; cannot tell whether UFW is active",
            True,
        )
    if status == "active":
        apply_active_ufw(ports, session, keep, udp_ports)
        return
    # UFW is off or not installed. The nft table, or the iptables chain,
    # accepts this session's SSH port and the service ports and drops other
    # new TCP. It does not edit UFW's files.
    if which("nft"):
        rules = nft_text(ports, udp_ports)
        path = ETC / "firewall.nft"
        write_exact(path, rules.encode("utf-8"), 0o644)
        os.chmod(path, 0o644)
        # Replace the table. Deleting it first drops our filter for a moment
        # and leaves SSH reachable; it does not install a rule that omits SSH.
        nft_bin = shutil.which("nft")
        if not nft_bin:
            raise Fail("tool_missing", "nft", True)
        subprocess.run(
            [nft_bin, "delete", "table", "inet", TABLE],
            capture_output=True,
            timeout=20,
            check=False,
        )
        run([nft_bin, "-f", str(path)], timeout=20)
        loader = ETC / "firewall.load"
        place_file(loader, nft_boot_text(nft_bin, path).encode("utf-8"), 0o755, "firewall", True)
        install_firewall_unit("/bin/sh " + str(loader))
        if keep:
            arm("firewall", backend="nft", keep=True)
        else:
            arm("firewall", backend="nft")
        return
    if not which("iptables"):
        raise Fail("tool_missing", "nft or iptables", True)
    apply_iptables_chain(ports, udp_ports)
    script = ETC / "firewall.restore"
    write_exact(script, iptables_restore_text(ports, udp_ports).encode("utf-8"), 0o755)
    os.chmod(script, 0o755)
    install_firewall_unit("/bin/sh " + str(script))
    if keep:
        arm("firewall", backend="iptables", keep=True)
    else:
        arm("firewall", backend="iptables")

def publish_service_files() -> None:
    """The registry lock must be owned by root, because that is who writes it.

    The relay reads the registry and certificates through the shared group.
    Its own server key is mode 0600 and owned by the relay user: inner TLS
    rejects a group-readable key. The CA key and the authority's key copy stay
    mode 0600 root, which secret_file::read requires and which the relay user
    cannot open.
    Only the snapshot, floor and lock are reader artifacts. Private registry
    sidecars and unexpected prefix matches must keep their existing custody.
    """
    os.chmod(ROOT, ROOT_MODE)
    shutil.chown(ROOT, "root", SHARE_GROUP)
    if ROOT.exists():
        for name in ("registry.json", "registry.json.floor", "registry.json.lock"):
            path = ROOT / name
            if path.is_file():
                chown(path, "root", SHARE_GROUP, 0o640)
    preserving = (load_journal() or {}).get("decision") == "update"
    for name, mode, user, group in (
        ("server-key.pem", 0o600, RELAY_USER, RELAY_USER),
        ("server.pem", 0o640, "root", SHARE_GROUP),
        ("ca.pem", 0o640, "root", SHARE_GROUP),
        ("authority-key.pem", 0o600, "root", "root"),
        ("ca-key.pem", 0o600, "root", "root"),
        ("server.toml", 0o640, "root", SHARE_GROUP),
        ("authority.toml", 0o600, "root", "root"),
    ):
        if preserving and name in ("server.toml", "authority.toml"):
            # L's P0 includes exact modes/group as well as bytes; never normalize.
            continue
        path = ETC / name
        if path.is_file():
            chown(path, user, group, mode)


def pem_private_key(data: bytes) -> bool:
    text = data.strip()
    return text.startswith(b"-----BEGIN ") and b"PRIVATE KEY-----" in text and text.endswith(b"-----")


def copy_authority_key() -> None:
    source = read_regular(ETC / "server-key.pem", 65536)
    if not pem_private_key(source):
        raise Fail("certs_missing", "server-key.pem is empty or damaged; remove the server and install again", True)
    target = ETC / "authority-key.pem"
    durable_replace(target, source, 0o600)
    chown(target, "root", "root", 0o600)
    fsync_files(ETC, ("authority-key.pem",))


def key_bytes(name: str) -> bytes:
    try:
        return read_regular(ETC / name, 65536)
    except Fail:
        return b""


def repair_authority_key() -> bool:
    # The authority key is a never-rotated copy of server-key.pem; reuse
    # (install/invite again) restores it (a 0.3.52 power cut left it empty).
    current, source = key_bytes("authority-key.pem"), key_bytes("server-key.pem")
    if (current == source and pem_private_key(current)) or not pem_private_key(source):
        return False  # intact, or nothing to restore from: the old path reports it
    copy_authority_key()
    return True


def init_registry() -> None:
    registry = ROOT / "registry.json"
    if not registry.exists():
        run([str(BIN), "device", "--registry", str(registry), "init"], timeout=30)
    run([
        str(BIN), "device", "--registry", str(registry),
        "refresh-registry", "--ttl-secs", "3600",
    ], timeout=30)
    publish_service_files()


def unit_tail(name: str) -> str:
    result = subprocess.run(
        ["journalctl", "-u", name, "-n", "12", "--no-pager", "-o", "cat"],
        capture_output=True, timeout=15, check=False,
    )
    lines = []
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        text = line.strip()
        if text and not text.startswith("▌"):
            lines.append(text)
    return lines[-1] if lines else "no journal"


# systemd reports Type=simple as active at exec. The authority binds only
# after its registry publication (up to 5s), then says READY=1. The unit is
# Type=notify so restart waits for that, and this probe still requires the
# outer enrollment TLS (TLS 1.3, ALPN h2). The probe writes no enrollment
# request, so it cannot consume a one-time invitation.
# Start and the probe run one after the other. 15s was tighter than the
# registry wait on a 1-vCPU VPS, so a fresh install rolled itself back.
AUTHORITY_START_SECONDS = 45
AUTHORITY_READY_SECONDS = 45.0
# systemctl must outlast TimeoutStartSec or it kills a start that systemd
# is still waiting on.
SYSTEMCTL_START_TIMEOUT = 60


def service_is_active(name: str) -> bool:
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "--", name],
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.stdout.decode("utf-8", "replace").strip() == "active"


def tls13_client_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2"])
    return context


def authority_speaks(port: int) -> bool:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return False
    # LibreSSL 2.8, still linked by the macOS system Python, rejects TLS 1.3.
    # The installer itself runs on Ubuntu, whose OpenSSL speaks it. An
    # interpreter that cannot offer the version is not a ready authority.
    try:
        context = tls13_client_context()
    except (AttributeError, OSError, ValueError, ssl.SSLError):
        return False
    try:
        raw = socket.create_connection(("127.0.0.1", port), 1.0)
    except OSError:
        return False
    try:
        raw.settimeout(1.0)
        try:
            tls = context.wrap_socket(raw, server_hostname=None)
        except (OSError, ssl.SSLError):
            return False
        try:
            return tls.selected_alpn_protocol() == "h2"
        finally:
            tls.close()
    finally:
        try:
            raw.close()
        except OSError:
            pass


def wait_until_ready(seconds: float, active, speaks, sleep, now) -> None:
    if seconds <= 0:
        raise Fail("authority_not_ready", "", True)
    deadline = now() + seconds
    while True:
        ready = False
        try:
            ready = bool(active()) and bool(speaks())
        except (OSError, subprocess.TimeoutExpired):
            ready = False
        if ready:
            return
        if now() >= deadline:
            raise Fail("authority_not_ready", "", True)
        pause = min(0.25, deadline - now())
        if pause <= 0:
            raise Fail("authority_not_ready", "", True)
        sleep(pause)


def wait_for_authority(port: int) -> None:
    checked = public_port(port)
    wait_until_ready(
        AUTHORITY_READY_SECONDS,
        lambda: service_is_active("aegis-own-authority.service"),
        lambda: authority_speaks(checked),
        time.sleep,
        time.monotonic,
    )


def systemctl_exec(argv: list[str], timeout: int, spawn=None) -> subprocess.CompletedProcess[bytes]:
    """Run systemctl. A timeout is a failed step, not an uncaught traceback."""
    if spawn is None:
        spawn = subprocess.run
    try:
        return spawn(argv, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        target = argv[-1] if argv else "systemctl"
        raise Fail("command_failed", target + ": TimeoutExpired", True) from None
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise Fail("command_failed", "systemctl: " + reason, True) from None


def restart_services(request: dict, spawn=None) -> None:
    """Restart relay, then authority. A lab fault can fail in the gap."""
    relay = "aegis-own-relay.service"
    authority = "aegis-own-authority.service"
    result = systemctl_exec(
        ["systemctl", "restart", relay], SYSTEMCTL_START_TIMEOUT, spawn
    )
    if result.returncode != 0:
        raise Fail("command_failed", relay + ": " + unit_tail(relay), True)
    # The relay is already executing the new inode. If authority restart
    # fails and `started` was not armed yet, rollback used to copy the old
    # binary onto that live file and die with ETXTBSY.
    if lab_fault_name(request) == "between-restarts":
        raise Fail("command_failed", authority + ": lab", True)
    result = systemctl_exec(
        ["systemctl", "restart", authority], SYSTEMCTL_START_TIMEOUT, spawn
    )
    if result.returncode != 0:
        raise Fail("command_failed", authority + ": " + unit_tail(authority), True)


def start_units(restart: bool = False, request: dict | None = None, spawn=None) -> None:
    progress("services")
    # Armed before the first enable or restart. A failure in the middle
    # still stops the units before rollback replaces the binary.
    arm("started")
    names = (
        "aegis-own-relay.service",
        "aegis-own-authority.service",
    )
    for name in names:
        argv = ["systemctl", "enable", name]
        if not (restart and name.endswith(".service")):
            argv.append("--now")
        result = systemctl_exec(argv, SYSTEMCTL_START_TIMEOUT, spawn)
        if result.returncode != 0:
            raise Fail("command_failed", name + ": " + unit_tail(name), True)
    if restart:
        restart_services(request or {}, spawn)
    for name in ("aegis-own-relay.service", "aegis-own-authority.service"):
        result = systemctl_exec(["systemctl", "is-active", name], 20, spawn)
        state = result.stdout.decode("utf-8", "replace").strip()
        if state != "active":
            raise Fail("service_not_active", name + ": " + unit_tail(name), True)


def shred(path: Path) -> None:
    if not path.is_file():
        return
    size = path.stat().st_size
    fd = os.open(path, os.O_WRONLY)
    try:
        os.write(fd, b"\0" * size)
        os.fsync(fd)
    finally:
        os.close(fd)
    path.unlink()
    fsync_directory(path.parent)


def issue_invite(device_id: str, digest: str) -> None:
    progress("invite")
    device_id = require_device_id(device_id)
    registry = ROOT / "registry.json"
    try:
        result = subprocess.run([
            str(BIN), "device", "--registry", str(registry), "register-invite-hash", "--device-id", device_id,
        ], input=digest.encode("ascii"), capture_output=True, timeout=30, check=False)
        if result.returncode != 0:
            raise Fail("invite", next((item for item in ("device registry transaction busy", "registry rollback or same-generation equivocation rejected") if item.encode() in result.stderr + result.stdout), "hash-only registration failed; matching server required"), True)
    finally:
        publish_service_files()


def write_state(payload: dict) -> None:
    data = {
        "advertise": payload["advertise"],
        "binary_sha256": payload["binary_sha256"],
        "enroll_port": payload["enroll_port"],
        "enroll_public_port": payload.get("enroll_public_port", payload["enroll_port"]),
        "product_mode": payload["product_mode"],
        "profile_sha256": payload["digest"],
        "quic": bool(payload.get("quic", False)),
        "macos_packet": bool(payload.get("macos_packet", False)),
        "relay_port": payload["relay_port"],
        "schema": "aegis-own-v1",
        "registry_format": payload.get("registry_format", REGISTRY_FORMAT),
    }
    write_exact(STATE, json.dumps(data, sort_keys=True).encode("utf-8"), 0o644)
    os.chmod(STATE, 0o644)
    shutil.chown(STATE, "root", "root")


def reuse_error(exc: Fail) -> Fail:
    """Reuse does not change the server. A failure must not roll it back."""
    return Fail(exc.code, exc.detail, False)


def commit_reuse(request: dict) -> None:
    journal = load_journal()
    if journal_committed(journal):
        recover_committed_state(journal)
        shred(JOURNAL)
    if not STATE.is_file():
        raise Fail("not_installed", "reuse", False)
    if repair_authority_key():
        # Stopped with exit 78 or still looping on the old key: start it again.
        systemctl_exec(["systemctl", "reset-failed", "aegis-own-authority.service"], 30)
        run(["systemctl", "restart", "aegis-own-authority.service"], timeout=SYSTEMCTL_START_TIMEOUT)
    for name in ("aegis-own-relay.service", "aegis-own-authority.service"):
        # Shorter than TimeoutStartSec, systemctl killed a start systemd was
        # still waiting on and reuse reported a failure for a live server.
        run(["systemctl", "start", name], timeout=SYSTEMCTL_START_TIMEOUT)
    state = json.loads(STATE.read_text(encoding="utf-8"))
    wait_for_authority(state.get("enroll_port", 0))
    if request.get("defer_invitation") is not True:
        issue_invite(request["device_id"], request["invitation_sha256"])
        if request.get("device_name"):
            try:
                run([str(BIN), "own-server", "name-device", "--device-id", request["device_id"], "--name", request["device_name"]], timeout=30)
            except Fail:
                emit({"ok": False, "invitation_cancelled": cancel_unused_invitation(request)})
                return
        run(["systemctl", "enable", "--now", "--", "aegis-own-registry-refresh.timer"], timeout=SYSTEMCTL_START_TIMEOUT, rollback=False, detail="device policy expires in one hour without the registry refresh timer")
    profile = (BUNDLE / "bundle.json").read_bytes()
    ca = (ETC / "ca.pem").read_bytes()
    emit({
        "advertise": state.get("advertise", ""),
        "ca_pem_b64": base64.b64encode(ca).decode("ascii"),
        "decision": "reuse",
        "device_id": request["device_id"],
        "digest": state.get("profile_sha256", ""),
        "enroll_port": state.get("enroll_public_port", state.get("enroll_port", 0)),
        "invitation_sha256": request.get("invitation_sha256", ""),
        "ok": True,
        "product_mode": state.get("product_mode", ""),
        "profile_b64": base64.b64encode(profile).decode("ascii"),
        "relay_port": state.get("relay_port", 0),
    })


def commit(request: dict) -> None:
    if request.get("defer_invitation") is not True and not re.fullmatch(r"[0-9a-f]{64}", str(request.get("invitation_sha256", ""))):
        raise Fail("invite", "hash-only protocol required; upgrade the installer", False)
    require_root()
    decision = request["decision"]
    if decision == "reuse":
        # Reuse may recover state.json and start units: announce it first.
        progress("apply")
        try:
            commit_reuse(request)
        except Fail as exc:
            raise reuse_error(exc) from None
        except Exception as exc:
            detail = type(exc).__name__
            raise reuse_error(Fail("command_failed", detail, False)) from None
        return
    require_run_owner(request)
    # The client's line between "stopped, nothing changed" and "outcome
    # unknown". Nothing above writes a file or runs a child; everything
    # below may. Keep it right before the first change.
    progress("apply")
    if decision == "update":
        snapshot_update_files()
    profile = base64.b64decode(request["profile_b64"], validate=True)
    if len(profile) > 65536 or b"PRIVATE KEY" in profile:
        raise Fail("profile", "refused", True)
    ca = (ETC / "ca.pem").read_bytes()
    parts = [
        ("bundle.json", profile),
        ("outer-ca.pem", ca),
        ("inner-ca.pem", ca),
        ("device-ca.pem", ca),
    ]
    digest = profile_digest(parts)
    if digest != request["digest"]:
        raise Fail("digest_mismatch", "profile", True)
    relay_port = public_port(request["relay_port"])
    enroll_port = public_port(request["enroll_port"])
    # Before the bundle is written: a carrier program this server cannot
    # serve is refused, and a QUIC profile decides the UDP listener and rule.
    quic_port = profile_quic_port(profile, str(request.get("advertise", "")), relay_port)
    macos_packet = profile_macos_packet(profile)
    if decision == "update":
        run([str(BIN), "own-server", "owner-update-preserve", "--profile-sha256", digest], timeout=30)
        # Read-only derivation for the retained profile; no transport is enabled.
        network = json.loads(run([str(BIN), "installer-enrollment", "plan", "--profile", str(BUNDLE / "bundle.json"), "--port", str(enroll_port)], timeout=30))
    else:
        BUNDLE.mkdir(parents=True, exist_ok=True)
        for name, data in parts:
            write_exact(BUNDLE / name, data, 0o644)
            os.chmod(BUNDLE / name, 0o644)
        copy_authority_key()
        network = json.loads(run([str(BIN), "installer-enrollment", "plan", "--profile", str(BUNDLE / "bundle.json"), "--port", str(enroll_port)], timeout=30))
        wire_transport = run([str(BIN), "installer-wire-transport", "--profile", str(BUNDLE / "bundle.json"), "--authority-port", str(enroll_port)], timeout=30).decode("utf-8")
        write_exact(ETC / "server.toml", server_toml(relay_port, quic_port, request["advertise"], wire_transport).encode(), 0o640)
        write_exact(ETC / "authority.toml", authority_toml(enroll_port, digest).encode(), 0o600)
    init_registry()
    run([str(BIN), "--config", str(ETC / "server.toml"), "config-check"], timeout=30)
    run([str(BIN), "enrollment", "check", "--config", str(ETC / "authority.toml")], timeout=30)
    write_units(
        relay_port,
        enroll_port,
        request["decision"] == "install",
        network["authority_sandbox"], network["refresh_sandbox"],
    )
    if lab_fault_armed(request):
        raise Fail("lab_fault", "after-units", True)
    if lab_fault_name(request) == "hold-before-restart":
        hold_for_lab_enrollment()
    session = ssh_ports(public_port(request["ssh_port"]))
    ports = list(session)
    ports.extend(network["public_ports"])
    already = firewall_present()
    if should_refresh_firewall(decision, already):
        apply_firewall(
            ports,
            keep=firewall_keep(decision, already),
            session_ports=session,
            udp_ports=[quic_port] if quic_port is not None else [],
        )
        run([str(BIN), "installer-egress", "--config", str(ETC / "server.toml"), "--record-install"], timeout=30)
    publish_service_files()
    start_units(restart=decision == "update", request=request)
    if lab_fault_name(request) == "authority-silent":
        raise Fail("authority_not_ready", "lab", True)
    wait_for_authority(enroll_port)
    os.sync()  # unit links and child-written files reach disk before "installed"
    payload = {
        "advertise": request["advertise"],
        "binary_sha256": request["binary_sha256"],
        "digest": digest,
        "enroll_port": enroll_port,
        "enroll_public_port": network["public_enroll_port"],
        "product_mode": request["product_mode"],
        "quic": quic_port is not None,
        "macos_packet": macos_packet,
        "relay_port": relay_port,
        "registry_format": request.get("registry_format", REGISTRY_FORMAT),
        "run_id": request["run_id"],
    }
    # Before write_state. A crash after the new hash is stored, but before
    # the journal is shredded, must not look like a failed update.
    arm("committed", state=payload)
    try:
        finish_commit(payload, {
            "advertise": request["advertise"],
            "ca_pem_b64": base64.b64encode(ca).decode("ascii"),
            "decision": decision,
            "device_id": request["device_id"],
            "digest": digest,
            "enroll_port": payload["enroll_public_port"],
            "invitation_sha256": "",
            "ok": True,
            "product_mode": request["product_mode"],
            "profile_b64": base64.b64encode(profile).decode("ascii"),
            "relay_port": payload["relay_port"],
        })
    except Exception as exc:
        # Never report a delivery/cleanup failure as an unapplied update or
        # roll back an already applied server (invitation issuance is later).
        raise Fail("commit_applied", type(exc).__name__ + "; reuse to obtain a new invitation", False) from None


def cancel_unused_invitation(request: dict) -> bool:
    # Only a client-generated ID whose bearer has NEVER left the local process.
    if request.get("auto_created") is not True:
        return False
    args = [str(BIN), "device", "--registry", str(ROOT / "registry.json")]
    target = ["--device-id", request["device_id"], "--authority-config", str(ETC / "authority.toml")]
    try:
        selected = json.loads(run(args + ["inspect-cancellation"] + target, timeout=30, rollback=False))
        t = selected["target"]
        absent = ("expected_published_certificate_sha256", "authenticated_cancelled_certificate_sha256", "issuance_journal_sha256", "cancellation_intent_sha256")
        if t["device_id"] != request["device_id"] or not all(k in t and t[k] is None for k in absent):
            return False
        # Existing CAS rederives under the registry writer lock BEFORE any write.
        result = json.loads(run(args + ["cancel-selected-enrollment"] + target + ["--selection-sha256", selected["selection_sha256"]], timeout=30, rollback=False))
        return (result["schema"] == "aegis.enrollment-cancellation-outcome.v1" and result["device_id"] == request["device_id"]
                and result["expected_published_certificate_sha256"] is None and result["authenticated_cancelled_certificate_sha256"] is None)
    except (Fail, OSError, ValueError, KeyError, TypeError):
        return False


def finish_commit(payload: dict, response: dict) -> None:
    write_state(payload)
    # Shred only this run's journal (the run lock makes another one here
    # unexpected, but never destroy a journal this run did not claim).
    journal = load_journal()
    if JOURNAL.exists() and isinstance(journal, dict) and journal.get("run_id") == payload.get("run_id"):
        shred(JOURNAL)
    staging = ROOT / "previous-files"
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    emit(response)


def recover_committed_state(journal: dict) -> None:
    """Write back the state of an earlier update that reached ``committed``.

    Its own failure is ``state_recovery_failed``, never ``commit_applied``:
    this run applied nothing. The client would otherwise report the current
    update as installed while the earlier configuration keeps running, and
    every retry would stop at the same full or read-only disk. The journal
    stays, so a retry after freeing space recovers the same state.
    """
    state = committed_state(journal)
    if state is not None:
        try:
            write_state(state)
        except Exception as exc:
            reason = getattr(exc, "strerror", None) or type(exc).__name__
            raise Fail("state_recovery_failed", "state.json: " + reason, False) from None


def firewall_present() -> bool:
    if ufw_block_present():
        return True
    unit_path = SYSTEMD_DIR / FIREWALL_UNIT
    try:
        if "firewall.ufw" in unit_path.read_text(encoding="utf-8"):
            return True
    except OSError:
        pass
    if which("nft"):
        result = subprocess.run(
            ["nft", "list", "table", "inet", TABLE],
            capture_output=True, timeout=15, check=False,
        )
        if result.returncode == 0:
            return True
    if not which("iptables"):
        return False
    result = subprocess.run(
        ["iptables", "-S", "AEGIS_OWN_IN"], capture_output=True, timeout=15, check=False
    )
    return result.returncode == 0


def undo_firewall(backend: str) -> None:
    disarm_firewall_unit()
    remove_ufw_service_block()
    if which("nft"):
        subprocess.run(["nft", "delete", "table", "inet", EGRESS_TABLE], capture_output=True, timeout=20, check=False)
    if which("nft") and backend in ("nft", "ufw", ""):
        subprocess.run(["nft", "delete", "table", "inet", TABLE], capture_output=True, timeout=20, check=False)
    if backend in ("nft", "iptables", "ufw", ""):
        clear_iptables_chain()


def journal_started(journal: dict) -> bool:
    return any(step.get("step") == "started" for step in journal.get("armed", []))


def firewall_kept(step: dict) -> bool:
    return step.get("step") == "firewall" and bool(step.get("keep"))


def rollback_code() -> str:
    """A failed update leaves the previous server; a failed install does not."""
    return "update_rollback_failed" if STATE.is_file() else "rollback_failed"


def rollback_error(exc: BaseException) -> tuple[str, str]:
    code = rollback_code()
    if isinstance(exc, Fail):
        if exc.code in ("update_registry_incompatible", "legacy_journal", "commit_applied", "state_recovery_failed", "busy", "run_superseded"):
            return exc.code, exc.detail
        detail = exc.detail or exc.code
        return code, detail[:180]
    lines = str(exc).splitlines()
    line = lines[-1][:140] if lines else ""
    detail = type(exc).__name__
    if line:
        detail = detail + ": " + line
    return code, detail[:180]


def place_file(dest: Path, data: bytes, mode: int, failure: str, rollback: bool) -> None:
    """Write a new inode and rename it over dest. In-place writes return ETXTBSY."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    temporary = dest.parent / (dest.name + "." + os.urandom(4).hex())
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            view = memoryview(data)
            offset = 0
            while offset < len(view):
                wrote = os.write(fd, view[offset:])
                if wrote <= 0:
                    raise OSError("short write")
                offset += wrote
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(temporary, mode)
        if os.geteuid() == 0:
            shutil.chown(temporary, "root", "root")
        os.replace(temporary, dest)
        fsync_directory(dest.parent)
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        reason = exc.strerror or type(exc).__name__
        raise Fail(failure, "restore: " + reason, rollback) from None


def sha256_hex(value: object) -> str:
    if not isinstance(value, str) or len(value) != 64:
        return ""
    if any(ch not in "0123456789abcdef" for ch in value):
        return ""
    return value


def read_backup(path: Path, code: str) -> bytes:
    if not path.is_file() or path.is_symlink():
        raise Fail(code, "backup", False)
    try:
        return read_regular(path, 128 * 1024 * 1024)
    except Fail as exc:
        raise Fail(code, exc.detail or "backup", False) from None


def require_registry_compatible(incoming: str, state: dict) -> None:
    # Compatibility epoch, not merely the top-level JSON version. Any new
    # field rejected by an older deny_unknown_fields reader must bump it.
    if incoming != state.get("registry_format", "aegis-device-registry-v2"):
        raise Fail("update_registry_incompatible", "registry format change requires explicit migration", False)


def require_modern_journal(journal: dict) -> None:
    for step in journal.get("armed", []):
        if not isinstance(step, dict):
            continue
        if step.get("step") == "binary" and step.get("backup") and "sha256" not in step:
            raise Fail("legacy_journal", "unverified legacy binary backup; manual recovery or Remove required", False)
        if step.get("step") == "files" and isinstance(step.get("items"), list):
            if any(isinstance(item, dict) and "sha256" not in item for item in step["items"]):
                raise Fail("legacy_journal", "unverified legacy file backups; manual recovery or Remove required", False)


def verify_saved_backups(journal: dict) -> None:
    """Check every backup before rollback stops a unit or writes a file."""
    code = rollback_code()
    require_modern_journal(journal)
    armed = journal.get("armed", [])
    if not isinstance(armed, list):
        raise Fail(code, "files", False)
    for step in armed:
        if not isinstance(step, dict):
            raise Fail(code, "files", False)
        kind = step.get("step")
        if kind == "binary" and step.get("backup"):
            expected = sha256_hex(step.get("sha256"))
            if not expected:
                raise Fail(code, "binary hash", False)
            data = read_backup(Path(str(step.get("backup"))), code)
            if hashlib.sha256(data).hexdigest() != expected:
                raise Fail(code, "binary hash", False)
        elif kind == "files":
            items = step.get("items")
            if not isinstance(items, list):
                raise Fail(code, "files", False)
            for item in items:
                if not isinstance(item, dict):
                    raise Fail(code, "files", False)
                expected = sha256_hex(item.get("sha256"))
                if not expected:
                    raise Fail(code, "backup", False)
                data = read_backup(Path(str(item.get("backup", ""))), code)
                if hashlib.sha256(data).hexdigest() != expected:
                    raise Fail(code, "backup", False)


def restore_binary_file(backup: Path, expected: str) -> None:
    """Put the backed-up binary back. ``expected`` is the hash recorded with the backup."""
    code = rollback_code()
    recorded = sha256_hex(expected)
    if not recorded:
        raise Fail(code, "binary hash", False)
    try:
        data = read_regular(backup, 128 * 1024 * 1024)
    except Fail as exc:
        raise Fail(code, exc.detail or "binary", False) from None
    if hashlib.sha256(data).hexdigest() != recorded:
        raise Fail(code, "binary hash", False)
    place_file(BIN, data, 0o755, code, False)
    try:
        restored = read_regular(BIN, 128 * 1024 * 1024)
    except Fail as exc:
        raise Fail(code, exc.detail or "binary", False) from None
    if hashlib.sha256(restored).hexdigest() != recorded:
        raise Fail(code, "binary hash", False)


def update_paths() -> list[Path]:
    """Files an update replaces. Each is copied before the first write.

    The device registry is not copied. The update touches it only through
    ``refresh-registry``; the package compatibility epoch must stay unchanged,
    and rollback checks the restored reader before starting units. A snapshot
    from the start of commit would drop devices the old authority enrolled
    while the update was still running, and it would move the floor backwards.
    """
    paths = [
        ETC / "server.toml",
        ETC / "authority.toml",
        ETC / "authority-key.pem",
        ETC / "firewall.nft",
        ETC / "firewall.load",
        ETC / "egress.enabled",
        ETC / "firewall.restore",
        ETC / "firewall.ufw",
        UFW_USER_FILES[0],
        UFW_USER_FILES[1],
        BUNDLE / "bundle.json",
        BUNDLE / "outer-ca.pem",
        BUNDLE / "inner-ca.pem",
        BUNDLE / "device-ca.pem",
        SYSTEMD_DIR / "aegis-own-relay.service",
        SYSTEMD_DIR / "aegis-own-authority.service",
        SYSTEMD_DIR / "aegis-own-registry-refresh.service",
        SYSTEMD_DIR / "aegis-own-registry-refresh.timer",
        SYSTEMD_DIR / FIREWALL_UNIT,
    ]
    for name in DISTRO_FIREWALL_UNITS:
        paths.append(SYSTEMD_DIR / (name + ".d") / "aegis-own.conf")
    return paths


def snapshot_update_files() -> None:
    if not STATE.is_file():
        return
    staging = ROOT / "previous-files"
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True, exist_ok=True)
    os.chmod(staging, 0o700)
    items = []
    for path in update_paths():
        if not path.is_file() or path.is_symlink():
            continue
        try:
            data = read_regular(path, 32 * 1024 * 1024)
        except Fail as exc:
            raise Fail("command_failed", exc.detail or path.name, True) from None
        mode = path.stat().st_mode & 0o777
        digest = hashlib.sha256(data).hexdigest()
        backup = staging / f"{len(items):02d}-{path.name}"
        place_file(backup, data, 0o600, "command_failed", True)
        items.append({
            "path": str(path),
            "backup": str(backup),
            "mode": mode,
            "sha256": digest,
        })
    if items:
        arm("files", items=items)


def reapply_firewall(reload_ufw: bool = True) -> None:
    """Load the firewall files restore just put back, including UFW.

    A failed update may have moved only the UFW allows onto the new ports.
    Reloading the restored user.rules puts the live rules back. When the
    restored unit is the UFW one, the nft table stays unloaded. UFW is
    reloaded only when a UFW file was actually restored: a reload would
    also make live any admin edit that admission refused.
    """
    if which("nft"):
        subprocess.run(["nft", "delete", "table", "inet", EGRESS_TABLE], capture_output=True, timeout=20, check=False)
    unit_path = SYSTEMD_DIR / FIREWALL_UNIT
    try:
        unit_text = unit_path.read_text(encoding="utf-8")
    except OSError:
        unit_text = ""
    ufw_backend = "firewall.ufw" in unit_text
    if not ufw_backend:
        nft_path = ETC / "firewall.nft"
        if nft_path.is_file() and which("nft"):
            subprocess.run(
                ["nft", "delete", "table", "inet", TABLE],
                capture_output=True, timeout=20, check=False,
            )
            result = subprocess.run(
                ["nft", "-f", str(nft_path)],
                capture_output=True, timeout=20, check=False,
            )
            if result.returncode != 0:
                raise Fail(rollback_code(), "firewall", False)
        else:
            script = ETC / "firewall.restore"
            if script.is_file():
                result = subprocess.run(
                    ["/bin/sh", str(script)],
                    capture_output=True, timeout=20, check=False,
                )
                if result.returncode != 0:
                    raise Fail(rollback_code(), "firewall", False)
    if (ETC / "egress.enabled").is_file():
        result = subprocess.run([str(BIN), "installer-egress", "--config", str(ETC / "server.toml")], capture_output=True, timeout=30, check=False)
        if result.returncode != 0:
            raise Fail(rollback_code(), "egress guard", False)
    if reload_ufw and (ufw_backend or ufw_status() == "active"):
        script = ETC / "firewall.ufw"
        if script.is_file():
            argv = ["/bin/sh", str(script)]
        elif which("ufw"):
            argv = ["ufw", "reload"]
        elif ufw_backend:
            raise Fail(rollback_code(), "firewall", False)
        else:
            return
        result = subprocess.run(argv, capture_output=True, timeout=UFW_RELOAD_TIMEOUT, check=False)
        if result.returncode != 0:
            raise Fail(rollback_code(), "firewall", False)


def restore_saved_files(items: object, firewall_applied: bool = True) -> None:
    """Put back the update snapshot, writing only files that differ.

    ``firewall_applied`` is whether this run armed its firewall step. Until
    then the UFW user files are not ours: ``apply_active_ufw`` restores
    its own bytes on failure, and a snapshot from minutes earlier would
    overwrite an admin edit made since and reload it.
    """
    if not isinstance(items, list):
        raise Fail(rollback_code(), "files", False)
    touched_firewall = False
    touched_ufw = False
    touched_units = False
    for item in items:
        if not isinstance(item, dict):
            raise Fail(rollback_code(), "files", False)
        path = Path(str(item.get("path", "")))
        backup = Path(str(item.get("backup", "")))
        if not backup.is_file() or backup.is_symlink():
            raise Fail(rollback_code(), "backup", False)
        try:
            data = read_regular(backup, 32 * 1024 * 1024)
        except Fail as exc:
            raise Fail(rollback_code(), exc.detail or "backup", False) from None
        mode = item.get("mode", 0o644)
        if isinstance(mode, bool) or not isinstance(mode, int) or not 0 <= mode <= 0o777:
            mode = 0o644
        if path.name in ("user.rules", "user6.rules") and not firewall_applied:
            continue
        try:
            unchanged = read_regular(path, 32 * 1024 * 1024) == data and (path.stat().st_mode & 0o777) == mode
        except (Fail, OSError):
            unchanged = False
        if unchanged:
            continue
        place_file(path, data, mode, rollback_code(), False)
        if path.name in ("user.rules", "user6.rules", "firewall.ufw"):
            touched_ufw = True
        if path.name in (
            "firewall.nft",
            "firewall.load",
            "egress.enabled",
            "firewall.restore",
            "firewall.ufw",
            "user.rules",
            "user6.rules",
        ):
            touched_firewall = True
        if path.suffix in (".service", ".timer") or path.name.endswith(".conf"):
            touched_units = True
    try:
        publish_service_files()
    except (OSError, LookupError) as exc:
        reason = getattr(exc, "strerror", None) or type(exc).__name__
        raise Fail(rollback_code(), reason, False) from None
    if touched_units:
        subprocess.run(
            ["systemctl", "daemon-reload"],
            capture_output=True, timeout=DAEMON_RELOAD_TIMEOUT, check=False,
        )
    if touched_firewall:
        reapply_firewall(reload_ufw=touched_ufw)


def rollback_actions(journal: dict, state_exists: bool) -> list[str]:
    """What rollback does to a server that may already be running.

    The self-test replays this. ``rollback`` uses the same predicates:
    a finished install this run did not start is left running, a kept
    firewall is not deleted, and a restarted server must come back active.
    Backups are checked before the stop. A committed journal is finished.
    """
    if journal_committed(journal):
        return ["keep-committed"]
    actions = []
    if state_exists:
        actions.append("verify-backups")
    started = journal_started(journal)
    if started:
        actions.append("stop-units")
    for step in reversed(journal.get("armed", [])):
        kind = step.get("step")
        if kind == "firewall":
            actions.append("keep-firewall" if firewall_kept(step) else "undo-firewall")
        elif kind == "files" and state_exists:
            actions.append("restore-files")
        elif kind == "binary" and step.get("backup") and state_exists:
            actions.append("restore-binary")
    if not state_exists:
        actions.append("teardown")
    elif started:
        actions.append("start-units")
        actions.append("require-active")
    return actions


def systemctl_quiet(argv: list[str], timeout: int, spawn=None) -> subprocess.CompletedProcess[bytes]:
    """Best-effort systemctl. Rollback still has to say whether the units came back."""
    if spawn is None:
        spawn = subprocess.run
    try:
        return spawn(argv, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return subprocess.CompletedProcess(argv, 1, b"", b"")


def unit_reports_active(name: str, spawn=None) -> bool:
    if spawn is None:
        return service_is_active(name)
    result = systemctl_quiet(["systemctl", "is-active", "--", name], 10, spawn)
    return result.stdout.decode("utf-8", "replace").strip() == "active"


def maintain_private_registry(binary: Path, spawn=None) -> None:
    if not PRIVATE_REGISTRY_MAINTENANCE:
        return
    try:
        result = (spawn or subprocess.run)([str(binary), "own-server", "repair-registry-private", "--apply"], capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise Fail("command_failed", "Private registry maintenance could not run; retry explicit owner maintenance.", False) from None
    if result.returncode == 2:
        raise Fail("registry_maintenance_unavailable", "Server version lacks registry maintenance; use a verified newer binary for explicit repair, then retry.", False)
    if result.returncode:
        raise Fail("command_failed", "Private registry maintenance refused; inspect with the explicit local dry-run command.", False)


def check_restored_registry(spawn=None, stopped: bool = False) -> None:
    """The restored binary must read the live registry before any start.

    One retry covers a slow first run on a loaded VPS. After the second
    failure the units stay down (an unverified pair must not start), and
    the message says so when this rollback is what stopped them.
    """
    if spawn is None:
        spawn = subprocess.run
    maintenance = ""
    try:
        maintain_private_registry(BIN, spawn)
    except Fail as exc:
        maintenance = exc.code + "; "
        try:
            print("Recovery maintenance warning: " + exc.code + "; strict restored reader still required.", file=sys.stderr)
        except (OSError, ValueError):
            pass  # Lost diagnostics must not prevent the old validated reader starting.
    argv = [str(BIN), "enrollment", "check", "--config", str(ETC / "authority.toml")]
    reason = ""
    for _attempt in range(2):
        try:
            result = spawn(argv, capture_output=True, timeout=RESTORED_CHECK_TIMEOUT, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            reason = "restored binary check " + type(exc).__name__
            continue
        if result.returncode == 0:
            return
        # Do not expose command output (may contain private config values).
        reason = "restored binary enrollment check exit " + str(result.returncode)
    if stopped:
        reason = "server stopped: " + reason + " twice; retry the update to repeat the rollback"
    raise Fail("update_registry_incompatible", maintenance + reason, False)


def start_restored_units(spawn=None) -> None:
    check_restored_registry(spawn, stopped=True)
    # One transaction; it outlasts the authority's TimeoutStartSec.
    systemctl_quiet(
        ["systemctl", "start", "aegis-own-relay.service", "aegis-own-authority.service", "aegis-own-registry-refresh.timer"],
        timeout=SYSTEMCTL_START_TIMEOUT,
        spawn=spawn,
    )
    down = [
        name
        for name in ("aegis-own-relay.service", "aegis-own-authority.service")
        if not unit_reports_active(name, spawn)
    ]
    if down:
        raise Fail(rollback_code(), ",".join(down), False)


def rollback(spawn=None, *, rooted: bool = True) -> None:
    if rooted:
        require_root()
    journal = load_journal() or {"armed": []}
    if journal_committed(journal):
        recover_committed_state(journal)
        if JOURNAL.exists():
            shred(JOURNAL)
        staging = ROOT / "previous-files"
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        emit({"ok": True, "rolled_back": False, "committed": True})
        return
    # A bad or missing backup must leave the running server up. Stopping
    # first, then failing the hash, is what wedged every later update.
    if STATE.is_file():
        verify_saved_backups(journal)
    steps = list(reversed(journal.get("armed", [])))
    # Only this run's start is undone. Stopping a finished server that has
    # no `started` step leaves the relay down: nothing starts it again.
    started = journal_started(journal)
    if started:
        # One call: systemd stops the four units as one job, so the client's
        # commit limit pays one timeout, not four (rollback_worst_seconds).
        systemctl_quiet(["systemctl", "stop", *UNIT_NAMES], ROLLBACK_STOP_TIMEOUT, spawn)
    restore_error: BaseException | None = None
    try:
        for step in steps:
            kind = step.get("step")
            if kind == "firewall":
                if firewall_kept(step):
                    continue
                undo_firewall(str(step.get("backend", "")))
            elif kind == "units":
                for name in step.get("names", UNIT_NAMES):
                    subprocess.run(["systemctl", "disable", "--now", str(name)], capture_output=True, timeout=30, check=False)
                    path = SYSTEMD_DIR / str(name)
                    if path.exists():
                        path.unlink()
                subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30, check=False)
                subprocess.run(["systemctl", "reset-failed"], capture_output=True, timeout=20, check=False)
            elif kind == "binary":
                backup = step.get("backup")
                if backup and STATE.is_file():
                    restore_binary_file(Path(str(backup)), str(step.get("sha256", "")))
            elif kind == "files" and STATE.is_file():
                restore_saved_files(
                    step.get("items", []),
                    firewall_applied=any(isinstance(item, dict) and item.get("step") == "firewall" for item in steps),
                )
            elif kind == "accounts":
                for user in step.get("users", []):
                    subprocess.run(["userdel", str(user)], capture_output=True, timeout=20, check=False)
                for group in step.get("groups", []):
                    subprocess.run(["groupdel", str(group)], capture_output=True, timeout=20, check=False)
    except Exception as exc:
        restore_error = exc
    if restore_error is None:
        if not STATE.is_file():
            undo_firewall("nft")
            undo_firewall("iptables")
            for name in UNIT_NAMES:
                subprocess.run(["systemctl", "disable", "--now", name], capture_output=True, timeout=20, check=False)
                path = SYSTEMD_DIR / name
                if path.exists():
                    path.unlink()
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=20, check=False)
            for path in (BUNDLE, ETC, OPT, ROOT):
                if path.exists():
                    shutil.rmtree(path, ignore_errors=True)
        elif started:
            try:
                start_restored_units(spawn)
            except Exception as exc:
                restore_error = exc
        elif any(step.get("step") == "binary" for step in steps):
            try:
                check_restored_registry(spawn)
            except Exception as exc:
                restore_error = exc
    if restore_error is not None:
        if isinstance(restore_error, Fail):
            raise restore_error
        code, detail = rollback_error(restore_error)
        raise Fail(code, detail, False) from None
    if JOURNAL.exists():
        shred(JOURNAL)
    staging = ROOT / "previous-files"
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    emit({"ok": True, "rolled_back": True})


def remove_boot_file() -> None:
    """The signed server takes away its own tmpfiles entry, or keeps a foreign one."""
    path = ETC.parent / "tmpfiles.d" / "aegis-own.conf"
    if os.path.lexists(path):
        try:
            done = subprocess.run([str(BIN), "own-server", "remove-boot-file"], capture_output=True, timeout=20, check=False).returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            done = False
        if not done:
            REMOVE_WARNINGS.append(str(path) + ": kept, not the AEGIS boot file or no server left to check it")


def remove() -> None:
    require_root()
    REMOVE_WARNINGS.clear()
    for name in (*UNIT_NAMES, *RUST_LIFECYCLE_UNITS):
        subprocess.run(["systemctl", "disable", "--now", name], capture_output=True, timeout=30, check=False)
        path = SYSTEMD_DIR / name
        if path.exists():
            path.unlink()
    subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=20, check=False)
    subprocess.run(["systemctl", "reset-failed", *UNIT_NAMES, *RUST_LIFECYCLE_UNITS], capture_output=True, timeout=20, check=False)
    remove_boot_file()
    undo_firewall("nft")
    undo_firewall("iptables")
    for path in (ETC, OPT, ROOT):
        shutil.rmtree(path, ignore_errors=True)
    for user in (RELAY_USER, AUTH_USER):
        if user_exists(user):
            subprocess.run(["userdel", user], capture_output=True, timeout=20, check=False)
    if group_exists(SHARE_GROUP):
        subprocess.run(["groupdel", SHARE_GROUP], capture_output=True, timeout=20, check=False)
    emit({"ok": True, "removed": True, "warnings": REMOVE_WARNINGS})


def rollback_plan(journal: dict) -> list[str]:
    """Pure description of undo order. self-test checks it; the VM checks the real undo."""
    order = []
    steps = list(reversed(journal.get("armed", [])))
    for step in steps:
        kind = step.get("step")
        if kind == "started":
            order.append("stop-units")
        elif kind == "firewall":
            order.append("firewall")
        elif kind == "units":
            order.append("units")
        elif kind == "files":
            order.append("restore-files")
        elif kind == "binary" and step.get("backup"):
            order.append("restore-binary")
        elif kind == "certs":
            order.append("certs-with-dirs")
        elif kind == "dirs":
            order.append("dirs")
        elif kind == "accounts":
            order.append("accounts")
    if not any(step.get("step") == "dirs" for step in journal.get("armed", [])) and not journal.get("keep"):
        pass
    return order


def readiness_self_test() -> None:
    """An authority that systemd already calls active, but whose port stays
    silent for N seconds after restart, must be waited out. Readiness is
    service-active and the enrollment protocol. It never redeems."""
    import inspect

    authority = authority_unit_text()
    if "Type=notify\n" not in authority or "NotifyAccess=main\n" not in authority:
        raise SystemExit("authority must wait until its listener is bound")
    if f"TimeoutStartSec={AUTHORITY_START_SECONDS}\n" not in authority:
        raise SystemExit("authority start is not bounded")
    relay = relay_unit_text(443)
    if relay.count("Type=simple\n") != 1 or "Type=notify" in relay:
        raise SystemExit("relay must stay a simple service")
    for function in (commit_reuse, commit):
        source = inspect.getsource(function)
        events = []
        for kind in ("wait_for_authority", "issue_invite"):
            start = 0
            while True:
                at = source.find(kind, start)
                if at < 0:
                    break
                events.append((at, kind))
                start = at + len(kind)
        kinds = [kind for _, kind in sorted(events)]
        expected = ["wait_for_authority", "issue_invite"] if function is commit_reuse else ["wait_for_authority"]
        if kinds != expected:
            raise SystemExit(
                function.__name__ + " issues before the authority answers: " + ",".join(kinds)
            )
    waiter = inspect.getsource(wait_until_ready)
    if "issue_invite" in waiter or "redeem" in waiter:
        raise SystemExit("readiness wait must not redeem")
    speaker = inspect.getsource(tls13_client_context) + inspect.getsource(authority_speaks)
    if "TLSv1_3" not in speaker or '"h2"' not in speaker or "selected_alpn_protocol" not in speaker:
        raise SystemExit("authority probe lost the enrollment protocol")

    class Clock:
        def __init__(self) -> None:
            self.t = 0.0

        def __call__(self) -> float:
            return self.t

        def sleep(self, seconds: float) -> None:
            self.t += seconds

    gap = 3.0
    clock = Clock()

    def active_now() -> bool:
        return True

    def speaks_after_gap() -> bool:
        return clock.t >= gap

    wait_until_ready(8.0, active_now, speaks_after_gap, clock.sleep, clock)
    if clock.t < gap:
        raise SystemExit("wait returned before the restarted authority spoke")
    if clock.t > gap + 0.25:
        raise SystemExit("wait ran past one probe after the authority spoke")

    clock = Clock()

    def active_later() -> bool:
        return clock.t >= gap

    def speaks_immediately() -> bool:
        return True

    wait_until_ready(8.0, active_later, speaks_immediately, clock.sleep, clock)
    if clock.t < gap:
        raise SystemExit("an open port was accepted before the service was active")

    clock = Clock()
    try:
        wait_until_ready(1.0, active_now, lambda: False, clock.sleep, clock)
    except Fail as exc:
        if exc.code != "authority_not_ready" or not exc.rollback:
            raise SystemExit("timeout code " + exc.code) from None
    else:
        raise SystemExit("a silent authority was treated as ready")
    if clock.t < 1.0 or clock.t > 1.25:
        raise SystemExit("authority wait was not bounded: " + str(clock.t))

    junk = socket.socket()
    junk.bind(("127.0.0.1", 0))
    junk.listen(1)
    junk.settimeout(3)
    junk_port = junk.getsockname()[1]

    def accept_junk() -> None:
        try:
            conn, _ = junk.accept()
        except OSError:
            return
        try:
            conn.sendall(b"not-the-enrollment-protocol")
        finally:
            conn.close()

    worker = threading.Thread(target=accept_junk)
    worker.start()
    try:
        if authority_speaks(junk_port):
            raise SystemExit("a plain TCP accept counted as the enrollment protocol")
    finally:
        worker.join(timeout=3)
        junk.close()

    try:
        tls13_client_context()
    except (AttributeError, OSError, ValueError, ssl.SSLError):
        # The race, the invite order, and the plain-TCP refusal already ran.
        # This interpreter cannot open a TLS 1.3 fixture.
        sys.stderr.write("TLS 1.3 fixture skipped: " + ssl.OPENSSL_VERSION + "\n")
        return

    directory = Path(tempfile.mkdtemp(prefix="aegis-own-ready-"))
    try:
        key = directory / "key.pem"
        cert = directory / "cert.pem"
        minted = subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:P-256",
                "-keyout", str(key), "-out", str(cert),
                "-days", "1", "-nodes", "-subj", "/CN=localhost",
            ],
            capture_output=True, check=False,
        )
        if minted.returncode != 0:
            raise SystemExit("readiness certificate")

        def serve(alpn: list[str], ready: threading.Event, stop: threading.Event) -> None:
            server = socket.socket()
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            server.settimeout(3)
            port = server.getsockname()[1]
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.load_cert_chain(cert, key)
            context.set_alpn_protocols(alpn)
            ready.port = port  # type: ignore[attr-defined]
            ready.set()
            try:
                conn, _ = server.accept()
            except OSError:
                server.close()
                return
            try:
                tls = context.wrap_socket(conn, server_side=True)
                tls.settimeout(2)
                try:
                    tls.recv(16)
                except OSError:
                    pass
                tls.close()
            except OSError:
                pass
            finally:
                server.close()
                stop.set()

        for alpn, expect in ((["h2"], True), (["http/1.1"], False)):
            ready = threading.Event()
            stop = threading.Event()
            thread = threading.Thread(target=serve, args=(alpn, ready, stop))
            thread.start()
            if not ready.wait(3):
                raise SystemExit("tls fixture did not bind")
            try:
                heard = authority_speaks(ready.port)  # type: ignore[attr-defined]
            finally:
                stop.wait(3)
                thread.join(timeout=3)
            if heard != expect:
                raise SystemExit("protocol " + ",".join(alpn) + " heard " + str(heard))
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def probe_round_seconds() -> int:
    """How far one readiness probe can run past its deadline.

    ``service_is_active`` blocks on systemctl, then the TLS probe blocks on
    connect and the handshake. A round that starts just before the deadline
    still finishes, so a 45s wait is longer than 45s.
    """
    import inspect

    active = inspect.getsource(service_is_active)
    marker = "timeout="
    at = active.find(marker)
    if at < 0:
        raise SystemExit("is-active has no timeout")
    digits = ""
    for ch in active[at + len(marker):]:
        if ch.isdigit():
            digits += ch
        else:
            break
    active_timeout = int(digits or "0")
    speaks = inspect.getsource(authority_speaks)
    if 'create_connection(("127.0.0.1", port), 1.0)' not in speaks:
        raise SystemExit("tls connect timeout changed; update the commit budget")
    if "settimeout(1.0)" not in speaks:
        raise SystemExit("tls handshake timeout changed; update the commit budget")
    return active_timeout + 1 + 1


def rollback_worst_seconds() -> int:
    """Every timeout a failed update's rollback can sit through, in order.

    One stop of all units, the unit reload after restoring unit files, the
    restored filter (nft delete and load, then UFW status and reload), two
    restored-binary checks, one start of the restored units and the two
    is-active checks. A self-test records a worst-case rollback and holds
    its summed timeouts to this.
    """
    firewall = 20 + 20 + UFW_STATUS_TIMEOUT + UFW_RELOAD_TIMEOUT
    return (
        ROLLBACK_STOP_TIMEOUT
        + DAEMON_RELOAD_TIMEOUT
        + firewall
        + 2 * RESTORED_CHECK_TIMEOUT
        + SYSTEMCTL_START_TIMEOUT
        + 2 * 10
    )


def commit_budget_seconds() -> int:
    """Worst case of one commit exec, including a failed update's rollback.

    The update restart is bounded by TimeoutStartSec. The readiness probe
    can overshoot by one round. Active UFW re-admits the session before its
    reload; a repeated reload replaces the start and the probe. The rollback is ``rollback_worst_seconds``. Registry refresh,
    the config checks and the invitation are the remaining slack.
    """
    return (
        AUTHORITY_START_SECONDS
        + int(AUTHORITY_READY_SECONDS) + probe_round_seconds()
        + UFW_STATUS_TIMEOUT + UFW_PACKAGE_TIMEOUT + UFW_RELOAD_TIMEOUT
        + rollback_worst_seconds()
        + 60
    )


def budget_self_test() -> None:
    """Start, the readiness probe, rollback and the client's commit limit agree."""
    import inspect

    if AUTHORITY_START_SECONDS < 45 or AUTHORITY_READY_SECONDS < AUTHORITY_START_SECONDS:
        raise SystemExit("authority budget is tighter than the registry wait")
    if SYSTEMCTL_START_TIMEOUT <= AUTHORITY_START_SECONDS:
        raise SystemExit("systemctl gives up before systemd")
    started = inspect.getsource(start_units) + inspect.getsource(restart_services)
    if started.count("SYSTEMCTL_START_TIMEOUT") < 3:
        raise SystemExit("start_units does not wait out the authority")
    if "timeout=SYSTEMCTL_START_TIMEOUT" not in (
        inspect.getsource(rollback) + inspect.getsource(start_restored_units)
    ):
        raise SystemExit("rollback does not wait out the restored authority")
    if "timeout=SYSTEMCTL_START_TIMEOUT" not in inspect.getsource(commit_reuse):
        raise SystemExit("reuse start is shorter than TimeoutStartSec")
    install_rs = Path(__file__).resolve().parent.parent / "src" / "install.rs"
    text = install_rs.read_text(encoding="utf-8")
    # Preserve the former 90s work allowance, plus two 20s UFW status calls
    # (status and verbose session admission), the ufw package checksum query
    # and 20s transport/scheduling slack.
    materials_match = re.search(r"OWN_SERVER_MATERIALS_SECONDS: u64 = (\d+)", text)
    if not materials_match or int(materials_match[1]) < 90 + 2 * UFW_STATUS_TIMEOUT + UFW_PACKAGE_TIMEOUT + 20:
        raise SystemExit("materials budget must cover work plus UFW admission (160s)")
    if "timeout=UFW_PACKAGE_TIMEOUT" not in inspect.getsource(dpkg_conffile_md5):
        raise SystemExit("ufw package probe does not use the checked timeout")
    for probe in (ufw_status, require_ufw_session_ssh):
        if "timeout=UFW_STATUS_TIMEOUT" not in inspect.getsource(probe):
            raise SystemExit("UFW probe does not use the checked timeout")
    materials_call = text.split('"materials".into(),', 1)[-1].split('decode_b64', 1)[0]
    if "Duration::from_secs(OWN_SERVER_MATERIALS_SECONDS)" not in materials_call:
        raise SystemExit("materials does not use the checked client budget")
    marker = "OWN_SERVER_COMMIT_SECONDS: u64 = "
    at = text.find(marker)
    if at < 0:
        raise SystemExit("commit budget missing from the client")
    number = ""
    for ch in text[at + len(marker):]:
        if ch.isdigit():
            number += ch
        else:
            break
    commit = int(number or "0")
    need = commit_budget_seconds()
    if commit < need:
        raise SystemExit("commit budget " + str(commit) + "s is under " + str(need) + "s")
    # 180s covered the start and the probe and still died during rollback.
    if commit < 240:
        raise SystemExit("commit budget " + str(commit) + "s does not cover rollback")
    if commit > 600:
        raise SystemExit("commit budget " + str(commit) + "s is not bounded")


def replay_rollback(journal: dict, state_exists: bool, active: set[str], firewall: bool) -> tuple[set[str], bool, str]:
    """Apply ``rollback_actions`` to a server that was already up.

    Starting the relay requires the firewall unit. Without it the start
    does not stick, and rollback has to say so.
    """
    binary = "new"
    for action in rollback_actions(journal, state_exists):
        if action == "stop-units":
            active = set()
        elif action == "undo-firewall":
            firewall = False
        elif action == "restore-binary":
            binary = "backup"
        elif action == "teardown":
            active = set()
            firewall = False
        elif action == "start-units":
            active = {"relay", "authority"} if firewall else set()
        elif action == "require-active":
            if active != {"relay", "authority"}:
                raise Fail("rollback_failed", "units", False)
    return active, firewall, binary


def recovery_self_test() -> None:
    import inspect

    source = inspect.getsource(rollback) + inspect.getsource(start_restored_units)
    if "journal_started" not in source or "firewall_kept" not in source:
        raise SystemExit("rollback drifted from the recovery predicates")
    if "rollback_code" not in source or "rollback_failed" not in inspect.getsource(rollback_code):
        raise SystemExit("rollback does not report units that stayed down")
    if "reuse_error" not in inspect.getsource(commit):
        raise SystemExit("reuse failures can still roll a live server back")
    kept = reuse_error(Fail("authority_not_ready", "", True))
    if kept.rollback or kept.code != "authority_not_ready":
        raise SystemExit("a silent authority on reuse would roll back")
    bad_port = reuse_error(Fail("bad_port", "port", True))
    if bad_port.rollback or bad_port.code != "bad_port":
        raise SystemExit("a bad enroll port on reuse would roll back")
    active, firewall, _binary = replay_rollback({"armed": []}, True, {"relay", "authority"}, True)
    if active != {"relay", "authority"} or not firewall:
        raise SystemExit("failed reuse left the live relay stopped")
    if not firewall_keep("update", True) or firewall_keep("install", True) or firewall_keep("update", False):
        raise SystemExit("firewall keep decision")
    updated = {"armed": [
        {"step": "binary", "backup": "/var/lib/aegis-own/previous-server"},
        {"step": "firewall", "backend": "nft", "keep": True},
        {"step": "started"},
    ]}
    active, firewall, binary = replay_rollback(updated, True, {"relay", "authority"}, True)
    if active != {"relay", "authority"} or not firewall or binary != "backup":
        raise SystemExit("failed update did not bring the old server back")
    removed = {"armed": [
        {"step": "binary", "backup": "/var/lib/aegis-own/previous-server"},
        {"step": "firewall", "backend": "nft"},
        {"step": "started"},
    ]}
    try:
        replay_rollback(removed, True, {"relay", "authority"}, True)
    except Fail as exc:
        if exc.code != "rollback_failed":
            raise SystemExit("missing firewall code " + exc.code) from None
    else:
        raise SystemExit("deleting the firewall the units require was treated as success")


def restart_gap_self_test() -> None:
    """Relay restart succeeds, authority restart times out, journal already says started."""
    global ROOT, JOURNAL
    saved = (ROOT, JOURNAL)
    directory = Path(tempfile.mkdtemp(prefix="aegis-own-gap-"))
    calls: list[list[str]] = []

    def spawn(argv, capture_output, timeout, check):
        del capture_output, check
        calls.append(list(argv))
        if argv[:3] == ["systemctl", "restart", "aegis-own-authority.service"]:
            raise subprocess.TimeoutExpired(argv, timeout)
        stdout = b"active\n" if len(argv) > 1 and argv[1] == "is-active" else b""
        return subprocess.CompletedProcess(argv, 0, stdout, b"")

    try:
        ROOT = directory
        JOURNAL = directory / "journal.json"
        try:
            start_units(restart=True, spawn=spawn)
        except Fail as exc:
            if exc.code != "command_failed" or not exc.rollback:
                raise SystemExit("R1 gap failure " + exc.code) from None
        else:
            raise SystemExit("R1 authority restart timeout was ignored")
        restarts = [argv[-1] for argv in calls if len(argv) > 1 and argv[1] == "restart"]
        if restarts != ["aegis-own-relay.service", "aegis-own-authority.service"]:
            raise SystemExit("R1 restart order " + ",".join(restarts))
        if not journal_started(json.loads(JOURNAL.read_text(encoding="utf-8"))):
            raise SystemExit("R1 started was not armed before the authority restart")
        code, detail = systemctl_gap_error()
        if code != "command_failed" or "TimeoutExpired" not in detail:
            raise SystemExit("R1 timeout code " + code + " " + detail)
    finally:
        ROOT, JOURNAL = saved
        shutil.rmtree(directory, ignore_errors=True)


def systemctl_gap_error() -> tuple[str, str]:
    def expire(argv, capture_output, timeout, check):
        del capture_output, check
        raise subprocess.TimeoutExpired(argv, timeout)

    try:
        systemctl_exec(
            ["systemctl", "restart", "aegis-own-authority.service"],
            SYSTEMCTL_START_TIMEOUT,
            expire,
        )
    except Fail as exc:
        return exc.code, exc.detail
    raise SystemExit("R1 TimeoutExpired did not become Fail")


def foreign_journal_self_test() -> None:
    global ROOT, JOURNAL
    saved = (ROOT, JOURNAL)
    directory = Path(tempfile.mkdtemp(prefix="aegis-own-journal-"))
    try:
        ROOT = directory
        JOURNAL = directory / "journal.json"
        save_journal({
            "armed": [{"step": "accounts", "users": ["aegis-own-relay"]}],
            "decision": "update",
        })
        try:
            claim_journal("update")
        except Fail as exc:
            if exc.code != "foreign_journal" or exc.rollback:
                raise SystemExit("R5 foreign journal code " + exc.code) from None
        else:
            raise SystemExit("R5 foreign journal was accepted")
        kept = json.loads(JOURNAL.read_text(encoding="utf-8"))
        steps = [step.get("step") for step in kept.get("armed", [])]
        if steps != ["accounts"]:
            raise SystemExit("R5 foreign journal was rewritten " + ",".join(str(step) for step in steps))
        JOURNAL.unlink()
        claim_journal("update")
        arm("binary", backup="/var/lib/aegis-own/previous-server")
        fresh = json.loads(JOURNAL.read_text(encoding="utf-8"))
        steps = [step.get("step") for step in fresh.get("armed", [])]
        if steps != ["binary"]:
            raise SystemExit("R5 fresh journal replayed " + ",".join(str(step) for step in steps))
        if journal_is_foreign({"armed": []}):
            raise SystemExit("R5 an empty journal is foreign")
        if not journal_is_foreign(kept):
            raise SystemExit("R5 a journal with steps was not foreign")
    finally:
        ROOT, JOURNAL = saved
        shutil.rmtree(directory, ignore_errors=True)


def binary_restore_self_test() -> None:
    global BIN, STATE, OPT
    saved = (BIN, STATE, OPT)
    directory = Path(tempfile.mkdtemp(prefix="aegis-own-bin-"))
    try:
        OPT = directory
        BIN = directory / "aegis-server"
        STATE = directory / "state.json"
        payload = b"previous-server-bytes"
        digest = hashlib.sha256(payload).hexdigest()
        STATE.write_text(json.dumps({"binary_sha256": digest}), encoding="utf-8")
        backup = directory / "previous-server"
        backup.write_bytes(payload)
        BIN.write_bytes(b"new-server-bytes")
        inode = BIN.stat().st_ino
        restore_binary_file(backup, digest)
        if BIN.read_bytes() != payload:
            raise SystemExit("R1 restore left the new binary")
        if BIN.stat().st_ino == inode:
            raise SystemExit("R1 restore wrote the running inode")
        if hashlib.sha256(BIN.read_bytes()).hexdigest() != digest:
            raise SystemExit("R1 restored hash mismatch")
        busy = rollback_error(OSError(26, "Text file busy"))
        if busy[0] != "update_rollback_failed" or "Text file busy" not in busy[1]:
            raise SystemExit("R1 ETXTBSY was not an update rollback failure")
        BIN.write_bytes(b"new-server-bytes")
        backup.write_bytes(b"not-the-recorded-binary")
        try:
            restore_binary_file(backup, digest)
        except Fail as exc:
            if exc.code != "update_rollback_failed":
                raise SystemExit("R1 bad backup code " + exc.code) from None
        else:
            raise SystemExit("R1 mismatched backup was installed")
        if BIN.read_bytes() != b"new-server-bytes":
            raise SystemExit("R1 bad backup replaced the binary")
        STATE.unlink()
        plain = rollback_error(OSError(26, "Text file busy"))
        if plain[0] != "rollback_failed":
            raise SystemExit("R4 install rollback code " + plain[0])
    finally:
        BIN, STATE, OPT = saved
        shutil.rmtree(directory, ignore_errors=True)


def file_restore_self_test() -> None:
    directory = Path(tempfile.mkdtemp(prefix="aegis-own-files-"))
    try:
        dest = directory / "server.toml"
        dest.write_bytes(b"new-toml")
        before = dest.stat().st_ino
        place_file(dest, b"old-toml", 0o640, "rollback_failed", False)
        if dest.read_bytes() != b"old-toml":
            raise SystemExit("R5 file restore left the new toml")
        if dest.stat().st_ino == before:
            raise SystemExit("R5 file restore wrote the existing inode")
        if (dest.stat().st_mode & 0o777) != 0o640:
            raise SystemExit("R5 restored mode")
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def regression_r1_r5_self_test() -> None:
    """R1 restart gap, R4 update wording, R5 foreign journal and file restore."""
    import inspect

    start = inspect.getsource(start_units)
    armed_at = start.find('arm("started")')
    enable_at = start.find('"enable"')
    gap_at = start.find("restart_services")
    if armed_at < 0 or enable_at < 0 or gap_at < 0 or not armed_at < enable_at < gap_at:
        raise SystemExit("R1 journals started after enable or restart")
    restart = inspect.getsource(restart_services)
    first = restart.find("systemctl_exec")
    fault = restart.find("between-restarts")
    second = restart.find("systemctl_exec", first + 1)
    if not (0 <= first < fault < second):
        raise SystemExit("R1 lab gap is not between the restarts")
    if "systemctl_exec" not in start or "TimeoutExpired" not in inspect.getsource(systemctl_exec):
        raise SystemExit("R1 TimeoutExpired from systemctl is not a Fail")
    if "restore_binary_file" not in inspect.getsource(rollback):
        raise SystemExit("R1 rollback writes the running binary in place")
    restore = inspect.getsource(restore_binary_file)
    if "sha256" not in restore or "place_file" not in restore:
        raise SystemExit("R1 restored binary is not checked against the recorded hash")
    if "binary_sha256" in restore:
        raise SystemExit("R1 rollback still compares the backup with STATE")
    if "os.replace" not in inspect.getsource(place_file):
        raise SystemExit("R1 restore does not replace the inode")
    main_source = inspect.getsource(dispatch)
    if "report_rollback_failure" not in main_source or "except Exception as nested" not in main_source:
        raise SystemExit("R1 an exception from rollback escapes as a traceback")
    if "rollback_error" not in inspect.getsource(report_rollback_failure):
        raise SystemExit("R1 rollback failures are not reported")
    if (
        "rollback_code" not in inspect.getsource(rollback_error)
        or "update_rollback_failed" not in inspect.getsource(rollback_code)
    ):
        raise SystemExit("R4 update rollback still says the install was removed")
    text = (Path(__file__).resolve().parent.parent / "src" / "text.rs").read_text(encoding="utf-8")
    if "The previous server is still installed, but it could not be started." not in text:
        raise SystemExit("R4 english update rollback text")
    if "Прежний сервер остался установленным, но запустить его снова не удалось." not in text:
        raise SystemExit("R4 russian update rollback text")
    names = [path.name for path in update_paths()]
    for required in (
        "server.toml",
        "authority.toml",
        "bundle.json",
        "firewall.nft",
    ):
        if required not in names:
            raise SystemExit("R5 update does not snapshot " + required)
    joined = "\n".join(str(path) for path in update_paths())
    for required in (str(UFW_USER_FILES[0]), str(UFW_USER_FILES[1]), "firewall.ufw"):
        if required not in joined:
            raise SystemExit("R5 update does not snapshot " + required)
    if inspect.getsource(reapply_firewall).find("firewall.ufw") < 0:
        raise SystemExit("R5 rollback does not reload the restored UFW rules")
    if inspect.getsource(apply_firewall).count("keep=True") < 2:
        raise SystemExit("R5 firewall keep is missing from one backend")
    if "keep=True" not in inspect.getsource(apply_active_ufw):
        raise SystemExit("R5 active UFW refresh drops the previous rules")
    if "registry.json" in names or "registry.json.floor" in names:
        raise SystemExit("R5 snapshot still rolls the registry back")
    actions = rollback_actions({
        "armed": [
            {"step": "binary", "backup": "/var/lib/aegis-own/previous-server"},
            {"step": "files", "items": [{"path": "/etc/aegis-own/server.toml", "backup": "/tmp/x"}]},
            {"step": "firewall", "backend": "nft", "keep": True},
            {"step": "started"},
        ],
    }, True)
    if "restore-files" not in actions or "restore-binary" not in actions:
        raise SystemExit("R5 update rollback actions " + ",".join(actions))
    if actions[0] != "verify-backups":
        raise SystemExit("R5 stops before checking backups " + ",".join(actions))
    if not (
        actions.index("verify-backups")
        < actions.index("stop-units")
        < actions.index("restore-files")
        < actions.index("start-units")
    ):
        raise SystemExit("R5 restores files while units are up " + ",".join(actions))
    if "foreign_journal" not in inspect.getsource(claim_journal):
        raise SystemExit("R5 a foreign journal is appended")
    saved_lab = os.environ.get("AEGIS_OWN_LAB")
    os.environ["AEGIS_OWN_LAB"] = "1"
    try:
        if lab_fault_name({"lab_fault": "between-restarts"}) != "between-restarts":
            raise SystemExit("lab did not arm the restart gap")
    finally:
        if saved_lab is None:
            os.environ.pop("AEGIS_OWN_LAB", None)
        else:
            os.environ["AEGIS_OWN_LAB"] = saved_lab
    restart_gap_self_test()
    foreign_journal_self_test()
    binary_restore_self_test()
    file_restore_self_test()
    registry_window_self_test()
    rollback_safety_self_test()


def registry_window_self_test() -> None:
    """Enrollment during the update window must survive the rollback.

    The snapshot is taken while the old authority is still issuing. Putting
    the registry back loses that device and walks the floor backwards.
    """
    global ROOT, JOURNAL, STATE, ETC, BUNDLE, publish_service_files
    saved = (ROOT, JOURNAL, STATE, ETC, BUNDLE, publish_service_files)
    directory = Path(tempfile.mkdtemp(prefix="aegis-own-registry-"))
    try:
        ROOT = directory
        JOURNAL = directory / "journal.json"
        STATE = directory / "state.json"
        ETC = directory / "etc"
        BUNDLE = directory / "bundle"
        ETC.mkdir()
        BUNDLE.mkdir()
        STATE.write_text("{}", encoding="utf-8")
        (ETC / "server.toml").write_bytes(b"old-toml")
        registry = directory / "registry.json"
        floor = directory / "registry.json.floor"
        registry.write_text(
            '{"generation":4,"devices":[{"device_id":"own-before"}]}',
            encoding="utf-8",
        )
        floor.write_text('{"generation":4}', encoding="utf-8")
        publish_service_files = lambda: None  # type: ignore[assignment]
        snapshot_update_files()
        enrolled = (
            '{"generation":6,"devices":[{"device_id":"own-before"},'
            '{"device_id":"own-during"}]}'
        )
        registry.write_text(enrolled, encoding="utf-8")
        floor.write_text('{"generation":6}', encoding="utf-8")
        pending = directory / "registry.json.pending"
        pending.write_text('{"generation":7}', encoding="utf-8")
        (ETC / "server.toml").write_bytes(b"new-toml")
        journal = json.loads(JOURNAL.read_text(encoding="utf-8"))
        items: list = []
        for step in journal.get("armed", []):
            if step.get("step") == "files":
                items = step.get("items", [])
        restore_saved_files(items)
        if registry.read_text(encoding="utf-8") != enrolled:
            raise SystemExit("rollback dropped the device enrolled during the update")
        if '"generation":6' not in floor.read_text(encoding="utf-8"):
            raise SystemExit("rollback moved the registry floor backward")
        if pending.read_text(encoding="utf-8") != '{"generation":7}':
            raise SystemExit("rollback rewrote a registry journal it did not own")
        if (ETC / "server.toml").read_bytes() != b"old-toml":
            raise SystemExit("rollback did not restore the server config")
        names = [path.name for path in update_paths()]
        for banned in (
            "registry.json",
            "registry.json.floor",
            "registry.json.pending",
            "registry.json.issuance.pending",
        ):
            if banned in names:
                raise SystemExit("update snapshot rolls the registry back: " + banned)
    finally:
        ROOT, JOURNAL, STATE, ETC, BUNDLE, publish_service_files = saved
        shutil.rmtree(directory, ignore_errors=True)


def rollback_safety_self_test() -> None:
    """Backups are checked before anything stops, and a committed journal is finished."""
    import inspect

    commit_source = inspect.getsource(commit) + inspect.getsource(finish_commit)
    committed_at = commit_source.find('arm("committed",')
    state_at = commit_source.find("write_state(")
    shred_at = commit_source.find("shred(JOURNAL)")
    if not (0 <= committed_at < state_at < shred_at):
        raise SystemExit("committed is not journaled before write_state")
    rollback_source = inspect.getsource(rollback)
    verify_at = rollback_source.find("verify_saved_backups")
    stop_at = rollback_source.find('"stop"')
    if verify_at < 0 or stop_at < 0 or verify_at > stop_at:
        raise SystemExit("rollback stops the server before the backups are checked")
    if "sha256" not in inspect.getsource(install_binary):
        raise SystemExit("the binary backup hash is not recorded when the backup is created")
    hold_at = commit_source.find("hold-before-restart")
    start_at = commit_source.find("start_units(")
    if not (0 <= hold_at < start_at):
        raise SystemExit("enrollment during the update is not before the restart")
    saved_lab = os.environ.get("AEGIS_OWN_LAB")
    os.environ["AEGIS_OWN_LAB"] = "1"
    try:
        if lab_fault_name({"lab_fault": "hold-before-restart"}) != "hold-before-restart":
            raise SystemExit("lab did not arm the enrollment window")
        if lab_fault_armed({"lab_fault": "hold-before-restart"}):
            raise SystemExit("the enrollment window is not the after-units abort")
    finally:
        if saved_lab is None:
            os.environ.pop("AEGIS_OWN_LAB", None)
        else:
            os.environ["AEGIS_OWN_LAB"] = saved_lab
    _rollback_cases()


def _quiet_spawn(calls: list[list[str]]):
    def spawn(argv, capture_output, timeout, check):
        del capture_output, timeout, check
        calls.append(list(argv))
        stdout = b"active\n" if len(argv) > 1 and argv[1] == "is-active" else b""
        return subprocess.CompletedProcess(argv, 0, stdout, b"")

    return spawn


def _rollback_tree() -> tuple[Path, tuple]:
    global ROOT, JOURNAL, STATE, ETC, BUNDLE, OPT, BIN, publish_service_files, emit
    saved = (ROOT, JOURNAL, STATE, ETC, BUNDLE, OPT, BIN, publish_service_files, emit)
    directory = Path(tempfile.mkdtemp(prefix="aegis-own-rollback-"))
    ROOT = directory
    JOURNAL = directory / "journal.json"
    STATE = directory / "state.json"
    ETC = directory / "etc"
    BUNDLE = directory / "bundle"
    OPT = directory / "opt"
    BIN = OPT / "bin" / "aegis-server"
    ETC.mkdir()
    BUNDLE.mkdir()
    publish_service_files = lambda: None  # type: ignore[assignment]
    emit = lambda _payload: None  # type: ignore[assignment]
    return directory, saved


def _restore_tree(directory: Path, saved: tuple) -> None:
    global ROOT, JOURNAL, STATE, ETC, BUNDLE, OPT, BIN, publish_service_files, emit
    ROOT, JOURNAL, STATE, ETC, BUNDLE, OPT, BIN, publish_service_files, emit = saved
    shutil.rmtree(directory, ignore_errors=True)


def _rollback_cases() -> None:
    from unittest.mock import patch
    # A crash between write_state and shred leaves STATE on the new hash.
    # The backup is the previous binary and must still restore.
    directory, saved = _rollback_tree()
    try:
        old = b"previous-server-bytes"
        new = b"new-server-bytes"
        BIN.parent.mkdir(parents=True)
        BIN.write_bytes(new)
        backup = directory / "previous-server"
        backup.write_bytes(old)
        old_sha = hashlib.sha256(old).hexdigest()
        STATE.write_text(
            json.dumps({"binary_sha256": hashlib.sha256(new).hexdigest()}),
            encoding="utf-8",
        )
        save_journal({"armed": [
            {"step": "binary", "backup": str(backup), "sha256": old_sha},
            {"step": "started"},
        ], "decision": "update"})
        calls: list[list[str]] = []
        rollback(spawn=_quiet_spawn(calls), rooted=False)
        if BIN.read_bytes() != old:
            raise SystemExit("rollback compared the backup with the new STATE hash")
        if JOURNAL.exists():
            raise SystemExit("a finished rollback left the journal")
        if not any(argv[1] == "stop" for argv in calls if len(argv) > 1):
            raise SystemExit("rollback restored a binary without stopping the unit")
        if not any(argv[1] == "start" for argv in calls if len(argv) > 1):
            raise SystemExit("rollback did not start the restored server")
    finally:
        _restore_tree(directory, saved)

    # The same crash after `committed` is a finished update. Do not roll it back.
    directory, saved = _rollback_tree()
    try:
        old = b"previous-server-bytes"
        new = b"new-server-bytes"
        BIN.parent.mkdir(parents=True)
        BIN.write_bytes(new)
        backup = directory / "previous-server"
        backup.write_bytes(old)
        STATE.write_text(
            json.dumps({"binary_sha256": hashlib.sha256(new).hexdigest()}),
            encoding="utf-8",
        )
        save_journal({"armed": [
            {"step": "binary", "backup": str(backup), "sha256": hashlib.sha256(old).hexdigest()},
            {"step": "started"},
            {"step": "committed"},
        ], "decision": "update"})
        calls = []
        rollback(spawn=_quiet_spawn(calls), rooted=False)
        if BIN.read_bytes() != new:
            raise SystemExit("a committed journal rolled back a finished update")
        if JOURNAL.exists():
            raise SystemExit("a committed journal was left for the next update")
        if calls:
            raise SystemExit("a committed journal stopped the running server")
        claim_journal("update")
        fresh = json.loads(JOURNAL.read_text(encoding="utf-8"))
        if fresh.get("armed"):
            raise SystemExit("claim_journal replayed a committed journal")
    finally:
        _restore_tree(directory, saved)

    # A bad backup hash is refused before the units are stopped.
    directory, saved = _rollback_tree()
    try:
        BIN.parent.mkdir(parents=True)
        BIN.write_bytes(b"new-server-bytes")
        backup = directory / "previous-server"
        backup.write_bytes(b"previous-server-bytes")
        STATE.write_text("{}", encoding="utf-8")
        save_journal({"armed": [
            {"step": "binary", "backup": str(backup), "sha256": "ab" * 32},
            {"step": "started"},
        ], "decision": "update"})
        calls = []
        try:
            rollback(spawn=_quiet_spawn(calls), rooted=False)
        except Fail as exc:
            if exc.code != "update_rollback_failed" or exc.detail != "binary hash":
                raise SystemExit("bad backup code " + exc.code + " " + exc.detail) from None
        else:
            raise SystemExit("a mismatched backup was restored")
        if calls:
            raise SystemExit("a bad backup hash stopped the server")
        if BIN.read_bytes() != b"new-server-bytes":
            raise SystemExit("a bad backup hash replaced the binary")
    finally:
        _restore_tree(directory, saved)

    # A missing backup is the same: leave the server running.
    directory, saved = _rollback_tree()
    try:
        BIN.parent.mkdir(parents=True)
        BIN.write_bytes(b"new-server-bytes")
        STATE.write_text("{}", encoding="utf-8")
        save_journal({"armed": [
            {
                "step": "binary",
                "backup": str(directory / "missing-backup"),
                "sha256": "cd" * 32,
            },
            {"step": "started"},
        ], "decision": "update"})
        calls = []
        try:
            rollback(spawn=_quiet_spawn(calls), rooted=False)
        except Fail as exc:
            if exc.code != "update_rollback_failed" or exc.detail != "backup":
                raise SystemExit("missing backup code " + exc.code + " " + exc.detail) from None
        else:
            raise SystemExit("a missing backup continued")
        if calls:
            raise SystemExit("a missing backup stopped the server")
    finally:
        _restore_tree(directory, saved)

    # Incomplete restore must not start an unverified binary/registry pair.
    directory, saved = _rollback_tree()
    try:
        script = b"#!/bin/sh\nexit 1\n"
        backup = directory / "00-firewall.restore"
        backup.write_bytes(script)
        STATE.write_text("{}", encoding="utf-8")
        save_journal({"armed": [
            {"step": "files", "items": [{
                "path": str(ETC / "firewall.restore"),
                "backup": str(backup),
                "mode": 0o755,
                "sha256": hashlib.sha256(script).hexdigest(),
            }]},
            {"step": "started"},
        ], "decision": "update"})
        calls = []
        try:
            with patch(__name__ + ".which", return_value=False):
                rollback(spawn=_quiet_spawn(calls), rooted=False)
        except Fail as exc:
            if exc.code != "update_rollback_failed" or exc.detail != "firewall":
                raise SystemExit("firewall rollback code " + exc.code + " " + exc.detail) from None
        else:
            raise SystemExit("a failed firewall reapply was ignored")
        if not any(argv[1] == "stop" for argv in calls if len(argv) > 1):
            raise SystemExit("firewall rollback did not stop first")
        if any(argv[1] == "start" for argv in calls if len(argv) > 1):
            raise SystemExit("incomplete firewall restore started unverified units")
        if not JOURNAL.exists():
            raise SystemExit("a failed restore shredded the journal")
    finally:
        _restore_tree(directory, saved)

    directory, saved = _rollback_tree()
    try:
        STATE.write_text("{}", encoding="utf-8")
        save_journal({"armed": [{"step": "committed"}, {"step": "started"}], "decision": "update"})
        if journal_is_foreign(load_journal()):
            raise SystemExit("a committed journal is foreign")
        claim_journal("update")
        fresh = json.loads(JOURNAL.read_text(encoding="utf-8"))
        if fresh.get("armed"):
            raise SystemExit("claim_journal kept a committed journal")
    finally:
        _restore_tree(directory, saved)

    directory, saved = _rollback_tree()
    try:
        header = bytearray(64)
        header[0:4] = b"\x7fELF"
        header[18:20] = (0x3E).to_bytes(2, "little")
        previous = bytes(header) + b"previous"
        incoming = bytes(header) + b"incoming"
        BIN.parent.mkdir(parents=True)
        BIN.write_bytes(previous)
        STATE.write_text("{}", encoding="utf-8")
        source = directory / "incoming-server"
        source.write_bytes(incoming)
        install_binary(source, hashlib.sha256(incoming).hexdigest(), "x86_64")
        journal = json.loads(JOURNAL.read_text(encoding="utf-8"))
        step = journal["armed"][-1]
        if step.get("step") != "binary" or step.get("sha256") != hashlib.sha256(previous).hexdigest():
            raise SystemExit("install did not record the backup hash")
        if Path(str(step.get("backup"))).read_bytes() != previous:
            raise SystemExit("backup bytes drifted from the recorded hash")
    finally:
        _restore_tree(directory, saved)


def review_regression_self_test() -> None:
    from contextlib import ExitStack
    import inspect
    import unittest
    from unittest.mock import patch

    scope = sys.modules[__name__]
    inspect_source = inspect.getsource

    class ReviewTests(unittest.TestCase):
        def test_app_list_range_source_ipv6(self):
            cases = [
                ("allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in", 22, "203.0.113.10"),
                ("allow tcp 22 ::/0 any ::/0 OpenSSH - in comment=737368", 22, "2001:db8::10"),
                ("allow_log tcp 22 0.0.0.0/0 any 0.0.0.0/0 in", 22, "203.0.113.10"),
                ("allow_log-all tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in", 22, "203.0.113.10"),
                # Upstream 0.36.2 tests/ipv6/logging/result.1.3:33 (verbatim).
                ("allow_log tcp 139,445 0.0.0.0/0 any 0.0.0.0/0 Samba - in", 445, "203.0.113.10"),
                ("limit_log tcp 22 0.0.0.0/0 any 0.0.0.0/0 in", 22, "203.0.113.10"),
                ("limit_log-all tcp 22 0.0.0.0/0 any 0.0.0.0/0 in", 22, "203.0.113.10"),
                ("limit tcp 22,2222 0.0.0.0/0 any 0.0.0.0/0 in", 2222, "203.0.113.10"),
                ("allow tcp 20:24 0.0.0.0/0 any 0.0.0.0/0 in", 22, "203.0.113.10"),
                ("allow any any 0.0.0.0/0 any 203.0.113.10 in", 22, "203.0.113.10"),
                ("allow tcp 22 ::/0 any 2001:db8::/32 in", 22, "2001:db8::10"),
            ]
            for rule, port, client in cases:
                with self.subTest(rule=rule):
                    self.assertTrue(ufw_ssh_open("Status: active\nDefault: deny (incoming)\n", "### tuple ### " + rule + "\n", port, client))
                    for status in ("Status: inactive\n", "Default: deny (incoming)\n", "État : actif\n"):
                        self.assertFalse(ufw_ssh_open(status, "### tuple ### " + rule + "\n", port, client))

        def test_relay_serves_publicly_only_what_the_profile_uses(self):
            # A TCP-only profile (gRPC stream, datagrams inside it) keeps the
            # relay's QUIC endpoint on loopback: no public UDP, which UFW
            # blocks and the nft path leaves open. The server.toml bytes are
            # the ones of the installer before enrolled QUIC.
            base = {
                "inner_server_name": "inner.own.aegis.invalid",
                "outer_server_name": "relay.own.aegis.invalid",
                "product_mode": "full-wide-tun",
                "relay_endpoints": [{"server": "192.0.2.1:443", "server_name": "relay.own.aegis.invalid"}],
                "relay_server": "192.0.2.1:443",
                "schema": "aegis_device_bundle_v4",
                "udp": True,
            }
            profile = json.dumps(base).encode()
            self.assertIsNone(profile_quic_port(profile, "192.0.2.1", 443))
            text = server_toml(443, profile_quic_port(profile, "192.0.2.1", 443))
            self.assertEqual(text, server_toml(443))
            self.assertIn('listen = "0.0.0.0:443"', text)
            self.assertIn('quic_listen = "127.0.0.1:0"', text)
            self.assertIn("quic_required = false", text)
            self.assertNotIn("secure_quic_authority", text)
            self.assertLess(text.index("[transport]"), text.index("quic_listen"))
            self.assertLess(text.index("quic_listen"), text.index("[transport.inner_tls]"))
            self.assertIsNone(profile_quic_port(b"", "192.0.2.1", 443))
            for broken in (b"[]", b"{not json", b"\xff"):
                with self.subTest(profile=broken):
                    with self.assertRaises(Fail) as refused:
                        profile_quic_port(broken, "192.0.2.1", 443)
                    self.assertEqual(refused.exception.code, "profile")

        def test_a_quic_profile_serves_enrolled_quic_on_the_relay_udp_port(self):
            # The own-server QUIC profile: masque_quic at IP:443 first, direct
            # H2 at the same socket second. The relay listens for QUIC on
            # public UDP 443 and answers only the fixed enrolled CONNECT
            # authority there. QUIC is optional for the relay: a taken UDP
            # port must not take the TCP fallback down with it.
            endpoint = {"server": "192.0.2.1:443", "server_name": "relay.own.aegis.invalid"}
            quic = {
                "carrier_program": {"routes": [
                    {"channel": "masque_quic", "endpoint_index": 1},
                    {"channel": "direct_h2", "endpoint_index": 0},
                ]},
                "inner_server_name": "inner.own.aegis.invalid",
                "outer_server_name": "relay.own.aegis.invalid",
                "product_mode": "full-wide-tun",
                "relay_endpoints": [endpoint, endpoint],
                "relay_server": "192.0.2.1:443",
                "schema": "aegis_device_bundle_v4",
                "udp": True,
            }
            self.assertEqual(profile_quic_port(json.dumps(quic).encode(), "192.0.2.1", 443), 443)
            text = server_toml(443, 443)
            self.assertIn('listen = "0.0.0.0:443"', text)
            self.assertIn("quic_required = false\n", text)
            self.assertNotIn("quic_required = true", text)
            self.assertIn('quic_listen = "0.0.0.0:443"\n', text)
            self.assertIn('secure_quic_authority = "device.aegis.invalid:443"\n', text)
            self.assertNotIn("127.0.0.1", text)
            self.assertLess(text.index("[transport]"), text.index("quic_required"))
            self.assertLess(text.index("secure_quic_authority"), text.index("[transport.inner_tls]"))
            self.assertIn('auth_token = ""', text)
            # Only that exact program: anything else is a server this
            # installer cannot serve, refused before the bundle is written.
            wrong = []
            alone = json.loads(json.dumps(quic))
            alone["carrier_program"] = {"routes": [{"channel": "masque_quic", "endpoint_index": 0}]}
            alone["relay_endpoints"] = [endpoint]
            wrong.append(alone)
            trailing = json.loads(json.dumps(quic))
            trailing["carrier_program"]["routes"].reverse()
            wrong.append(trailing)
            moved = json.loads(json.dumps(quic))
            moved["relay_endpoints"][1] = {"server": "192.0.2.1:8443", "server_name": "relay.own.aegis.invalid"}
            wrong.append(moved)
            elsewhere = json.loads(json.dumps(quic))
            elsewhere["relay_endpoints"][1] = {"server": "192.0.2.9:443", "server_name": "relay.own.aegis.invalid"}
            wrong.append(elsewhere)
            fronted = json.loads(json.dumps(quic))
            fronted["carrier_program"]["routes"][1]["channel"] = "fronted_h2"
            wrong.append(fronted)
            ws = json.loads(json.dumps(quic))
            ws["carrier_program"] = {"routes": [
                {"channel": "direct_h2", "endpoint_index": 0},
                {"channel": "https_ws", "endpoint_index": 1},
            ]}
            wrong.append(ws)
            extra = json.loads(json.dumps(quic))
            extra["carrier_program"]["ech_scope"] = "fronted_only"
            wrong.append(extra)
            for value in wrong:
                with self.subTest(profile=value["carrier_program"]):
                    with self.assertRaises(Fail) as refused:
                        profile_quic_port(json.dumps(value).encode(), "192.0.2.1", 443)
                    self.assertEqual(refused.exception.code, "profile")
                    self.assertTrue(refused.exception.rollback)
            # The relay port of the request and the advertised address decide.
            with self.assertRaises(Fail):
                profile_quic_port(json.dumps(quic).encode(), "192.0.2.1", 8443)
            with self.assertRaises(Fail):
                profile_quic_port(json.dumps(quic).encode(), "192.0.2.2", 443)
            with self.assertRaises(Fail):
                profile_quic_port(json.dumps(quic).encode(), "", 443)
            commit_source = inspect_source(commit)
            self.assertLess(commit_source.index("profile_quic_port("), commit_source.index("BUNDLE.mkdir("))
            self.assertIn("udp_ports=[quic_port]", commit_source)
            self.assertIn('"quic": quic_port is not None', commit_source)

        def test_firewall_opens_the_quic_udp_port_only_for_a_quic_profile(self):
            ports = [22, 443, 9445]
            # TCP only: the same nft table as before enrolled QUIC.
            self.assertEqual(nft_text(ports), (
                "table inet aegis_own {\n"
                "  chain input {\n"
                "    type filter hook input priority -200; policy accept;\n"
                "    ct state invalid drop\n"
                '    iif "lo" accept\n'
                "    ct state established,related accept\n"
                "    tcp dport { 22, 443, 9445 } accept\n"
                "    meta l4proto tcp drop\n"
                "  }\n"
                "}\n"
            ))
            self.assertNotIn("udp", nft_text(ports))
            quic = nft_text(ports, [443])
            self.assertEqual(quic, nft_text(ports).replace(
                "    meta l4proto tcp drop\n",
                "    udp dport { 443 } accept\n    meta l4proto tcp drop\n",
            ))
            self.assertNotIn("udp drop", quic)
            self.assertNotIn("9445", quic.split("udp dport", 1)[1].split("\n", 1)[0])
            with patch.object(scope.shutil, "which", lambda name: "/usr/sbin/" + name):
                plain = iptables_restore_text(ports)
                with_quic = iptables_restore_text(ports, [443])
            self.assertNotIn("-p udp", plain)
            for tool in ("/usr/sbin/iptables", "/usr/sbin/ip6tables"):
                accept = tool + " -A AEGIS_OWN_IN -p udp -m multiport --dports 443 -j ACCEPT"
                self.assertIn(accept + "\n" + tool + " -A AEGIS_OWN_IN -p tcp -j DROP", with_quic)
            self.assertEqual(with_quic.count("-p udp"), 2)
            self.assertNotIn("-p udp -j DROP", with_quic)

            # UFW: one more tuple and rule each for udp 443, in both files,
            # and removal gives back the administrator's file byte for byte.
            sample = (
                "*filter\n"
                ":ufw-user-input - [0:0]\n"
                "### RULES ###\n"
                "### tuple ### allow tcp 22 0.0.0.0/0 any 10.0.2.2 in\n"
                "-A ufw-user-input -p tcp --dport 22 -s 10.0.2.2 -j ACCEPT\n"
                "### tuple ### allow udp 53 0.0.0.0/0 any 0.0.0.0/0 in\n"
                "-A ufw-user-input -p udp --dport 53 -j ACCEPT\n"
                "### END RULES ###\n"
                "COMMIT\n"
            )
            block = ufw_service_block([443, 9445], False, [443])
            self.assertEqual(block, ufw_service_block([443, 9445], False) .replace(
                UFW_END + "\n",
                "### tuple ### allow udp 443 0.0.0.0/0 any 0.0.0.0/0 in comment=" + UFW_TUPLE_COMMENT + "\n"
                "-A ufw-user-input -p udp --dport 443 -m comment --comment aegis-own -j ACCEPT\n"
                + UFW_END + "\n",
            ))
            self.assertNotIn("udp 9445", block)
            self.assertNotIn("DROP", block)
            block6 = ufw_service_block([443], True, [443])
            self.assertIn("### tuple ### allow udp 443 ::/0 any ::/0 in comment=" + UFW_TUPLE_COMMENT, block6)
            self.assertIn("-A ufw6-user-input -p udp --dport 443 -m comment --comment aegis-own -j ACCEPT", block6)
            merged = merge_ufw_user_rules(sample, [9445, 443], False, [443])
            self.assertEqual(merge_ufw_user_rules(merged, [443, 9445], False, [443]), merged)
            self.assertEqual(strip_ufw_block(merged), sample)
            # Switching the offer replaces the block, both ways.
            tcp_only = merge_ufw_user_rules(sample, [443, 9445], False)
            self.assertEqual(merge_ufw_user_rules(merged, [443, 9445], False), tcp_only)
            self.assertEqual(merge_ufw_user_rules(tcp_only, [443, 9445], False, [443]), merged)
            # After ufw rewrote the file (markers gone, plain rule, blank
            # line), the udp tuple is still ours and still removed.
            reloaded = sample.replace(
                "### END RULES ###\n",
                "### tuple ### allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in comment=" + UFW_TUPLE_COMMENT + "\n"
                "-A ufw-user-input -p tcp --dport 443 -j ACCEPT\n"
                "\n"
                "### tuple ### allow udp 443 0.0.0.0/0 any 0.0.0.0/0 in comment=" + UFW_TUPLE_COMMENT + "\n"
                "-A ufw-user-input -p udp --dport 443 -j ACCEPT\n"
                "\n"
                "### END RULES ###\n",
            )
            self.assertEqual(strip_ufw_block(reloaded), sample)
            self.assertTrue(ufw_tuple_is_ours(
                "### tuple ### allow udp 443 ::/0 any ::/0 in comment=" + UFW_TUPLE_COMMENT))
            # An administrator's own udp allow, without our comment, stays.
            self.assertFalse(ufw_tuple_is_ours("### tuple ### allow udp 443 0.0.0.0/0 any 0.0.0.0/0 in"))
            # A udp tuple next to a tcp rule body is not consumed as ours.
            mixed = (
                "### tuple ### allow udp 443 0.0.0.0/0 any 0.0.0.0/0 in comment=" + UFW_TUPLE_COMMENT + "\n"
                "-A ufw-user-input -p tcp --dport 443 -j ACCEPT\n"
            )
            self.assertEqual(strip_ufw_block(mixed), mixed)
            firewall_source = inspect_source(apply_firewall)
            for call in ("apply_active_ufw(ports, session, keep, udp_ports)",
                         "nft_text(ports, udp_ports)",
                         "apply_iptables_chain(ports, udp_ports)",
                         "iptables_restore_text(ports, udp_ports)"):
                self.assertIn(call, firewall_source)
            self.assertIn("write_ufw_user_file(user_rules, service, False, udp_ports)",
                          inspect_source(apply_active_ufw))
            self.assertIn("write_ufw_user_file(user6, service, True, udp_ports)",
                          inspect_source(apply_active_ufw))

        def test_state_records_the_quic_offer_and_facts_report_it(self):
            directory, saved = _rollback_tree()
            try:
                for stored, expected in (({}, False), ({"quic": False}, False),
                                         ({"quic": True}, True), ({"quic": "yes"}, False)):
                    state = {"binary_sha256": "ab", "profile_sha256": "cd",
                             "product_mode": "full-wide-tun", **stored}
                    scope.STATE.write_text(json.dumps(state), encoding="utf-8")
                    record = existing_record()
                    self.assertEqual(record["kind"], "own")
                    self.assertIs(record["quic"], expected)
            finally:
                _restore_tree(directory, saved)
            self.assertIn('"quic": bool(payload.get("quic", False))', inspect_source(write_state))

        def test_the_macos_packet_section_is_the_own_server_one(self):
            endpoint = {"server": "192.0.2.1:443", "server_name": "relay.own.aegis.invalid"}
            wide = {
                "inner_server_name": "inner.own.aegis.invalid",
                "macos_packet": dict(OWN_MACOS_PACKET),
                "outer_server_name": "relay.own.aegis.invalid",
                "product_mode": "full-wide-tun",
                "relay_endpoints": [endpoint],
                "relay_server": "192.0.2.1:443",
                "schema": "aegis_device_bundle_v4",
                "udp": True,
            }
            self.assertTrue(profile_macos_packet(json.dumps(wide).encode()))
            # The same server with enrolled QUIC: the section does not change.
            quic = json.loads(json.dumps(wide))
            quic["carrier_program"] = {"routes": list(OWN_QUIC_ROUTES)}
            quic["relay_endpoints"] = [endpoint, endpoint]
            self.assertTrue(profile_macos_packet(json.dumps(quic).encode()))
            self.assertEqual(profile_quic_port(json.dumps(quic).encode(), "192.0.2.1", 443), 443)
            legacy = json.loads(json.dumps(wide))
            del legacy["macos_packet"]
            self.assertFalse(profile_macos_packet(json.dumps(legacy).encode()))
            self.assertFalse(profile_macos_packet(b""))
            self.assertEqual(OWN_MACOS_PACKET["dns_upstream"], "9.9.9.9:53")
            wrong = []
            for key, value in (("dns_upstream", "127.0.0.53:53"), ("dns_upstream", "192.0.2.1:53"),
                               ("dns_servers", ["192.0.2.1"]), ("mtu", 1500), ("max_flows", 512),
                               ("idle_ms", 1)):
                bad = json.loads(json.dumps(wide))
                bad["macos_packet"][key] = value
                wrong.append(bad)
            extra = json.loads(json.dumps(wide))
            extra["macos_packet"]["secret"] = "x"
            wrong.append(extra)
            missing = json.loads(json.dumps(wide))
            del missing["macos_packet"]["dns_upstream"]
            wrong.append(missing)
            socks = json.loads(json.dumps(wide))
            socks["product_mode"] = "socks-only"
            socks["udp"] = False
            wrong.append(socks)
            no_udp = json.loads(json.dumps(wide))
            no_udp["udp"] = False
            wrong.append(no_udp)
            for value in wrong:
                with self.subTest(profile=value["macos_packet"], mode=value["product_mode"], udp=value["udp"]):
                    with self.assertRaises(Fail) as refused:
                        profile_macos_packet(json.dumps(value).encode())
                    self.assertEqual(refused.exception.code, "profile")
                    self.assertTrue(refused.exception.rollback)
            commit_source = inspect_source(commit)
            self.assertLess(commit_source.index("profile_macos_packet("), commit_source.index("BUNDLE.mkdir("))
            self.assertIn('"macos_packet": macos_packet', commit_source)

        def test_facts_report_the_installed_relay_port_only_when_it_is_one(self):
            directory, saved = _rollback_tree()
            try:
                for stored, expected in (({}, None), ({"relay_port": 443}, 443),
                                         ({"relay_port": 8443}, 8443), ({"relay_port": "443"}, None),
                                         ({"relay_port": True}, None), ({"relay_port": 0}, None),
                                         ({"relay_port": 65536}, None)):
                    state = {"binary_sha256": "ab", "profile_sha256": "cd",
                             "product_mode": "full-wide-tun", "quic": True, **stored}
                    scope.STATE.write_text(json.dumps(state), encoding="utf-8")
                    record = existing_record()
                    self.assertEqual(record["kind"], "own")
                    self.assertEqual((type(record["relay_port"]), record["relay_port"]),
                                     (type(expected), expected))
            finally:
                _restore_tree(directory, saved)
            self.assertIn('"relay_port": payload["relay_port"]', inspect_source(write_state))

        def test_state_records_the_macos_offer_and_facts_report_it(self):
            directory, saved = _rollback_tree()
            try:
                for stored, expected in (({}, False), ({"macos_packet": False}, False),
                                         ({"macos_packet": True}, True), ({"macos_packet": 1}, False)):
                    state = {"binary_sha256": "ab", "profile_sha256": "cd",
                             "product_mode": "full-wide-tun", "quic": True, **stored}
                    scope.STATE.write_text(json.dumps(state), encoding="utf-8")
                    record = existing_record()
                    self.assertEqual(record["kind"], "own")
                    self.assertIs(record["macos_packet"], expected)
                    self.assertIs(record["quic"], True)
            finally:
                _restore_tree(directory, saved)
            self.assertIn('"macos_packet": bool(payload.get("macos_packet", False))',
                          inspect_source(write_state))

        def test_udp_ports_come_from_every_bound_socket(self):
            table = (
                "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
                "  101: 00000000:01BB 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1111 2 0 0\n"
                "  102: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 2222 2 0 0\n"
                "  103: 0100007F:A3F1 0A00007F:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 3333 2 0 0\n"
                "  104: garbage\n"
            )
            self.assertEqual(udp_ports_from_proc(table), {443, 53, 41969})
            table6 = (
                "  sl  local_address                         remote_address                        st\n"
                "   7: 00000000000000000000000000000000:20FB 00000000000000000000000000000000:0000 07 0\n"
            )
            self.assertEqual(udp_ports_from_proc(table6), {8443})
            self.assertEqual(udp_ports_from_proc(""), set())
            self.assertIn('"listening_udp": listening_udp_ports()', inspect_source(preflight))

        def test_proc_families(self):
            self.assertEqual(parse_proc_ipv4("0000000000000000FFFF00000A7100CB:1234"), "203.0.113.10")
            self.assertEqual(parse_proc_ipv4("B80D0120000000000000000010000000:1234"), "2001:db8::10")

        def test_extra_listener(self):
            # Every port of the sshd listener stays open; a session socket
            # never narrows them (a frozen nft rule would close 2222 forever).
            self.assertEqual(choose_ssh_ports([(22, "01")], [22, 2222], 22), [22, 2222])

        def test_unknown_session_retains_listeners_and_nat_fallback(self):
            self.assertEqual(choose_ssh_ports([], [22, 2200], 2222), [22, 2200, 2222])
            self.assertEqual(choose_ssh_ports([(8080, "01")], [22], 2222), [22, 2222, 8080])
            self.assertEqual(choose_ssh_ports([(22, "01")], [22, 2200], 2222), [22, 2200, 2222])
            # A listening socket of the session itself is a -R/X11 forward.
            self.assertEqual(choose_ssh_ports([(22, "01"), (8080, "0A")], [22], 22), [22])

        def _nft_ports_for(self, table, procs, systemd_listen, owners=None, exec_start=""):
            """Run ssh_ports and the inactive-UFW nft writer over a fake /proc.

            ``owners`` maps pid to (euid, exe); an sshd defaults to root and
            /usr/sbin/sshd.
            """
            owners = owners or {}
            directory, saved = _rollback_tree()
            try:
                comm = {pid: name for pid, (name, _parent, _inodes) in procs.items()}
                euid = {pid: owners.get(pid, (0, "/usr/sbin/sshd"))[0] for pid in procs}
                exe = {pid: owners.get(pid, (0, "/usr/sbin/" + comm[pid]))[1] for pid in procs}
                parent = {pid: up for pid, (_name, up, _inodes) in procs.items()}
                inodes = {pid: list(found) for pid, (_name, _parent, found) in procs.items()}
                shown = subprocess.CompletedProcess([], 0, systemd_listen.encode(), b"")
                with ExitStack() as stack:
                    stack.enter_context(patch.object(os, "getpid", return_value=500))
                    stack.enter_context(patch.object(scope, "proc_pids", return_value=sorted(procs), create=True))
                    stack.enter_context(patch.object(scope, "proc_comm", side_effect=lambda pid: comm.get(pid, "")))
                    stack.enter_context(patch.object(scope, "proc_ppid", side_effect=lambda pid: parent.get(pid)))
                    stack.enter_context(patch.object(scope, "socket_inodes", side_effect=lambda pid: inodes.get(pid, [])))
                    stack.enter_context(patch.object(scope, "tcp_sockets", return_value=table))
                    stack.enter_context(patch.object(scope, "systemctl_show_listen", return_value=shown.stdout.decode(), create=True))
                    stack.enter_context(patch.object(scope, "proc_euid", side_effect=lambda pid: euid.get(pid), create=True))
                    stack.enter_context(patch.object(scope, "proc_exe", side_effect=lambda pid: exe.get(pid), create=True))
                    stack.enter_context(patch.object(scope, "systemctl_show_sshd_exec", return_value=exec_start, create=True))
                    session = ssh_ports(22)
                    stack.enter_context(patch.object(scope, "ufw_status", return_value="inactive"))
                    stack.enter_context(patch.object(scope, "which", side_effect=lambda name: name == "nft"))
                    stack.enter_context(patch.object(shutil, "which", return_value="/usr/sbin/nft"))
                    stack.enter_context(patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"", b"")))
                    stack.enter_context(patch.object(scope, "run"))
                    stack.enter_context(patch.object(scope, "install_firewall_unit"))
                    stack.enter_context(patch.object(scope, "arm"))
                    apply_firewall(session + [443, 9445], session_ports=session)
                    rules = (ETC / "firewall.nft").read_text(encoding="utf-8")
                line = [row for row in rules.splitlines() if "dport" in row][0]
                return session, {int(item) for item in re.findall(r"\d+", line)}
            finally:
                _restore_tree(directory, saved)

        def test_nft_keeps_every_sshd_listener_but_no_session_forward(self):
            table = {
                "L22": (22, "0A"), "L2222": (2222, "0A"), "E": (22, "01"),
                "R8080": (8080, "0A"), "X6010": (6010, "0A"), "F": (8080, "01"),
            }
            procs = {
                1: ("systemd", 0, []),
                100: ("sshd", 1, ["L22", "L2222"]),
                200: ("sshd-session", 100, ["E"]),
                300: ("sshd-session", 200, ["E", "R8080", "X6010", "F"]),
                400: ("bash", 300, []),
                500: ("python3", 400, []),
            }
            session, opened = self._nft_ports_for(table, procs, "")
            self.assertEqual(session, [22, 2222])
            self.assertEqual(opened, {22, 2222, 443, 9445})
            # Pre-9.8 OpenSSH names every session process sshd.
            legacy = {pid: ("sshd" if name == "sshd-session" else name, up, found) for pid, (name, up, found) in procs.items()}
            self.assertEqual(self._nft_ports_for(table, legacy, "")[1], {22, 2222, 443, 9445})

        def test_nft_opens_only_root_system_sshd_listeners(self):
            table = {
                "L22": (22, "0A"), "U4444": (4444, "0A"), "F5555": (5555, "0A"), "O6666": (6666, "0A"),
                "D7777": (7777, "0A"), "E": (22, "01"),
            }
            procs = {
                1: ("systemd", 0, []),
                100: ("sshd", 1, ["L22"]),
                110: ("sshd", 1, ["U4444"]),
                120: ("sshd", 1, ["F5555"]),
                130: ("sshd", 1, ["O6666"]),
                140: ("sshd", 1, ["D7777"]),
                200: ("sshd-session", 100, ["E"]),
                300: ("sshd-session", 200, ["E"]),
                400: ("bash", 300, []),
                500: ("python3", 400, []),
            }
            owners = {
                110: (1000, "/usr/sbin/sshd"),        # a user's own `sshd -p 4444`
                120: (0, "/tmp/sshd"),                # a root process merely named sshd
                130: (0, "/opt/openssh/sbin/sshd"),   # the binary ssh.service runs
                140: (0, "/usr/sbin/sshd (deleted)"), # listener from before an upgrade
            }
            exec_start = "ExecStart={ path=/opt/openssh/sbin/sshd ; argv[]=/opt/openssh/sbin/sshd -D ; ignore_errors=no }\n"
            session, opened = self._nft_ports_for(table, procs, "", owners=owners, exec_start=exec_start)
            self.assertEqual(session, [22, 6666, 7777])
            self.assertEqual(opened, {22, 6666, 7777, 443, 9445})
            self.assertEqual(sshd_exec_paths("ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; }\n"), {"/usr/sbin/sshd"})

        def test_nft_keeps_socket_activated_ssh_ports(self):
            # Debian ssh.socket with Accept=yes: PID 1 owns the listeners and
            # each connection is an `sshd -i` child of PID 1.
            table = {
                "S22": (22, "0A"), "S2222": (2222, "0A"), "C9090": (9090, "0A"),
                "E": (22, "01"), "R8080": (8080, "0A"),
            }
            procs = {
                1: ("systemd", 0, ["S22", "S2222", "C9090"]),
                200: ("sshd", 1, ["E"]),
                300: ("sshd", 200, ["E", "R8080"]),
                400: ("bash", 300, []),
                500: ("python3", 400, []),
            }
            listen = "Listen=[::]:22 (Stream)\nListen=0.0.0.0:2222 (Stream)\nListen=/run/other.sock (Stream)\n"
            session, opened = self._nft_ports_for(table, procs, listen)
            self.assertEqual(opened, {22, 2222, 443, 9445})
            # A socket unit port nothing listens on is not opened.
            self.assertEqual(self._nft_ports_for(table, procs, listen + "Listen=0.0.0.0:2200 (Stream)\n")[1], {22, 2222, 443, 9445})

        def test_systemd_listen_parse(self):
            self.assertEqual(
                systemd_listen_ports("Listen=[::]:22 (Stream)\nListen=0.0.0.0:2222 (Stream)\nListen=0.0.0.0:53 (Datagram)\nListen=/run/ssh.sock (Stream)\nListen=\n"),
                {22, 2222},
            )

        def test_unproven_allows_do_not_hide_later_explicit_allow(self):
            allow = "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n"
            for rule in (
                "allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in_eth0",
                "allow_log tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in_eth0",
                "limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in_eth0",
                "route:allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
                "route:allow_log-all tcp 22 0.0.0.0/0 any 0.0.0.0/0 in_eth0!out_eth1",
                "allow tcp 22 192.0.2.1 any 0.0.0.0/0 in",
                "allow tcp 22 0.0.0.0/0 12345 0.0.0.0/0 in",
            ):
                with self.subTest(rule=rule):
                    first = "### tuple ### " + rule + "\n"
                    self.assertFalse(ufw_rules_permit(first, 22, "203.0.113.10"))
                    self.assertTrue(ufw_rules_permit(first + allow, 22, "203.0.113.10"))
                    deny = "### tuple ### deny tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n"
                    self.assertFalse(ufw_rules_permit(first + deny + allow, 22, "203.0.113.10"))

        def test_fail_closed_tuples(self):
            allow = "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n"
            for rule in (
                "deny tcp 22 0.0.0.0/0 any 203.0.113.0/24 in",
                "reject any any 0.0.0.0/0 any 0.0.0.0/0 in",
                "deny_log tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in_eth0",
                "reject_log-all tcp 22 0.0.0.0/0 any 0.0.0.0/0 in_eth0",
                "allow tcp broken 0.0.0.0/0 any 0.0.0.0/0 in",
                "deny 6 22 0.0.0.0/0 any 0.0.0.0/0 in",
            ):
                with self.subTest(rule=rule):
                    self.assertFalse(ufw_rules_permit("### tuple ### " + rule + "\n" + allow, 22, "203.0.113.10"))
            self.assertFalse(ufw_rules_permit(allow, 22, "2001:db8::10"))
            self.assertFalse(ufw_rules_permit("", 22, "203.0.113.10"))

        def test_non_tcp_and_transit_rules_are_skipped(self):
            allow = "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n"
            for rule in (
                "deny ipv6 any 0.0.0.0/0 any 0.0.0.0/0 in",
                "deny vrrp any 0.0.0.0/0 any 0.0.0.0/0 in",
                "reject gre any 0.0.0.0/0 any 203.0.113.0/24 in",
                "route:deny tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
                "route:reject_log any any 0.0.0.0/0 any 0.0.0.0/0 in_eth0!out_eth1",
            ):
                with self.subTest(rule=rule):
                    self.assertTrue(ufw_rules_permit("### tuple ### " + rule + "\n" + allow, 22, "203.0.113.10"))
                    self.assertFalse(ufw_rules_permit("### tuple ### " + rule + "\n", 22, "203.0.113.10"))

        def _admission(self, rules4, rules6, client, port=22, status=b"Status: active\n"):
            with tempfile.TemporaryDirectory(prefix="aegis-admit-") as directory:
                path4, path6 = Path(directory) / "user.rules", Path(directory) / "user6.rules"
                path4.write_text(rules4)
                path6.write_text(rules6)
                local = "2001:db8::1" if ":" in client else "192.0.2.1"
                result = subprocess.CompletedProcess([], 0, status, b"")
                with ExitStack() as stack:
                    stack.enter_context(patch.object(scope, "UFW_USER_FILES", (path4, path6)))
                    stack.enter_context(patch.object(scope, "session_endpoint", return_value=(client, port, local, 50000)))
                    stack.enter_context(patch.object(subprocess, "run", return_value=result))
                    stack.enter_context(patch.object(scope, "ufw_drift", return_value=[], create=True))
                    try:
                        require_ufw_session_ssh()
                    except Fail as exc:
                        self.assertEqual(exc.code, "ufw_ssh_not_allowed")
                        self.assertFalse(exc.rollback)
                        self.assertLessEqual(len(exc.detail), 180)
                        return exc.detail
                    return None

        STOCK_BEFORE = (
            "#\n# rules.before\n#\n# Don't delete these required lines, otherwise there will be errors\n"
            "*filter\n:ufw-before-input - [0:0]\n:ufw-before-output - [0:0]\n"
            ":ufw-before-forward - [0:0]\n:ufw-not-local - [0:0]\n# End required lines\n\n"
            "# allow all on loopback\n-A ufw-before-input -i lo -j ACCEPT\n-A ufw-before-output -o lo -j ACCEPT\n\n"
            "-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
            "-A ufw-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
            "-A ufw-before-forward -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\n"
            "-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny\n"
            "-A ufw-before-input -m conntrack --ctstate INVALID -j DROP\n\n"
            "-A ufw-before-input -p icmp --icmp-type destination-unreachable -j ACCEPT\n"
            "-A ufw-before-input -p icmp --icmp-type time-exceeded -j ACCEPT\n"
            "-A ufw-before-input -p icmp --icmp-type parameter-problem -j ACCEPT\n"
            "-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT\n"
            "-A ufw-before-forward -p icmp --icmp-type echo-request -j ACCEPT\n\n"
            "# allow dhcp client to work\n-A ufw-before-input -p udp --sport 67 --dport 68 -j ACCEPT\n\n"
            "-A ufw-before-input -j ufw-not-local\n"
            "-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN\n"
            "-A ufw-not-local -m addrtype --dst-type MULTICAST -j RETURN\n"
            "-A ufw-not-local -m addrtype --dst-type BROADCAST -j RETURN\n"
            "-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j ufw-logging-deny\n"
            "-A ufw-not-local -j DROP\n\n"
            "-A ufw-before-input -p udp -d 224.0.0.251 --dport 5353 -j ACCEPT\n"
            "-A ufw-before-input -p udp -d 239.255.255.250 --dport 1900 -j ACCEPT\n\n"
            "# don't delete the 'COMMIT' line or these rules won't be processed\nCOMMIT\n"
        )
        STOCK_BEFORE6 = (
            "*filter\n:ufw6-before-input - [0:0]\n:ufw6-before-output - [0:0]\n:ufw6-before-forward - [0:0]\n"
            "-A ufw6-before-input -i lo -j ACCEPT\n"
            "-A ufw6-before-input -m rt --rt-type 0 -j DROP\n"
            "-A ufw6-before-forward -m rt --rt-type 0 -j DROP\n"
            "-A ufw6-before-input -p icmpv6 --icmpv6-type neighbor-solicitation -m hl --hl-eq 255 -j ACCEPT\n"
            "-A ufw6-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
            "-A ufw6-before-input -m conntrack --ctstate INVALID -j ufw6-logging-deny\n"
            "-A ufw6-before-input -m conntrack --ctstate INVALID -j DROP\n"
            "-A ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j ACCEPT\n"
            "-A ufw6-before-input -p udp -s fe80::/10 --sport 547 -d fe80::/10 --dport 546 -j ACCEPT\n"
            "-A ufw6-before-input -p udp -d ff02::fb --dport 5353 -j ACCEPT\n"
            "COMMIT\n"
        )
        NAT = (
            "# NAT for wg0\n*nat\n:POSTROUTING ACCEPT [0:0]\n"
            "-A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE\n"
            "-A PREROUTING -i eth0 -p udp --dport 51820 -j DNAT --to-destination 10.8.0.2\nCOMMIT\n\n"
        )

        def _drift(self, before, before6=None, after="garbage that ufw-docker wrote\n", template=None, ipv6=False, port=22, ipv6_setting="yes", md5_error=False, output_policy=None):
            with tempfile.TemporaryDirectory(prefix="aegis-drift-") as directory, ExitStack() as stack:
                root = Path(directory)
                etc, share = root / "etc", root / "share"
                etc.mkdir()
                share.mkdir()
                (etc / "before.rules").write_text(before)
                (etc / "before6.rules").write_text(before6 if before6 is not None else self.STOCK_BEFORE6)
                (etc / "after.rules").write_text(after)
                (etc / "after6.rules").write_text(after)
                if template is not None:
                    (share / ("before6.rules" if ipv6 else "before.rules")).write_text(template)
                defaults = root / "default-ufw"
                defaults.write_text("IPV6=" + ipv6_setting + "\n" + ("DEFAULT_OUTPUT_POLICY=" + output_policy + "\n" if output_policy else ""))
                stack.enter_context(patch.object(scope, "UFW_ETC", etc))
                stack.enter_context(patch.object(scope, "UFW_TEMPLATE_DIRS", (share,)))
                stack.enter_context(patch.object(scope, "UCF_HASHFILE", root / "absent-hashfile"))
                stack.enter_context(patch.object(scope, "UFW_DEFAULTS", defaults))
                stack.enter_context(patch.object(scope, "dpkg_conffile_md5", return_value={}))
                if md5_error:
                    stack.enter_context(patch.object(hashlib, "md5", side_effect=ValueError("[digital envelope routines] unsupported")))
                return ufw_drift(ipv6, port)

        def test_before_rules_stock_and_vpn_hosts_admit(self):
            # Stock, by package checksum and by analysis alone.
            self.assertEqual(self._drift(self.STOCK_BEFORE, template=self.STOCK_BEFORE), [])
            self.assertEqual(self._drift(self.STOCK_BEFORE), [])
            self.assertEqual(self._drift(self.STOCK_BEFORE6, ipv6=True), [])
            # WireGuard/OpenVPN NAT block, ufw-docker after.rules, explicit jump then a later DROP.
            self.assertEqual(self._drift(self.NAT + self.STOCK_BEFORE, template=self.STOCK_BEFORE), [])
            docker_after = "*filter\n:ufw-user-forward - [0:0]\n:DOCKER-USER - [0:0]\n-A DOCKER-USER -j RETURN -s 10.0.0.0/8\n-A ufw-after-input -p tcp --dport 22 -j DROP\nCOMMIT\n"
            self.assertEqual(self._drift(self.STOCK_BEFORE, after=docker_after), [])
            after_jump = self.STOCK_BEFORE.replace("COMMIT\n", "-A ufw-before-input -j ufw-user-input\n-A ufw-before-input -p tcp --dport 22 -j DROP\nCOMMIT\n")
            self.assertEqual(self._drift(after_jump), [])
            # Rules that cannot touch TCP to the SSH port.
            harmless = self.STOCK_BEFORE.replace("COMMIT\n", "-A ufw-before-input -p udp --dport 51820 -j DROP\n-A ufw-before-input -p tcp --dport 8000:9000 -j DROP\n-A ufw-before-input -p tcp -m multiport --dports 80,443 -j REJECT\n-A ufw-before-input -p tcp --dport 22 -s 10.8.0.0/24 -j ACCEPT\n-A ufw-before-input -m addrtype --dst-type MULTICAST -j DROP\nCOMMIT\n")
            self.assertEqual(self._drift(harmless), [])
            # FIPS: md5 unavailable is a slow path, never an exception.
            self.assertEqual(self._drift(self.STOCK_BEFORE, template=self.STOCK_BEFORE, md5_error=True), [])

        def test_before_rules_ssh_blockers_refuse(self):
            drop = "-A ufw-before-input -p tcp --dport 22 -j DROP"
            for rule, port in (
                (drop, 22),
                ("-A ufw-before-input -p tcp -m multiport --dports 22,80 -j REJECT --reject-with tcp-reset", 22),
                ("-A ufw-before-input -p tcp --dport 2000:3000 -j DROP", 2222),
                ("-A ufw-before-input -s 198.51.100.0/24 -j DROP", 22),
                ("-A ufw-before-input -p tcp ! --dport 80 -j DROP", 22),
                ("-A ufw-before-input -p tcp --dport 22 -j RETURN", 22),
                ("-A ufw-before-input -j f2b-sshd", 22),
                ("-A ufw-before-input -p tcp --dport ssh -g custom-chain", 22),
                ("-I ufw-before-input -p tcp --dport 22 -j DROP", 22),
                ("-A ufw-not-local -p tcp --dport 22 -j DROP", 22),
            ):
                with self.subTest(rule=rule):
                    text = self.STOCK_BEFORE.replace("-A ufw-before-input -j ufw-not-local\n", rule + "\n-A ufw-before-input -j ufw-not-local\n", 1)
                    if rule.startswith("-A ufw-not-local"):
                        text = self.STOCK_BEFORE.replace("-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN\n", rule + "\n-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN\n", 1)
                    problems = self._drift(text, template=self.STOCK_BEFORE, port=port)
                    self.assertEqual(len(problems), 1, problems)
                    self.assertIn("custom rule in before.rules", problems[0])
                    self.assertIn("blocks SSH port " + str(port), problems[0])
                    self.assertIn(rule.split(" -j ")[0][:40], problems[0])
                    self.assertLessEqual(len(problems[0]), 180)
            # Forward chains never carry the session; replies that provably
            # leave from another source port are not SSH replies.
            quiet = (
                "*nat\n:POSTROUTING ACCEPT [0:0]\n-A POSTROUTING -s 10.8.0.0/24 -o eth0 -j MASQUERADE\n-A POSTROUTING -j SNAT --to-source 192.0.2.1\nCOMMIT\n"
                + self.STOCK_BEFORE.replace("COMMIT\n", "-A ufw-before-forward -p tcp --dport 22 -j DROP\n-A ufw-before-output -p udp --dport 53 -j DROP\n-A ufw-before-output -p tcp --sport 80 -j DROP\nCOMMIT\n")
            )
            self.assertEqual(self._drift(quiet), [])
            # IPv6 session: before6.rules decides; before.rules does not.
            six = self.STOCK_BEFORE6.replace("COMMIT\n", "-A ufw6-before-input -p tcp --dport 22 -j DROP\nCOMMIT\n")
            self.assertIn("before6.rules blocks SSH port 22", self._drift(self.STOCK_BEFORE, before6=six, ipv6=True)[0])
            self.assertEqual(self._drift(self.STOCK_BEFORE.replace("COMMIT\n", drop + "\nCOMMIT\n"), ipv6=True), [])
            self.assertEqual(self._drift(self.STOCK_BEFORE6, ipv6=True, ipv6_setting="no"), ["IPV6 is not yes in /etc/default/ufw, so an IPv6 SSH session cannot be admitted"])

        def test_before_rules_bypasses_before_ufw_before_input_refuse(self):
            ssh = "-p tcp --dport 22"
            stock = self.STOCK_BEFORE
            cases = {
                "raw PREROUTING DROP": "*raw\n-A PREROUTING " + ssh + " -j DROP\nCOMMIT\n" + stock,
                "raw PREROUTING NOTRACK": "*raw\n-A PREROUTING " + ssh + " -j CT --notrack\nCOMMIT\n" + stock,
                "raw DROP policy": "*raw\n:PREROUTING DROP [0:0]\nCOMMIT\n" + stock,
                "mangle PREROUTING MARK": "*mangle\n-A PREROUTING " + ssh + " -j MARK --set-mark 1\nCOMMIT\n" + stock,
                "mangle INPUT DROP": "*mangle\n-I INPUT " + ssh + " -j DROP\nCOMMIT\n" + stock,
                "nat PREROUTING REDIRECT": "*nat\n-A PREROUTING " + ssh + " -j REDIRECT --to-ports 2222\nCOMMIT\n" + stock,
                "nat PREROUTING DNAT": "*nat\n-A PREROUTING -p tcp -m tcp --dport 22 -j DNAT --to-destination 10.8.0.2\nCOMMIT\n" + stock,
                "filter -I INPUT": stock.replace("COMMIT\n", "-I INPUT " + ssh + " -j DROP\nCOMMIT\n"),
                "filter -A INPUT": stock.replace("COMMIT\n", "-A INPUT -s 198.51.100.0/24 -j REJECT\nCOMMIT\n"),
                "before-logging-input": stock.replace("COMMIT\n", "-A ufw-before-logging-input " + ssh + " -j DROP\nCOMMIT\n"),
                "logging-input jump": stock.replace("COMMIT\n", "-A ufw-before-logging-input -j sshguard\nCOMMIT\n"),
                # b: --ports is source OR destination; a source-port DROP hits every client.
                "multiport --ports": stock.replace("COMMIT\n", "-A ufw-before-input -p tcp -m multiport --ports 80 -j DROP\nCOMMIT\n"),
                "multiport --sports": stock.replace("COMMIT\n", "-A ufw-before-input -p tcp -m multiport --sports 1024:65535 -j DROP\nCOMMIT\n"),
                "source port range": stock.replace("COMMIT\n", "-A ufw-before-input -p tcp --sport 1024:65535 -j DROP\nCOMMIT\n"),
                # c: only the bare jump ends the scan.
                "conditional user jump": stock.replace("COMMIT\n", "-A ufw-before-input -s 10.0.0.0/8 -j ufw-user-input\n-A ufw-before-input " + ssh + " -j DROP\nCOMMIT\n"),
                "commented user jump": stock.replace("COMMIT\n", "-A ufw-before-input -m comment --comment x -j ufw-user-input\n-A ufw-before-input " + ssh + " -j DROP\nCOMMIT\n"),
                # d: chains reached from the walk are followed.
                "logging-deny DROP": stock.replace("COMMIT\n", "-A ufw-logging-deny " + ssh + " -j DROP\nCOMMIT\n"),
                "logging-allow REJECT": stock.replace("COMMIT\n", "-A ufw-logging-allow -j REJECT\nCOMMIT\n"),
            }
            for label, text in cases.items():
                with self.subTest(label=label):
                    problems = self._drift(text, template=stock)
                    self.assertEqual(len(problems), 1, problems)
                    self.assertTrue(problems[0].startswith("custom rule in before.rules blocks SSH port 22"), problems[0])
            # The bare jump still ends the scan.
            self.assertEqual(self._drift(stock.replace("COMMIT\n", "-A ufw-before-input -j ufw-user-input\n-A ufw-before-input " + ssh + " -j DROP\nCOMMIT\n")), [])
            # An unknown table refuses.
            self.assertIn("could not be parsed", self._drift("*broute\n-A BROUTING -j DROP\nCOMMIT\n" + stock)[0])

        def test_before_rules_reply_path_refuses(self):
            stock = self.STOCK_BEFORE
            reply = "-p tcp --sport 22"
            cases = {
                "raw OUTPUT": "*raw\n-A OUTPUT " + reply + " -j DROP\nCOMMIT\n" + stock,
                "mangle OUTPUT": "*mangle\n-A OUTPUT " + reply + " -j DROP\nCOMMIT\n" + stock,
                "mangle POSTROUTING": "*mangle\n-A POSTROUTING " + reply + " -j MARK --set-mark 1\nCOMMIT\n" + stock,
                "nat OUTPUT": "*nat\n-A OUTPUT " + reply + " -j REDIRECT --to-ports 2222\nCOMMIT\n" + stock,
                "security OUTPUT": "*security\n-A OUTPUT " + reply + " -j DROP\nCOMMIT\n" + stock,
                "filter OUTPUT": stock.replace("COMMIT\n", "-I OUTPUT " + reply + " -j REJECT\nCOMMIT\n"),
                "raw OUTPUT policy": "*raw\n:OUTPUT DROP [0:0]\nCOMMIT\n" + stock,
                "before-logging-output": stock.replace("COMMIT\n", "-A ufw-before-logging-output " + reply + " -j DROP\nCOMMIT\n"),
                "before-output sports": stock.replace("COMMIT\n", "-A ufw-before-output -p tcp -m multiport --sports 20:30 -j DROP\nCOMMIT\n"),
                "before-output ports": stock.replace("COMMIT\n", "-A ufw-before-output -p tcp -m multiport --ports 22,80 -j DROP\nCOMMIT\n"),
                "before-output client dport": stock.replace("COMMIT\n", "-A ufw-before-output -p tcp --dport 32768:60999 -j DROP\nCOMMIT\n"),
                "before-output jump": stock.replace("COMMIT\n", "-A ufw-before-output -j egress-guard\nCOMMIT\n"),
                "before-output to logging": stock.replace("COMMIT\n", "-A ufw-logging-deny -p tcp -j DROP\nCOMMIT\n"),
            }
            for label, text in cases.items():
                with self.subTest(label=label):
                    problems = self._drift(text, template=stock)
                    self.assertEqual(len(problems), 1, problems)
                    self.assertTrue(problems[0].startswith("custom rule in before.rules blocks SSH port 22"), problems[0])
            # Without the stock ESTABLISHED accept, a deny-outgoing policy drops the replies.
            bare = stock.replace("-A ufw-before-output -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n", "")
            self.assertEqual(self._drift(bare, output_policy="ACCEPT"), [])
            for policy in ('"DROP"', "REJECT"):
                with self.subTest(policy=policy):
                    problems = self._drift(bare, output_policy=policy)
                    self.assertEqual(len(problems), 1, problems)
                    self.assertIn("ESTABLISHED", problems[0])
            self.assertEqual(self._drift(stock, output_policy='"DROP"'), [])

        def test_executable_init_scripts_must_be_stock(self):
            stock = "#!/bin/sh\nset -e\ncase \"$1\" in\nstart) ;;\nesac\n"
            custom = stock + "iptables -I INPUT -p tcp --dport 22 -j DROP\n"
            with tempfile.TemporaryDirectory(prefix="aegis-init-") as directory, ExitStack() as stack:
                root = Path(directory)
                etc, share = root / "etc", root / "share"
                etc.mkdir()
                share.mkdir()
                (etc / "before.rules").write_text(self.STOCK_BEFORE)
                (share / "before.rules").write_text(self.STOCK_BEFORE)
                (etc / "before6.rules").write_text(self.STOCK_BEFORE6)
                (share / "before6.rules").write_text(self.STOCK_BEFORE6)
                (root / "default-ufw").write_text("IPV6=yes\n")
                stack.enter_context(patch.object(scope, "UFW_ETC", etc))
                stack.enter_context(patch.object(scope, "UFW_TEMPLATE_DIRS", (share,)))
                stack.enter_context(patch.object(scope, "UCF_HASHFILE", root / "absent"))
                stack.enter_context(patch.object(scope, "UFW_DEFAULTS", root / "default-ufw"))
                stack.enter_context(patch.object(scope, "dpkg_conffile_md5", return_value={}))
                self.assertEqual(ufw_drift(False, 22), [])
                for name in ("before.init", "after.init"):
                    with self.subTest(name=name):
                        script = etc / name
                        script.write_text(custom)
                        os.chmod(script, 0o640)
                        self.assertEqual(ufw_drift(False, 22), [])
                        os.chmod(script, 0o750)
                        problems = ufw_drift(False, 22)
                        self.assertEqual(len(problems), 1, problems)
                        self.assertTrue(problems[0].startswith(name + " is executable"), problems[0])
                        self.assertLessEqual(len(problems[0]), 180)
                        # The packaged script, executable or not, passes.
                        (share / name).write_text(stock)
                        script.write_text(stock)
                        self.assertEqual(ufw_drift(False, 22), [])
                        self.assertEqual(ufw_drift(True, 22), [])
                        script.unlink()

        def test_before_rules_unparsable_refuses(self):
            for text in (
                self.STOCK_BEFORE.replace("COMMIT\n", ""),
                "-A ufw-before-input -i lo -j ACCEPT\n",
                self.STOCK_BEFORE.replace("-A ufw-before-input -i lo -j ACCEPT\n", "-D ufw-before-input -i lo -j ACCEPT\n"),
                self.STOCK_BEFORE.replace("-A ufw-before-input -i lo -j ACCEPT\n", "-A ufw-before-input -m comment --comment \"unterminated\n"),
                "",
            ):
                with self.subTest(text=text[-60:]):
                    problems = self._drift(text)
                    self.assertEqual(len(problems), 1, problems)
                    self.assertIn("could not be parsed", problems[0])
            with patch.object(scope, "read_regular", side_effect=Fail("package_hash", "13", True)):
                self.assertIn("unreadable", self._drift(self.STOCK_BEFORE)[0])

        def test_drift_reaches_admission_with_the_session_port(self):
            v4 = "### tuple ### allow tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in\n"
            with tempfile.TemporaryDirectory(prefix="aegis-drift-admit-") as directory:
                path4 = Path(directory) / "user.rules"
                path4.write_text(v4)
                with ExitStack() as stack:
                    stack.enter_context(patch.object(scope, "UFW_USER_FILES", (path4, path4)))
                    stack.enter_context(patch.object(scope, "session_endpoint", return_value=("203.0.113.10", 2222, "192.0.2.1", 50000)))
                    stack.enter_context(patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"Status: active\n", b"")))
                    drift = stack.enter_context(patch.object(scope, "ufw_drift", return_value=["custom rule in /etc/ufw/before.rules blocks SSH port 2222: -A ufw-before-input -j DROP"]))
                    with self.assertRaises(Fail) as caught:
                        require_ufw_session_ssh()
                    self.assertEqual(caught.exception.code, "ufw_ssh_not_allowed")
                    self.assertIn("blocks SSH port 2222", caught.exception.detail)
                    drift.assert_called_once_with(False, 2222)

        def test_active_ufw_rechecks_session_before_reload(self):
            directory, saved = _rollback_tree()
            try:
                user4, user6 = directory / "user.rules", directory / "user6.rules"
                for path in (user4, user6):
                    path.write_text("*filter\n### END RULES ###\nCOMMIT\n")
                for outcome in ("pass", "refuse"):
                    events = []

                    def check(*_args, **_kwargs):
                        events.append("check")
                        if outcome == "refuse":
                            raise Fail("ufw_ssh_not_allowed", "a UFW deny/reject for SSH port 22 comes first", False)

                    with self.subTest(outcome=outcome), ExitStack() as stack:
                        stack.enter_context(patch.object(scope, "UFW_USER_FILES", (user4, user6)))
                        stack.enter_context(patch.object(scope, "retire_overriding_filter"))
                        stack.enter_context(patch.object(scope, "install_firewall_unit"))
                        stack.enter_context(patch.object(scope, "arm"))
                        stack.enter_context(patch.object(scope, "require_ufw_session_ssh", side_effect=check))
                        stack.enter_context(patch.object(scope, "run", side_effect=lambda argv, **_kw: events.append(" ".join(argv)) or b""))
                        if outcome == "pass":
                            apply_active_ufw([22, 443, 9445], [22], False)
                            self.assertEqual(events, ["check", "ufw reload"])
                        else:
                            with self.assertRaises(Fail) as caught:
                                apply_active_ufw([22, 443, 9445], [22], False)
                            self.assertEqual(caught.exception.code, "ufw_ssh_not_allowed")
                            self.assertTrue(caught.exception.rollback)
                            self.assertEqual(events, ["check"])
            finally:
                _restore_tree(directory, saved)

        def test_failed_switch_to_ufw_reloads_the_retired_nft_table(self):
            for failing in ("write", "reload"):
                directory, saved = _rollback_tree()
                try:
                    (ETC / "firewall.nft").write_text("table inet aegis_own {}\n")
                    user4, user6 = directory / "user.rules", directory / "user6.rules"
                    for path in (user4, user6):
                        path.write_text("*filter\n### END RULES ###\nCOMMIT\n")
                    commands = []

                    def record(argv, *args, **kwargs):
                        commands.append(" ".join(str(item) for item in argv))
                        if failing == "reload" and list(argv[:2]) == ["ufw", "reload"]:
                            raise Fail("command_failed", "ufw: reload", True)
                        return subprocess.CompletedProcess(argv, 0, b"", b"")

                    with self.subTest(failing=failing), ExitStack() as stack:
                        stack.enter_context(patch.object(scope, "UFW_USER_FILES", (user4, user6)))
                        stack.enter_context(patch.object(scope, "require_ufw_session_ssh"))
                        stack.enter_context(patch.object(scope, "retire_overriding_filter", side_effect=lambda: commands.append("retire")))
                        stack.enter_context(patch.object(scope, "which", return_value=True))
                        stack.enter_context(patch.object(shutil, "which", return_value="/usr/sbin/nft"))
                        stack.enter_context(patch.object(subprocess, "run", side_effect=record))
                        stack.enter_context(patch.object(scope, "run", side_effect=lambda argv, **_kw: record(argv).stdout))
                        if failing == "write":
                            stack.enter_context(patch.object(scope, "write_ufw_user_file", side_effect=Fail("firewall", "restore: No space left on device", True)))
                        with self.assertRaises(Fail):
                            apply_active_ufw([22, 443, 9445], [22], True)
                        loads = [command for command in commands if command.endswith("-f " + str(ETC / "firewall.nft"))]
                        self.assertEqual(len(loads), 1, commands)
                        self.assertLess(commands.index("retire"), commands.index(loads[0]))
                finally:
                    _restore_tree(directory, saved)

        def test_recheck_refusal_and_rollback_never_reload_ufw(self):
            admin = "*filter\n### tuple ### deny tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n-A ufw-user-input -p tcp --dport 22 -j DROP\n### END RULES ###\nCOMMIT\n"
            for decision in ("install", "update"):
                with self.subTest(decision=decision), tempfile.TemporaryDirectory(prefix="aegis-ufw-") as ufw_dir:
                    directory, saved = _rollback_tree()
                    try:
                        user4, user6 = Path(ufw_dir) / "user.rules", Path(ufw_dir) / "user6.rules"
                        for path in (user4, user6):
                            path.write_text(admin)
                        before = {path: path.read_bytes() for path in (user4, user6)}
                        items = []
                        if decision == "update":
                            STATE.write_text("{}")
                            for index, path in enumerate((user4, user6)):
                                backup = directory / ("%02d-%s" % (index, path.name))
                                backup.write_bytes(before[path])
                                items.append({"path": str(path), "backup": str(backup), "mode": 0o640, "sha256": hashlib.sha256(before[path]).hexdigest()})
                            save_journal({"armed": [{"step": "files", "items": items}], "decision": "update"})
                        else:
                            save_journal({"armed": [{"step": "dirs", "paths": [str(ETC)]}], "decision": "install"})
                        commands = []

                        def record(argv, *args, **kwargs):
                            commands.append(" ".join(str(item) for item in argv))
                            return subprocess.CompletedProcess(argv, 0, b"active\n", b"")

                        with ExitStack() as stack:
                            stack.enter_context(patch.object(scope, "UFW_USER_FILES", (user4, user6)))
                            stack.enter_context(patch.object(scope, "which", side_effect=lambda name: name == "ufw"))
                            stack.enter_context(patch.object(scope, "ufw_status", return_value="active"))
                            stack.enter_context(patch.object(subprocess, "run", side_effect=record))
                            stack.enter_context(patch.object(scope, "run", side_effect=lambda argv, **_kw: record(argv).stdout))
                            stack.enter_context(patch.object(scope, "install_firewall_unit"))
                            stack.enter_context(patch.object(scope, "require_ufw_session_ssh", side_effect=Fail("ufw_ssh_not_allowed", "a UFW deny/reject for SSH port 22 comes first", False)))
                            with self.assertRaises(Fail) as caught:
                                apply_active_ufw([22, 443, 9445], [22], decision == "update")
                            self.assertTrue(caught.exception.rollback)
                            self.assertEqual({path: path.read_bytes() for path in (user4, user6)}, before)
                            rollback(spawn=_quiet_spawn([]), rooted=False)
                        self.assertFalse([command for command in commands if command.startswith("ufw")], commands)
                        self.assertEqual({path: path.read_bytes() for path in (user4, user6)}, before)
                    finally:
                        _restore_tree(directory, saved)

        def test_refusal_names_the_cause_and_a_first_position_allow(self):
            v4 = "203.0.113.10"
            insert = "ufw insert 1 allow from 203.0.113.10 to any port 22 proto tcp"
            allow = "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n"
            deny_first = "### tuple ### deny tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n" + allow
            detail = self._admission(deny_first, "", v4)
            self.assertIn("deny", detail)
            self.assertTrue(detail.endswith(insert), detail)
            scoped = "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in_wg0\n"
            detail = self._admission(scoped, "", v4)
            self.assertIn("interface", detail)
            self.assertTrue(detail.endswith(insert), detail)
            other = "### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in\n"
            detail = self._admission(other, "", v4)
            self.assertIn("no UFW allow", detail)
            self.assertTrue(detail.endswith(insert), detail)
            # An empty rule list has no position 1.
            detail = self._admission("", "", v4)
            self.assertTrue(detail.endswith("ufw allow from 203.0.113.10 to any port 22 proto tcp"), detail)
            # IPv6 goes to the top of the IPv6 rules.
            detail = self._admission(other, "### tuple ### deny tcp 2222 ::/0 any ::/0 in\n", "2001:db8::10", 2222)
            self.assertTrue(detail.endswith("ufw prepend allow from 2001:db8::10 to any port 2222 proto tcp"), detail)
            for text in (deny_first, scoped, other, ""):
                self.assertNotIn("ufw allow 22/tcp", self._admission(text, "", v4))
            self.assertIsNone(self._admission(allow, "", v4))
            # The status text handed to admission decides too.
            self.assertIn("status", self._admission(allow, "", v4, status=b"Status: inactive\n"))

        def test_session_family_selects_rules(self):
            with tempfile.TemporaryDirectory(prefix="aegis-family-") as directory:
                rules4, rules6 = Path(directory) / "user.rules", Path(directory) / "user6.rules"
                rules4.write_text("### tuple ### allow tcp 22 0.0.0.0/0 any 203.0.113.0/24 in\n")
                rules6.write_text("### tuple ### allow tcp 22 ::/0 any 2001:db8::/32 in\n")
                result = subprocess.CompletedProcess([], 0, b"Status: active\nOpenSSH ALLOW IN Anywhere\n", b"")
                for client, local in (("203.0.113.10", "192.0.2.1"), ("2001:db8::10", "2001:db8::1")):
                    with self.subTest(client=client), patch.object(scope, "UFW_USER_FILES", (rules4, rules6)), patch.object(scope, "session_endpoint", return_value=(client, 22, local, 12345)), patch.object(subprocess, "run", return_value=result), patch.object(scope, "ufw_drift", return_value=[]) as drift:
                        require_ufw_session_ssh([22, 2222])
                        drift.assert_called_once_with(":" in client, 22)

        def test_self_test_guard_refuses_host_paths(self):
            if HOST_PATH_HITS is None:
                self.skipTest("guard is armed by self_test()")
            before = list(HOST_PATH_HITS)
            try:
                for argv in (["ufw", "reload"], ["/usr/sbin/nft", "-f", "x"], ["systemctl", "stop", "aegis-own-relay.service"], ["ip6tables", "-S"], ["/bin/sh", "/etc/aegis-own/firewall.restore"]):
                    with self.subTest(argv=argv[0]), self.assertRaises(PermissionError):
                        subprocess.run(argv, capture_output=True, timeout=5, check=False)
                self.assertTrue(which("ufw") and shutil.which("nft") == "/usr/sbin/nft")
                self.assertEqual(len(HOST_PATH_HITS), len(before) + 6)
                HOST_PATH_HITS[:] = before
                with self.assertRaises(PermissionError):
                    open("/etc/ufw/user.rules", encoding="utf-8")
                with self.assertRaises(PermissionError):
                    os.open("/var/lib/ucf/hashfile", os.O_RDONLY)
                self.assertFalse(Path("/usr/share/ufw/iptables/before.rules").is_file())
                self.assertEqual(HOST_PATH_HITS[len(before):], ["/etc/ufw/user.rules", "/var/lib/ucf/hashfile", "/usr/share/ufw/iptables/before.rules"])
                HOST_PATH_HITS[:] = before
                # A CI checkout under /var/lib (self-hosted runners) is not a
                # host path; the production roots under /var/lib still are.
                self.assertFalse(host_path_hit("/var/lib/aegis-runner/work/aegis/aegis-provision/src/install.rs"))
                self.assertFalse(host_path_hit("/var/lib/aegis-own-other/state.json"))
                self.assertTrue(host_path_hit("/var/lib/aegis-own/state.json"))
                self.assertTrue(host_path_hit("/var/lib/aegis-own"))
                self.assertTrue(host_path_hit("/var/lib/dpkg/info/ufw.conffiles"))
                self.assertEqual(HOST_PATH_HITS[len(before):], ["/var/lib/aegis-own/state.json", "/var/lib/aegis-own", "/var/lib/dpkg/info/ufw.conffiles"])
            finally:
                HOST_PATH_HITS[:] = before

        def test_snapshot_of_fixture_ufw_rules_restores_through_a_stub(self):
            directory, saved = _rollback_tree()
            try:
                user4 = UFW_USER_FILES[0]
                self.assertFalse(str(user4).startswith("/etc/"))
                user4.parent.mkdir(parents=True, exist_ok=True)
                user4.write_text("*filter\n### END RULES ###\nCOMMIT\n")
                STATE.write_text("{}")
                snapshot_update_files()
                items = [step for step in json.loads(JOURNAL.read_text())["armed"] if step.get("step") == "files"][0]["items"]
                self.assertIn(str(user4), [item["path"] for item in items])
                user4.write_text("changed by the update\n")
                with patch.object(scope, "reapply_firewall") as reload_stub:
                    restore_saved_files(items)
                reload_stub.assert_called_once_with(reload_ufw=True)
                self.assertEqual(user4.read_text(), "*filter\n### END RULES ###\nCOMMIT\n")
            finally:
                user4.unlink(missing_ok=True)
                _restore_tree(directory, saved)

        def test_readonly_preflight_failure_never_rolls_back(self):
            with patch.object(scope, "preflight", side_effect=OSError("unreadable")), patch.object(scope, "rollback") as undo, patch.object(scope, "write_error"):
                self.assertEqual(main(["installer", "preflight", "admit"]), 2)
                undo.assert_not_called()

        def test_closed_stdout_exits_two_not_interpreter_120(self):
            here = str(Path(__file__).resolve())
            swallowed = (
                "import importlib.util, sys\n"
                "spec = importlib.util.spec_from_file_location('installer', sys.argv[1])\n"
                "mod = importlib.util.module_from_spec(spec)\n"
                "spec.loader.exec_module(mod)\n"
                "def fake(argv):\n"
                "    try:\n"
                "        mod.emit({'invitation': 'x' * 70000})\n"
                "    except BrokenPipeError:\n"
                "        mod.write_error('commit_applied', 'BrokenPipeError')\n"
                "        return 2\n"
                "    return 0\n"
                "mod.main = fake\n"
                "sys.exit(mod.run_cli(['installer', 'commit']))\n"
            )
            for argv in ([sys.executable, "-I", "-B", here], [sys.executable, "-I", "-B", "-c", swallowed, here]):
                with self.subTest(argv=argv[3][:12]):
                    read_end, write_end = os.pipe()
                    os.close(read_end)
                    try:
                        result = subprocess.run(argv, stdout=write_end, stderr=subprocess.PIPE, timeout=60, check=False)
                    finally:
                        os.close(write_end)
                    self.assertEqual(result.returncode, 2, result.stderr[-300:])
                    self.assertNotIn(b"Traceback", result.stderr)

        def test_admit_returns_after_admission_without_slow_facts(self):
            with ExitStack() as stack:
                stack.enter_context(patch.object(scope, "require_root"))
                stack.enter_context(patch.object(scope, "preflight_firewall"))
                stack.enter_context(patch.object(scope, "load_journal", return_value=None))
                stack.enter_context(patch.object(scope, "read_os_release", return_value=("ubuntu", "22.04")))
                for name in ("ufw_status", "foreign_units", "sudo_mode", "existing_record", "listening_tcp_ports"):
                    stack.enter_context(patch.object(scope, name, side_effect=AssertionError(name + " in admit")))
                body = preflight(True)
            self.assertTrue(body["admitted"])
            self.assertEqual(body["os_id"], "ubuntu")
            # Budget: the client's admit limit covers both UFW probes and the package check.
            install_rs = (Path(__file__).resolve().parent.parent / "src" / "install.rs").read_text(encoding="utf-8")
            admit = re.search(r"OWN_SERVER_ADMIT_SECONDS: u64 = (\d+)", install_rs)
            self.assertIsNotNone(admit)
            self.assertGreaterEqual(int(admit[1]), 2 * UFW_STATUS_TIMEOUT + UFW_PACKAGE_TIMEOUT + 5)
            self.assertIn("Duration::from_secs(OWN_SERVER_ADMIT_SECONDS)", install_rs.split('"admit".into(),', 1)[-1].split(".await?", 1)[0])

        def test_preflight_unknown_status(self):
            with patch.object(scope, "require_root"), patch.object(scope, "ufw_status", return_value="unknown"), patch.object(scope, "read_os_release", side_effect=AssertionError("admission must precede facts")):
                with self.assertRaises(Fail) as caught:
                    preflight(True)
                self.assertEqual(caught.exception.code, "ufw_ssh_not_allowed")
                self.assertFalse(caught.exception.rollback)

        def test_proc_session_endpoint(self):
            for local, peer, expected in (
                ("0000000000000000FFFF0000010200C0", "0000000000000000FFFF00000A7100CB", ("203.0.113.10", 22, "192.0.2.1", 50000)),
                ("B80D0120000000000000000001000000", "B80D0120000000000000000010000000", ("2001:db8::10", 22, "2001:db8::1", 50000)),
            ):
                table = "header\n0: " + local + ":0016 " + peer + ":C350 01 0 0 0 0 0 42\n"
                def read_table(path, **kwargs):
                    return table if path.name == "tcp6" else "header\n"
                with self.subTest(peer=peer), patch.object(os, "getpid", return_value=200), patch.object(scope, "proc_comm", side_effect=lambda pid: "sshd" if pid == 100 else "python"), patch.object(scope, "proc_ppid", side_effect=lambda pid: {200: 100, 100: 1}.get(pid)), patch.object(scope, "socket_inodes", return_value=["42"]), patch.object(scope, "tcp_sockets", return_value={"7": (22, "0A"), "8": (2222, "0A")}), patch.object(Path, "read_text", read_table):
                    self.assertEqual(session_endpoint(), expected)

        def test_admission_before_writes(self):
            with patch.object(scope, "require_root"), patch.object(scope, "preflight_firewall", create=True, side_effect=Fail("ufw_ssh_not_allowed", "ufw allow 22/tcp")), patch.object(scope, "ensure_dirs", side_effect=AssertionError("write before admission")), patch.object(scope, "claim_journal") as claim:
                with self.assertRaises(Fail) as caught:
                    materials(Path("unused"), "", "", "", "install")
                self.assertEqual(caught.exception.code, "ufw_ssh_not_allowed")
                self.assertFalse(caught.exception.rollback)
                claim.assert_not_called()

        def test_refusal_writes_no_accounts_units_filter_or_journal(self):
            writers = (
                "ensure_dirs", "ensure_accounts", "claim_journal", "save_journal", "arm",
                "install_binary", "generate_certs", "write_exact", "place_file", "run",
                "unit", "install_firewall_unit", "apply_firewall", "apply_iptables_chain",
                "write_ufw_user_file", "write_state", "rollback",
            )
            for decision in ("install", "update"):
                with self.subTest(decision=decision), tempfile.TemporaryDirectory(prefix="aegis-refuse-") as directory, ExitStack() as stack:
                    stack.enter_context(patch.object(scope, "RUN_LOCK", Path(directory) / "lock"))
                    stack.enter_context(patch.object(scope, "require_root"))
                    stack.enter_context(patch.object(scope, "preflight_firewall", side_effect=Fail("ufw_ssh_not_allowed", "no UFW allow for SSH port 22 from this client; run: ufw allow from 203.0.113.10 to any port 22 proto tcp")))
                    for name in writers:
                        stack.enter_context(patch.object(scope, name, side_effect=AssertionError(name + " after a refusal")))
                    stack.enter_context(patch.object(subprocess, "run", side_effect=AssertionError("command after a refusal")))
                    error = stack.enter_context(patch.object(scope, "write_error"))
                    self.assertEqual(main(["installer", "materials", "src", "ab", "x86_64", "192.0.2.1", decision]), 2)
                    self.assertEqual(error.call_args.args[0], "ufw_ssh_not_allowed")
                    self.assertEqual(error.call_count, 1)
                    self.assertEqual(sorted(path.name for path in Path(directory).iterdir()), ["lock"])

        def test_restored_registry_before_start(self):
            events = []
            def spawn(argv, **kwargs):
                events.append(argv)
                return subprocess.CompletedProcess(argv, 0, b"active\n", b"")
            start_restored_units(spawn)
            self.assertEqual(events[0], [str(BIN), "enrollment", "check", "--config", str(ETC / "authority.toml")])
            events.clear()
            def invalid(argv, **kwargs):
                events.append(argv)
                return subprocess.CompletedProcess(argv, 1, b"", b"registry version")
            with self.assertRaises(Fail) as caught:
                start_restored_units(invalid)
            self.assertEqual(caught.exception.code, "update_registry_incompatible")
            # One retry, then a message that says the server is down.
            self.assertEqual(len(events), 2)
            self.assertTrue(all(argv[1:3] == ["enrollment", "check"] for argv in events))
            self.assertIn("server stopped", caught.exception.detail)
            self.assertIn("retry", caught.exception.detail)

        def test_worst_update_rollback_fits_the_client_commit_limit(self):
            directory, saved = _rollback_tree()
            try:
                BIN.parent.mkdir(parents=True)
                BIN.write_bytes(b"new")
                STATE.write_text("{}")
                backup = directory / "previous-server"
                backup.write_bytes(b"old")
                items = []
                for index, (path, old) in enumerate(((ETC / "firewall.nft", b"table old"), (directory / "aegis-own-relay.service", b"[Unit]\n"), (directory / "user.rules", b"*filter\nCOMMIT\n"))):
                    path.write_bytes(b"changed")
                    copy = directory / ("%02d-%s" % (index, path.name))
                    copy.write_bytes(old)
                    items.append({"path": str(path), "backup": str(copy), "mode": 0o644, "sha256": hashlib.sha256(old).hexdigest()})
                save_journal({"armed": [
                    {"step": "files", "items": items},
                    {"step": "binary", "backup": str(backup), "sha256": hashlib.sha256(b"old").hexdigest()},
                    {"step": "firewall", "backend": "nft", "keep": True},
                    {"step": "started"},
                ], "decision": "update"})
                calls = []

                def record(argv, *args, **kwargs):
                    calls.append((list(argv), kwargs.get("timeout", 0)))
                    return subprocess.CompletedProcess(argv, 0, b"active\n" if "is-active" in argv else b"Status: active\n", b"")

                with patch.object(subprocess, "run", side_effect=record), patch.object(scope, "which", return_value=True):
                    rollback(spawn=record, rooted=False)
                spent = sum(timeout for _argv, timeout in calls)
                self.assertTrue(any(argv[:2] == ["ufw", "reload"] for argv, _t in calls))
                stops = [argv for argv, _t in calls if argv[:2] == ["systemctl", "stop"]]
                starts = [argv for argv, _t in calls if argv[:2] == ["systemctl", "start"]]
                self.assertEqual(len(stops), 1, stops)
                self.assertEqual(sorted(stops[0][2:]), sorted(UNIT_NAMES))
                self.assertEqual(len(starts), 1, starts)
                self.assertLessEqual(spent, rollback_worst_seconds())
                install_rs = (Path(__file__).resolve().parent.parent / "src" / "install.rs").read_text(encoding="utf-8")
                limit = int(re.search(r"OWN_SERVER_COMMIT_SECONDS: u64 = (\d+)", install_rs)[1])
                self.assertGreaterEqual(limit, commit_budget_seconds())
                self.assertGreaterEqual(commit_budget_seconds(), rollback_worst_seconds() + AUTHORITY_START_SECONDS + int(AUTHORITY_READY_SECONDS))
                self.assertLessEqual(limit, 600)
            finally:
                _restore_tree(directory, saved)

        def test_restored_registry_check_retries_once(self):
            events = []
            def slow_once(argv, **kwargs):
                events.append(argv)
                if argv[1:3] == ["enrollment", "check"] and len(events) == 1:
                    raise subprocess.TimeoutExpired(argv, kwargs.get("timeout", 0))
                return subprocess.CompletedProcess(argv, 0, b"active\n", b"")
            start_restored_units(slow_once)
            self.assertEqual([argv[1:3] for argv in events[:2]], [["enrollment", "check"], ["enrollment", "check"]])
            self.assertTrue(any(argv[1] == "start" for argv in events))
            events.clear()
            def always_slow(argv, **kwargs):
                events.append(argv)
                raise subprocess.TimeoutExpired(argv, kwargs.get("timeout", 0))
            with self.assertRaises(Fail) as caught:
                start_restored_units(always_slow)
            self.assertEqual(len(events), 2)
            self.assertIn("server stopped", caught.exception.detail)
            self.assertIn("TimeoutExpired", caught.exception.detail)
            # Units that were never stopped are not reported as stopped.
            events.clear()
            with self.assertRaises(Fail) as caught:
                check_restored_registry(always_slow, stopped=False)
            self.assertNotIn("server stopped", caught.exception.detail)

        def test_format_change_refused(self):
            with self.assertRaises(Fail) as caught:
                require_registry_compatible("future-format", {"registry_format": "aegis-device-registry-v2"})
            self.assertEqual(caught.exception.code, "update_registry_incompatible")

        def test_rollback_invalid_registry_retains_recovery(self):
            directory, saved = _rollback_tree()
            try:
                BIN.parent.mkdir(parents=True)
                BIN.write_bytes(b"new")
                STATE.write_text("{}")
                backup = directory / "previous-server"
                backup.write_bytes(b"old")
                save_journal({"armed": [{"step": "binary", "backup": str(backup), "sha256": hashlib.sha256(b"old").hexdigest()}, {"step": "started"}]})
                events = []
                def spawn(argv, **kwargs):
                    events.append(argv)
                    code = 1 if argv[1:3] == ["enrollment", "check"] else 0
                    return subprocess.CompletedProcess(argv, code, b"", b"")
                with self.assertRaises(Fail) as caught:
                    rollback(spawn, rooted=False)
                self.assertEqual(caught.exception.code, "update_registry_incompatible")
                self.assertEqual(BIN.read_bytes(), b"old")
                self.assertTrue(JOURNAL.is_file())
                self.assertTrue(backup.is_file())
                self.assertFalse(any(argv[1] == "start" for argv in events))
            finally:
                _restore_tree(directory, saved)

        def test_adjacent_admin_rule_preserved(self):
            own = ufw_service_block([443], False).replace(UFW_BEGIN + "\n", "").replace(UFW_END + "\n", "")
            admin = "-A ufw-user-input -s 203.0.113.10 -j ACCEPT\n"
            self.assertEqual(strip_ufw_block(own + admin), admin)
            scoped = own.replace("any 0.0.0.0/0 in", "any 203.0.113.10 in")
            self.assertEqual(strip_ufw_block(scoped), scoped)

        def test_remove_warns_bad_markers(self):
            with tempfile.TemporaryDirectory(prefix="aegis-review-") as directory:
                path = Path(directory) / "user.rules"
                path.write_text(UFW_BEGIN + "\n")
                with patch.object(scope, "UFW_USER_FILES", (path,)), patch.object(scope, "REMOVE_WARNINGS", [], create=True):
                    remove_ufw_service_block()
                    self.assertTrue(scope.REMOVE_WARNINGS)

        def test_remove_warns_lost_allow(self):
            with tempfile.TemporaryDirectory(prefix="aegis-remove-") as directory:
                path = Path(directory) / "user.rules"
                path.write_text(ufw_service_block([443], False))
                with patch.object(scope, "UFW_USER_FILES", (path,)), patch.object(scope, "REMOVE_WARNINGS", []), patch.object(scope, "which", return_value=False):
                    remove_ufw_service_block()
                    self.assertIn("443/tcp", scope.REMOVE_WARNINGS[0])
                    self.assertEqual(path.read_text(), "")

        def test_boot_without_ufw(self):
            with patch.object(shutil, "which", return_value="/nonexistent/aegis-test-ufw"), patch.object(scope, "BIN", Path("/usr/bin/true")):
                result = subprocess.run(["/bin/sh", "-c", ufw_boot_text()], capture_output=True)
            self.assertEqual(result.returncode, 0)

        def test_legacy_journal_code(self):
            with self.assertRaises(Fail) as caught:
                verify_saved_backups({"armed": [{"step": "binary", "backup": "old"}]})
            self.assertEqual(caught.exception.code, "legacy_journal")
            with self.assertRaises(Fail) as caught:
                verify_saved_backups({"armed": [{"step": "files", "items": [{"backup": "old"}]}]})
            self.assertEqual(caught.exception.code, "legacy_journal")

        def test_progress_ignores_a_closed_stderr(self):
            read_fd, write_fd = os.pipe()
            os.close(read_fd)
            saved = sys.stderr
            try:
                sys.stderr = os.fdopen(write_fd, "w", encoding="utf-8")
                progress("firewall")
                progress("services")
                self.assertFalse(sys.stderr.closed)
            finally:
                if sys.stderr is not saved:
                    sys.stderr.close()
                sys.stderr = saved

        def test_committed_delivery_failure(self):
            directory, saved = _rollback_tree()
            try:
                (ETC / "ca.pem").write_bytes(b"ca")
                run_id = "cd" * 16
                save_journal({"armed": [], "decision": "install", "run_id": run_id})
                request = dict(invitation_sha256="ab" * 32, decision="install", profile_b64="", digest=profile_digest([(name, b"" if name == "bundle.json" else b"ca") for name in MEMBERS]), relay_port=443, enroll_port=9445, ssh_port=22, device_id="test", advertise="192.0.2.1", binary_sha256="ab" * 32, product_mode="proxy", run_id=run_id)
                seen = []

                def lost_reply(payload):
                    # What is on disk at the moment the reply is written.
                    seen.append((STATE.is_file() and json.loads(STATE.read_text(encoding="utf-8")), JOURNAL.exists(), "invitation_sha256" in payload and "invitation" not in payload))
                    raise BrokenPipeError()

                with ExitStack() as stack:
                    for name in ("require_root", "copy_authority_key", "init_registry", "write_units", "apply_firewall", "start_units", "wait_for_authority"):
                        stack.enter_context(patch.object(scope, name))
                    stack.enter_context(patch.object(scope, "run", side_effect=lambda argv, **_kw: b'{"public_ports":[443,9445],"public_enroll_port":9445,"authority_sandbox":"","refresh_sandbox":""}' if argv[1:3] == ["installer-enrollment", "plan"] else b""))
                    stack.enter_context(patch.object(scope, "RUN_LOCK", directory / "lock"))
                    stack.enter_context(patch.object(shutil, "chown"))
                    stack.enter_context(patch.object(scope, "firewall_present", return_value=False))
                    stack.enter_context(patch.object(scope, "ssh_ports", return_value=[22]))
                    stack.enter_context(patch.object(scope, "issue_invite", return_value="private-invite"))
                    stack.enter_context(patch.object(scope, "read_request", return_value=request))
                    stack.enter_context(patch.object(scope, "emit", side_effect=lost_reply))
                    undo = stack.enter_context(patch.object(scope, "rollback"))
                    error = stack.enter_context(patch.object(scope, "write_error"))
                    self.assertEqual(main(["installer", "commit"]), 2)
                    undo.assert_not_called()
                    self.assertEqual(error.call_args.args[0], "commit_applied")
                    self.assertNotIn("private-invite", error.call_args.args[1])
                self.assertEqual(len(seen), 1)
                state, journal_left, carried = seen[0]
                self.assertTrue(carried)
                self.assertFalse(journal_left)
                self.assertEqual(state["binary_sha256"], "ab" * 32)
                self.assertEqual(state["relay_port"], 443)
            finally:
                _restore_tree(directory, saved)

        def test_busy_lock_refuses_every_mutating_mode_without_writes(self):
            import fcntl
            with tempfile.TemporaryDirectory(prefix="aegis-lock-") as directory:
                lock = Path(directory) / "aegis-own.lock"
                holder = os.open(lock, os.O_RDWR | os.O_CREAT, 0o600)
                try:
                    fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    for argv in (
                        ["installer", "materials", "src", "ab", "x86_64", "192.0.2.1", "update"],
                        ["installer", "commit"],
                        ["installer", "rollback"],
                        ["installer", "remove", "confirm"],
                        ["installer", "ensure-firewall"],
                    ):
                        with self.subTest(argv=argv[1]), ExitStack() as stack:
                            stack.enter_context(patch.object(scope, "RUN_LOCK", lock, create=True))
                            stack.enter_context(patch.object(scope, "require_root"))
                            for name in ("materials", "commit", "rollback", "remove", "ensure_firewall", "read_request", "save_journal", "write_state"):
                                stack.enter_context(patch.object(scope, name, side_effect=AssertionError(name + " ran while busy")))
                            error = stack.enter_context(patch.object(scope, "write_error"))
                            self.assertEqual(main(argv), 2)
                            self.assertEqual(error.call_args.args[0], "busy")
                    # The read-only probe never waits for the lock.
                    with patch.object(scope, "RUN_LOCK", lock, create=True), patch.object(scope, "preflight", return_value={"ok": True}), patch.object(scope, "emit"):
                        self.assertEqual(main(["installer", "preflight"]), 0)
                finally:
                    os.close(holder)
                # Released: the same mode takes the lock and runs.
                with patch.object(scope, "RUN_LOCK", lock, create=True), patch.object(scope, "require_root"), patch.object(scope, "rollback") as undo:
                    self.assertEqual(main(["installer", "rollback"]), 0)
                    undo.assert_called_once()

        def test_run_id_binds_commit_to_its_own_materials(self):
            directory, saved = _rollback_tree()
            try:
                (ETC / "ca.pem").write_bytes(b"ca")
                (ETC / "wire.json").write_text("{}")
                replies = []
                with ExitStack() as stack:
                    for name in ("require_root", "preflight_firewall", "ensure_dirs", "ensure_accounts", "install_binary", "generate_certs", "run"):
                        stack.enter_context(patch.object(scope, name))
                    stack.enter_context(patch.object(scope, "emit", side_effect=replies.append))
                    materials(Path("src"), "ab", "x86_64", "192.0.2.1", "install")
                    first = replies[-1]["run_id"]
                    self.assertRegex(first, r"^[0-9a-f]{32}$")
                    self.assertEqual(json.loads(JOURNAL.read_text())["run_id"], first)
                    # Another client claims the server before this commit.
                    shred(JOURNAL)
                    materials(Path("src"), "ab", "x86_64", "192.0.2.1", "install")
                    second = replies[-1]["run_id"]
                    self.assertNotEqual(first, second)
                claimed = JOURNAL.read_bytes()
                for presented in (first, None, "", "../" + second):
                    request = {"invitation_sha256": "ab" * 32, "decision": "update", "run_id": presented, "profile_b64": ""}
                    if presented is None:
                        del request["run_id"]
                    with self.subTest(presented=presented), ExitStack() as stack:
                        stack.enter_context(patch.object(scope, "RUN_LOCK", directory / "lock"))
                        stack.enter_context(patch.object(scope, "require_root"))
                        stack.enter_context(patch.object(scope, "read_request", return_value=request))
                        stack.enter_context(patch.object(scope, "snapshot_update_files", side_effect=AssertionError("superseded commit wrote")))
                        undo = stack.enter_context(patch.object(scope, "rollback", side_effect=AssertionError("superseded commit rolled back")))
                        error = stack.enter_context(patch.object(scope, "write_error"))
                        self.assertEqual(main(["installer", "commit"]), 2)
                        self.assertEqual(error.call_args.args[0], "run_superseded")
                        undo.assert_not_called()
                        self.assertEqual(JOURNAL.read_bytes(), claimed)
                # The owner gets past the check.
                with patch.object(scope, "require_root"), patch.object(scope, "snapshot_update_files", side_effect=Fail("lab_fault", "owner passed", False)):
                    with self.assertRaises(Fail) as caught:
                        commit({"invitation_sha256": "ab" * 32, "decision": "update", "run_id": second, "profile_b64": ""})
                    self.assertEqual(caught.exception.detail, "owner passed")
                # finish shreds only its own journal.
                with patch.object(scope, "write_state"), patch.object(scope, "emit"):
                    finish_commit({"run_id": first}, {"ok": True})
                    self.assertTrue(JOURNAL.is_file())
                    finish_commit({"run_id": second}, {"ok": True})
                    self.assertFalse(JOURNAL.exists())
            finally:
                _restore_tree(directory, saved)

        def test_state_recovery_is_not_commit_applied(self):
            for entry in ("claim", "rollback", "reuse"):
                directory, saved = _rollback_tree()
                try:
                    save_journal({"armed": [{"step": "committed", "state": {"binary_sha256": "ab" * 32}}]})
                    with self.subTest(entry=entry), patch.object(scope, "write_state", side_effect=OSError(28, "No space left on device")):
                        with self.assertRaises(Fail) as caught:
                            if entry == "claim":
                                claim_journal("update")
                            elif entry == "rollback":
                                rollback(rooted=False)
                            else:
                                commit_reuse({"device_id": "own-test"})
                        self.assertEqual(caught.exception.code, "state_recovery_failed")
                        self.assertFalse(caught.exception.rollback)
                        self.assertTrue(JOURNAL.is_file())
                finally:
                    _restore_tree(directory, saved)
            # Through main: materials and rollback surface the same code.
            directory, saved = _rollback_tree()
            try:
                save_journal({"armed": [{"step": "committed", "state": {"binary_sha256": "ab" * 32}}]})
                with ExitStack() as stack:
                    stack.enter_context(patch.object(scope, "RUN_LOCK", directory / "lock", create=True))
                    stack.enter_context(patch.object(scope, "require_root"))
                    stack.enter_context(patch.object(scope, "preflight_firewall"))
                    stack.enter_context(patch.object(scope, "write_state", side_effect=OSError(30, "Read-only file system")))
                    error = stack.enter_context(patch.object(scope, "write_error"))
                    self.assertEqual(main(["installer", "materials", "src", "ab", "x86_64", "192.0.2.1", "install"]), 2)
                    self.assertEqual(error.call_args.args[0], "state_recovery_failed")
                    self.assertEqual(main(["installer", "rollback"]), 2)
                    self.assertEqual(error.call_args.args[0], "state_recovery_failed")
            finally:
                _restore_tree(directory, saved)

        def test_commit_applied_only_after_committed(self):
            import ast
            import inspect
            tree = ast.parse(inspect.getsource(scope))
            raisers = set()
            for node in tree.body:
                if not isinstance(node, ast.FunctionDef):
                    continue
                for inner in ast.walk(node):
                    if isinstance(inner, ast.Call) and getattr(inner.func, "id", "") == "Fail" and inner.args and isinstance(inner.args[0], ast.Constant) and inner.args[0].value == "commit_applied":
                        raisers.add(node.name)
            self.assertEqual(raisers, {"commit"})

        def test_root_mode_lets_the_admin_stat_state_without_listing(self):
            directory, saved = _rollback_tree()
            try:
                save_journal({"armed": []})
                mode = stat.S_IMODE(os.stat(directory).st_mode)
                self.assertEqual(mode & 0o007, 0o001, oct(mode))
                self.assertEqual(mode & 0o770, 0o750, oct(mode))
                state = directory / "state.json"
                state.write_text("{}", encoding="utf-8")
                os.chmod(state, 0o644)
                self.assertTrue(state.is_file())
            finally:
                _restore_tree(directory, saved)

        def test_unreadable_state_dir_asks_for_a_privileged_probe(self):
            directory, saved = _rollback_tree()
            try:
                real_stat = os.stat
                denied = set()

                def stat(path, *args, **kwargs):
                    if str(path) in denied:
                        raise PermissionError(13, "Permission denied", str(path))
                    return real_stat(path, *args, **kwargs)

                # Normal paths are unchanged.
                self.assertIsNone(existing_record() if not ROOT.exists() else None)
                STATE.write_text(json.dumps({"binary_sha256": "ab" * 32}))
                self.assertEqual(existing_record()["kind"], "own")
                # A 0750 state dir from before 0751: the SSH user cannot stat inside it.
                denied.update({str(STATE), str(JOURNAL)})
                with patch.object(os, "stat", side_effect=stat):
                    self.assertEqual(existing_record(), {"kind": "needs_privileged_probe"})
                    with ExitStack() as stack:
                        stack.enter_context(patch.object(scope, "read_os_release", return_value=("ubuntu", "22.04")))
                        for name, value in (("ufw_status", "inactive"), ("sudo_mode", "passwordless"), ("listening_tcp_ports", [22]), ("systemd_present", True)):
                            stack.enter_context(patch.object(scope, name, return_value=value))
                        facts = preflight()
                    self.assertEqual(facts["existing"], {"kind": "needs_privileged_probe"})
                    self.assertFalse(facts["open_journal"])
                denied.clear()
                # A journal only root may read also needs the privileged probe.
                save_journal({"armed": [{"step": "committed", "state": {"binary_sha256": "cd" * 32}}]})
                STATE.unlink()
                real_open = Path.open

                def opener(path, *args, **kwargs):
                    if str(path) == str(JOURNAL):
                        raise PermissionError(13, "Permission denied", str(path))
                    return real_open(path, *args, **kwargs)

                with patch.object(Path, "open", opener):
                    self.assertEqual(existing_record(), {"kind": "needs_privileged_probe"})
                self.assertEqual(existing_record()["binary_sha256"], "cd" * 32)
            finally:
                _restore_tree(directory, saved)

        def test_committed_metadata_recovery(self):
            directory, saved = _rollback_tree()
            try:
                pending_state = {"binary_sha256": "ab" * 32}
                save_journal({"armed": [{"step": "committed", "state": pending_state}]})
                self.assertEqual(existing_record()["kind"], "own")
                self.assertEqual(existing_record()["binary_sha256"], "ab" * 32)
                with patch.object(scope, "write_state") as write, patch.object(scope, "emit") as reply:
                    rollback(rooted=False)
                    write.assert_called_once_with(pending_state)
                    reply.assert_called_once_with({"ok": True, "rolled_back": False, "committed": True})
                self.assertFalse(JOURNAL.exists())
            finally:
                _restore_tree(directory, saved)

    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=1).run(unittest.defaultTestLoader.loadTestsFromTestCase(ReviewTests))
    if not result.wasSuccessful():
        raise SystemExit("review regressions failed")


# Self-test only: host paths it must never open or stat. A Linux runner with
# ufw installed has /etc/ufw/*.rules as root:root 0640, so a leaked read
# fails there with EACCES while macOS (no /etc/ufw) passes silently. Every
# attempt is recorded, even where the caller swallows the OSError.
# Only the production roots under /var/lib: a CI checkout may itself live
# under /var/lib (self-hosted runners use /var/lib/aegis-runner), and the
# self-test must still read its own source there.
HOST_PATH_PREFIXES = ("/etc/", "/usr/share/ufw", "/usr/share/doc/", "/var/lib/aegis-own/", "/var/lib/ucf/", "/var/lib/dpkg/")
HOST_PATH_HITS: list[str] | None = None


def host_path_hit(path: object) -> bool:
    if HOST_PATH_HITS is None or isinstance(path, int):
        return False
    try:
        text = os.fsdecode(path)  # type: ignore[arg-type]
    except TypeError:
        return False
    if text.startswith("/private/etc/"):
        text = text[len("/private"):]
    if any(text.startswith(prefix) or text == prefix.rstrip("/") for prefix in HOST_PATH_PREFIXES):
        HOST_PATH_HITS.append(text)
        return True
    return False


# Commands the self-test must never really run (it may run as root on a CI
# runner): firewall, units, accounts, packages. Tests stub them instead.
GUARDED_COMMANDS = (
    "ufw", "nft", "iptables", "ip6tables", "iptables-restore", "ip6tables-restore",
    "systemctl", "useradd", "userdel", "usermod", "groupadd", "groupdel", "apt-get", "aegis-server",
)


def host_path_audit(event: str, args: tuple) -> None:
    if HOST_PATH_HITS is None:
        return
    if event == "open" and args and host_path_hit(args[0]):
        raise PermissionError(13, "self-test touched a host path", os.fsdecode(args[0]))
    if event == "subprocess.Popen" and len(args) > 1:
        argv = args[1]
        if isinstance(argv, (str, bytes, os.PathLike)):
            argv = [argv]
        words = [os.fsdecode(item) for item in (argv or []) if isinstance(item, (str, bytes, os.PathLike))]
        if not words:
            return
        if os.path.basename(words[0]) in GUARDED_COMMANDS or any(host_path_hit(word) for word in words[1:]):
            HOST_PATH_HITS.append("exec " + " ".join(words)[:80])
            raise PermissionError(13, "self-test ran a host command", words[0])


def guarded_stat(original):
    # ENOENT, not EACCES: pathlib <= 3.10 re-raises EACCES from is_file(), so
    # the host path looks absent on every Python. The hit is still recorded.
    def stat(path, *args, **kwargs):
        if host_path_hit(path):
            raise FileNotFoundError(2, "self-test touched a host path", os.fsdecode(path))
        return original(path, *args, **kwargs)

    return stat


ISOLATED_PATHS = (
    "ROOT", "ETC", "OPT", "BIN", "JOURNAL", "STATE", "BUNDLE", "RUN_LOCK",
    "UFW_USER_FILES", "UFW_CONF", "SYSTEMD_DIR", "OS_RELEASE", "UFW_ETC",
    "UFW_DEFAULTS", "UFW_TEMPLATE_DIRS", "UCF_HASHFILE",
)


def isolate_host_paths(directory: Path) -> dict:
    """Point every host path the installer uses at ``directory`` (self-test only)."""
    scope = globals()
    saved = {name: scope[name] for name in ISOLATED_PATHS}
    scope.update({
        "ROOT": directory / "var-lib-aegis-own",
        "ETC": directory / "etc-aegis-own",
        "OPT": directory / "opt-aegis-own",
        "RUN_LOCK": directory / "aegis-own.lock",
        "UFW_USER_FILES": (directory / "ufw" / "user.rules", directory / "ufw" / "user6.rules"),
        "UFW_CONF": directory / "ufw" / "ufw.conf",
        "SYSTEMD_DIR": directory / "systemd",
        "OS_RELEASE": directory / "os-release",
        "UFW_ETC": directory / "ufw",
        "UFW_DEFAULTS": directory / "default-ufw",
        "UFW_TEMPLATE_DIRS": (directory / "share-ufw",),
        "UCF_HASHFILE": directory / "ucf-hashfile",
    })
    scope["BIN"] = scope["OPT"] / "bin" / "aegis-server"
    scope["JOURNAL"] = scope["ROOT"] / "journal.json"
    scope["STATE"] = scope["ROOT"] / "state.json"
    scope["BUNDLE"] = scope["ETC"] / "bundle"
    return saved


def self_test() -> None:
    global HOST_PATH_HITS
    directory = Path(tempfile.mkdtemp(prefix="aegis-own-selftest-"))
    saved = isolate_host_paths(directory)
    HOST_PATH_HITS = []
    sys.addaudithook(host_path_audit)
    original_stat, original_lstat = os.stat, os.lstat
    os.stat, os.lstat = guarded_stat(original_stat), guarded_stat(original_lstat)
    # Python <= 3.10 pathlib calls os.stat through an accessor bound at import.
    import pathlib
    accessor = getattr(pathlib, "_NormalAccessor", None)
    saved_accessor = (accessor.__dict__.get("stat"), accessor.__dict__.get("lstat")) if accessor else None
    if accessor:
        accessor.stat = staticmethod(os.stat)
        accessor.lstat = staticmethod(os.lstat)
    # Behave like a Linux runner that has ufw, nft, iptables and systemd, so
    # an unstubbed call is attempted (and refused above) on macOS as well.
    original_which, original_shutil_which = globals()["which"], shutil.which
    globals()["which"] = lambda name: name in GUARDED_COMMANDS or original_which(name)
    shutil.which = lambda name, *args, **kwargs: ("/usr/sbin/" + name) if name in GUARDED_COMMANDS else original_shutil_which(name, *args, **kwargs)
    try:
        self_test_body()
    finally:
        globals()["which"], shutil.which = original_which, original_shutil_which
        os.stat, os.lstat = original_stat, original_lstat
        if accessor and saved_accessor:
            accessor.stat, accessor.lstat = saved_accessor
        hits, HOST_PATH_HITS = HOST_PATH_HITS, None
        globals().update(saved)
        shutil.rmtree(directory, ignore_errors=True)
    if hits:
        raise SystemExit("self-test touched host paths: " + ", ".join(sorted(set(hits)))[:600])
    print("self-test ok")


def self_test_body() -> None:
    review_regression_self_test()
    parts = [
        ("bundle.json", b"profile"),
        ("outer-ca.pem", b"outer"),
        ("inner-ca.pem", b"inner"),
        ("device-ca.pem", b"device"),
    ]
    got = profile_digest(parts)
    if got != "6a2a0e38bc0afd9ab3f7efb40d753bb13266a30054dfc260863b0786565980ec":
        raise SystemExit("digest mismatch " + got)
    install = {"armed": [
        {"step": "accounts", "users": ["aegis-own-relay"]},
        {"step": "dirs", "paths": ["/var/lib/aegis-own"]},
        {"step": "binary", "backup": None},
        {"step": "certs"},
        {"step": "units", "names": list(UNIT_NAMES)},
        {"step": "firewall", "backend": "nft"},
        {"step": "started"},
    ]}
    plan = rollback_plan(install)
    if plan[0] != "stop-units" or plan[-1] != "accounts":
        raise SystemExit("install rollback order " + ",".join(plan))
    if "firewall" not in plan or plan.index("firewall") > plan.index("dirs"):
        raise SystemExit("firewall must be removed before directories")
    update = {"armed": [
        {"step": "binary", "backup": "/var/lib/aegis-own/previous-server"},
        {"step": "started"},
    ], "keep": True}
    update_plan = rollback_plan(update)
    if "dirs" in update_plan or "accounts" in update_plan:
        raise SystemExit("update rollback must keep the install")
    if "restore-binary" not in update_plan:
        raise SystemExit("update rollback must restore the binary")
    rules = nft_text([9445, 22, 443])
    for port in ("22", "443", "9445"):
        if port not in rules:
            raise SystemExit("firewall missing " + port)
    if "8080" in rules or "meta l4proto tcp drop" not in rules:
        raise SystemExit("firewall shape")
    if "udp" in rules.split("drop")[0] and "dport" in rules and "udp dport" in rules:
        raise SystemExit("firewall must not pin UDP, DHCP stays open")
    argv = apt_argv()
    if argv[0][:2] != ["apt-get", "update"] or argv[1][-1] != "nftables":
        raise SystemExit("apt must update and then install nftables")
    if "--no-install-recommends" not in argv[1] or "iptables" in argv[1]:
        raise SystemExit("apt must install nftables without recommends")
    if apt_env().get("DEBIAN_FRONTEND") != "noninteractive":
        raise SystemExit("apt must not prompt")
    unit_text = firewall_unit_text("/usr/sbin/nft -f /etc/aegis-own/firewall.nft")
    if "flush ruleset" in unit_text or "/etc/nftables.conf" in unit_text:
        raise SystemExit("firewall unit must not flush the ruleset")
    if "WantedBy=multi-user.target" not in unit_text or "firewall.nft" not in unit_text:
        raise SystemExit("firewall unit is not installed for boot")
    if "Before=network-pre.target" not in unit_text or "Wants=network-pre.target" not in unit_text:
        raise SystemExit("firewall unit is not ordered before the network")
    if "After=local-fs.target nftables.service netfilter-persistent.service" not in unit_text:
        raise SystemExit("firewall unit must follow the distro firewall")
    relay = relay_unit_text(443)
    authority = authority_unit_text()
    for name, body in (("relay", relay), ("authority", authority)):
        if "Requires=aegis-own-firewall.service" not in body:
            raise SystemExit(name + " starts when the firewall did not load")
        if "After=network.target aegis-own-firewall.service" not in body:
            raise SystemExit(name + " is not ordered after the firewall")
    dropin = distro_firewall_dropin("/usr/sbin/nft -f /etc/aegis-own/firewall.nft")
    if "ExecStartPost=/usr/sbin/nft -f /etc/aegis-own/firewall.nft\n" not in dropin:
        raise SystemExit("distro firewall restart would drop our table")
    if "flush ruleset" in dropin or "/etc/nftables.conf" in dropin:
        raise SystemExit("drop-in must not flush the ruleset")
    boot = nft_boot_text("/usr/sbin/nft", Path("/etc/aegis-own/firewall.nft"))
    if boot.find("delete table inet aegis_own") < 0 or boot.find("delete table inet aegis_own") > boot.find(" -f "):
        raise SystemExit("nft reload does not delete the table before loading it")
    if "flush ruleset" in boot:
        raise SystemExit("nft reload flushes every table")
    if "ufw.service" not in unit_text.split("After=", 1)[1].split("\n", 1)[0]:
        raise SystemExit("firewall unit is not ordered after ufw")
    ufw_unit = firewall_unit_text("/bin/sh /etc/aegis-own/firewall.ufw", after_ufw=True)
    if "Before=network-pre.target" in ufw_unit or "After=local-fs.target ufw.service network.target\n" not in ufw_unit:
        raise SystemExit("active ufw unit races ufw.service")
    if "ufw.service" not in DISTRO_FIREWALL_UNITS:
        raise SystemExit("an old ufw drop-in would be left behind")
    if ufw_status_text("Status: active\n") != "active":
        raise SystemExit("ufw active status")
    if ufw_status_text("Status: inactive\n") != "inactive":
        raise SystemExit("ufw inactive status")
    if ufw_status_text("Status: active\r\n") != "active":
        raise SystemExit("ufw active status with a CR")
    if ufw_status_text("") != "unknown":
        raise SystemExit("ufw unknown status")
    if ufw_status_text("État : actif\n") != "unknown":
        raise SystemExit("a localized ufw status was treated as active")
    if ufw_status_from("Status: active\n", False, "ENABLED=no\n") != "active":
        raise SystemExit("an English ufw status did not win")
    if ufw_status_from("État : actif\n", False, "ENABLED=yes\n") != "active":
        raise SystemExit("ufw.conf did not answer a localized status")
    if ufw_status_from("", True, "# comment\nENABLED=yes\n") != "active":
        raise SystemExit("a failed ufw status ignored ENABLED=yes")
    if ufw_status_from("", True, "ENABLED=no\n") != "inactive":
        raise SystemExit("a failed ufw status ignored ENABLED=no")
    if ufw_status_from("", True, "") != "unknown":
        raise SystemExit("ufw status error was not unknown")
    if ufw_enabled_conf("ENABLED=YES\n") != "active":
        raise SystemExit("ENABLED=YES was not active")
    if ufw_enabled_conf("# ENABLED=yes\nENABLED=no\n") != "inactive":
        raise SystemExit("a comment hid the real ENABLED line")
    import inspect
    status_source = inspect.getsource(ufw_status)
    if "LC_ALL" not in status_source or "TimeoutExpired" not in status_source:
        raise SystemExit("ufw status still depends on the locale and an uncaught timeout")
    if "OSError" not in status_source:
        raise SystemExit("ufw status still raises when the command cannot run")
    firewall_source = inspect.getsource(apply_firewall)
    unknown_at = firewall_source.find("unknown")
    active_at = firewall_source.find('== "active"')
    if unknown_at < 0 or active_at < 0 or unknown_at > active_at:
        raise SystemExit("an unknown ufw status is not refused before any firewall write")
    if "firewall.load" not in firewall_source:
        raise SystemExit("boot still loads nft without deleting the table")
    if "install_distro_dropins" in inspect.getsource(apply_active_ufw):
        raise SystemExit("active ufw installs an nft drop-in on ufw.service")
    writer = (
        inspect.getsource(write_ufw_user_file)
        + inspect.getsource(remove_ufw_service_block)
        + inspect.getsource(apply_active_ufw)
    )
    if "write_exact" in writer or "place_file" not in inspect.getsource(write_ufw_user_file):
        raise SystemExit("ufw files are still truncated in place")
    ufw_dir = Path(tempfile.mkdtemp(prefix="aegis-own-ufw-"))
    try:
        rules = ufw_dir / "user.rules"
        rules.write_text("*filter\n### END RULES ###\nCOMMIT\n", encoding="utf-8")
        before = rules.stat().st_ino
        write_ufw_user_file(rules, [443], False)
        if rules.stat().st_ino == before:
            raise SystemExit("user.rules was rewritten in place")
        if b"AEGIS-OWN-BEGIN" not in rules.read_bytes():
            raise SystemExit("user.rules replacement lost the service rule")
    finally:
        shutil.rmtree(ufw_dir, ignore_errors=True)
    if service_ports([22, 443, 9445], [22]) != [443, 9445]:
        raise SystemExit("active ufw would accept the session SSH port")
    block = ufw_service_block([443, 9445], False)
    if "DROP" in block or "AEGIS_OWN_IN" in block or "--dport 22" in block:
        raise SystemExit("active ufw block accepts SSH or drops other TCP")
    if "--dport 443" not in block or "--dport 9445" not in block:
        raise SystemExit("active ufw block is missing the relay or enrollment port")
    for line in block.splitlines():
        if not line.startswith("### tuple ###") or "comment=" not in line:
            continue
        raw = line.split("comment=", 1)[1]
        try:
            decoded = bytes.fromhex(raw)
        except ValueError:
            decoded = b""
        if decoded != b"aegis-own":
            raise SystemExit("ufw tuple comment is not hex for jammy")
    if "ufw-before-input" in block:
        raise SystemExit("active ufw block jumps the front of ufw-before-input")
    block6 = ufw_service_block([443], True)
    if "ufw6-user-input" not in block6 or "ufw-user-input" in block6:
        raise SystemExit("ipv6 ufw block uses the ipv4 chain")
    sample = (
        "*filter\n"
        ":ufw-user-input - [0:0]\n"
        "### RULES ###\n"
        "### tuple ### allow tcp 22 0.0.0.0/0 any 10.0.2.2 in\n"
        "-A ufw-user-input -p tcp --dport 22 -s 10.0.2.2 -j ACCEPT\n"
        "### END RULES ###\n"
        "COMMIT\n"
    )
    merged = merge_ufw_user_rules(sample, [9445, 443], False)
    if "--dport 22" not in merged or "10.0.2.2" not in merged:
        raise SystemExit("ufw merge rewrote the administrator SSH rule")
    if "--dport 443" not in merged or "--dport 9445" not in merged:
        raise SystemExit("ufw merge did not allow the service ports")
    if "DROP" in ufw_service_block([443, 9445], False):
        raise SystemExit("ufw merge drops TCP the administrator allowed")
    if merge_ufw_user_rules(merged, [443, 9445], False) != merged:
        raise SystemExit("ufw rules are not idempotent")
    if strip_ufw_block(merged) != sample:
        raise SystemExit("removing the ufw block does not restore the file")
    reloaded_admin = (
        "*filter\n"
        ":ufw-user-input - [0:0]\n"
        "### RULES ###\n"
        "\n"
        "### tuple ### allow any 22 0.0.0.0/0 any 10.0.2.2 in\n"
        "-A ufw-user-input -p tcp --dport 22 -s 10.0.2.2 -j ACCEPT\n"
        "-A ufw-user-input -p udp --dport 22 -s 10.0.2.2 -j ACCEPT\n"
        "\n"
        "### tuple ### deny tcp 22 0.0.0.0/0 any 10.97.0.0/24 in\n"
        "-A ufw-user-input -p tcp --dport 22 -s 10.97.0.0/24 -j DROP\n"
        "\n"
        "### END RULES ###\n"
        "COMMIT\n"
    )
    reloaded = reloaded_admin.replace(
        "### END RULES ###\n",
        "### tuple ### allow tcp 443 0.0.0.0/0 any 0.0.0.0/0 in comment="
        + UFW_TUPLE_COMMENT + "\n"
        "-A ufw-user-input -p tcp --dport 443 -j ACCEPT\n"
        "\n"
        "### tuple ### allow tcp 9445 0.0.0.0/0 any 0.0.0.0/0 in comment="
        + UFW_TUPLE_COMMENT + "\n"
        "-A ufw-user-input -p tcp --dport 9445 -j ACCEPT\n"
        "\n"
        "### END RULES ###\n",
    )
    if strip_ufw_block(reloaded) != reloaded_admin:
        raise SystemExit("ufw reload leftovers were not removed")
    if merge_ufw_user_rules(reloaded, [443, 9445], False) != merge_ufw_user_rules(
        reloaded_admin, [443, 9445], False
    ):
        raise SystemExit("ufw reload leftovers were merged as a second copy")
    if reloaded_admin.count("10.0.2.2") != strip_ufw_block(reloaded).count("10.0.2.2"):
        raise SystemExit("removing reloaded ufw rules took the administrator SSH rule")
    if UFW_END.startswith(UFW_BEGIN) or UFW_BEGIN.startswith(UFW_END):
        raise SystemExit("a UFW marker is a prefix of the other marker")
    prefixed = (
        "# AEGIS-OWN-BEGIN leftover\n"
        "-A ufw-user-input -p tcp --dport 22 -s 10.0.2.2 -j ACCEPT\n"
        + UFW_BEGIN + "\n"
        "-A ufw-user-input -p tcp --dport 443 -j ACCEPT\n"
        + UFW_END + "\n"
    )
    kept = strip_ufw_block(prefixed)
    if "leftover" not in kept or "10.0.2.2" not in kept or "--dport 443" in kept:
        raise SystemExit("a longer line was treated as a UFW marker")
    nested = (
        UFW_BEGIN + "\n"
        "-A ufw-user-input -p tcp --dport 22 -s 10.0.2.2 -j ACCEPT\n"
        + UFW_BEGIN + "\n"
        "-A ours\n"
        + UFW_END + "\n"
        + UFW_END + "\n"
    )
    try:
        strip_ufw_block(nested)
    except Fail as exc:
        if "markers do not match" not in exc.detail:
            raise SystemExit("uneven markers were edited: " + exc.detail)
    else:
        raise SystemExit("uneven markers deleted an administrator rule")
    orphan = "-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n" + UFW_END + "\n"
    try:
        merge_ufw_user_rules(orphan, [443], False)
    except Fail as exc:
        if "markers do not match" not in exc.detail:
            raise SystemExit("a missing begin marker was edited: " + exc.detail)
    else:
        raise SystemExit("a missing begin marker was still edited")
    # The production verdict, fed the same status text and numeric tuples
    # that admission reads. The display table is never parsed.
    active_status = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
    office = (
        "### tuple ### allow tcp 22 0.0.0.0/0 any 203.0.113.10 in\n"
        "### tuple ### limit tcp 22 0.0.0.0/0 any 203.0.113.10 in\n"
    )
    if not ufw_ssh_open(active_status, office, 22, "203.0.113.10"):
        raise SystemExit("ufw already allows this SSH session")
    if ufw_ssh_open(active_status, office, 22, "198.51.100.8"):
        raise SystemExit("ufw allow from one address opened SSH from another")
    if not ufw_ssh_open(active_status, "### tuple ### allow tcp 22 0.0.0.0/0 any 203.0.113.0/24 in\n", 22, "203.0.113.10"):
        raise SystemExit("ufw allow from a network did not cover the client")
    if not ufw_ssh_open(active_status, "### tuple ### limit tcp 22 0.0.0.0/0 any 203.0.113.10 in\n", 22, "203.0.113.10"):
        raise SystemExit("ufw limit does not count as an open session")
    if ufw_ssh_open(active_status, "### tuple ### allow tcp 22 ::/0 any ::/0 in\n", 22, "203.0.113.10"):
        raise SystemExit("an ipv6 anywhere rule opened ipv4 SSH")
    # Production never infers a grant from the default policy: before.rules
    # and custom chains are not visible in the tuples.
    opened = "Status: active\nDefault: allow (incoming), allow (outgoing), disabled (routed)\n"
    if ufw_ssh_open(opened, "", 22, "203.0.113.10") or ufw_session_verdict(opened, "", 22, "203.0.113.10") != "none":
        raise SystemExit("default allow incoming was treated as a proven SSH allow")
    if ufw_ssh_open(active_status, office, 22, ""):
        raise SystemExit("an unknown client address was treated as allowed")
    if ufw_ssh_open("Status: inactive\n", office, 22, "203.0.113.10"):
        raise SystemExit("an inactive status text was treated as an active UFW verdict")
    import inspect
    if "ufw_session_verdict" not in inspect.getsource(require_ufw_session_ssh) or "ufw_allow_advice" not in inspect.getsource(require_ufw_session_ssh):
        raise SystemExit("ufw refusal does not use the admission verdict or say which command to run")
    active = inspect.getsource(apply_active_ufw)
    if "nft -f" in active or " -j DROP" in active or "dropins=False" not in active:
        raise SystemExit("active ufw still installs the drop table")
    if "user.rules" in inspect.getsource(apply_firewall).split('== "active"')[0]:
        raise SystemExit("ufw files are edited before the status check")
    purge = apt_purge_argv()
    if purge != ["apt-get", "purge", "-y", "nftables"]:
        raise SystemExit("failed apt must remove only the half-installed nftables package")
    if any(flag in purge for flag in ("--auto-remove", "--allow-unauthenticated")):
        raise SystemExit("purge is wider than the package we tried to install")
    joined = " ".join(" ".join(argv) for argv in apt_argv())
    if "--allow-unauthenticated" in joined or "add-apt-repository" in joined:
        raise SystemExit("apt must use the server's own authenticated archives")
    saved = os.environ.pop("AEGIS_OWN_LAB", None)
    try:
        if lab_fault_armed({"lab_fault": "after-units"}):
            raise SystemExit("lab fault ran without the lab flag")
        os.environ["AEGIS_OWN_LAB"] = "1"
        if not lab_fault_armed({"lab_fault": "after-units"}):
            raise SystemExit("lab flag did not arm the fault")
        if lab_fault_armed({"lab_fault": "other"}):
            raise SystemExit("unknown lab fault")
        if lab_fault_name({"lab_fault": "authority-silent"}) != "authority-silent":
            raise SystemExit("lab did not arm a silent authority")
        if lab_fault_armed({"lab_fault": "authority-silent"}):
            raise SystemExit("a silent authority is not the after-units abort")
    finally:
        if saved is None:
            os.environ.pop("AEGIS_OWN_LAB", None)
        else:
            os.environ["AEGIS_OWN_LAB"] = saved
    apply_private_umask()
    probe_dir = Path(tempfile.mkdtemp(prefix="aegis-own-umask-"))
    try:
        probe = probe_dir / "key"
        fd = os.open(probe, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o666)
        os.close(fd)
        mode = probe.stat().st_mode & 0o777
        if mode & 0o077:
            raise SystemExit("private key create mode " + oct(mode))
        hidden_dir = probe_dir / "opt" / "bin"
        hidden_dir.mkdir(parents=True)
        if hidden_dir.stat().st_mode & 0o077:
            raise SystemExit("umask did not hide a new directory")
        published = probe_dir / "service-bin"
        publish_executable_dir(published)
        if (published.stat().st_mode & 0o777) != 0o755:
            raise SystemExit("service bin dir is not traversable")
        payload = probe_dir / "server"
        payload.write_bytes(b"server-bytes")
        if read_regular(payload, 100) != b"server-bytes":
            raise SystemExit("pinned read")
        link = probe_dir / "link"
        link.symlink_to(payload)
        try:
            read_regular(link, 100)
        except Fail as exc:
            if exc.code != "package_hash":
                raise SystemExit("symlink code " + exc.code) from None
        else:
            raise SystemExit("symlink was followed")
    finally:
        shutil.rmtree(probe_dir, ignore_errors=True)
    hidden = choose_ssh_ports([(8080, "01"), (22, "01")], [22], 22)
    if 22 not in hidden or 8080 in hidden:
        raise SystemExit("ssh port hidden by a forward " + str(hidden))
    nat = choose_ssh_ports([(22, "01")], [22], 2222)
    if 22 not in nat or 2222 not in nat:
        raise SystemExit("nat ssh ports " + str(nat))
    blind = choose_ssh_ports([(8080, "01")], [], 22)
    if 22 not in blind or 8080 not in blind:
        raise SystemExit("undistinguished ssh sockets " + str(blind))
    if not should_refresh_firewall("update", True):
        raise SystemExit("update must refresh the firewall")
    if should_refresh_firewall("reuse", True):
        raise SystemExit("reuse must leave the firewall")
    if require_ipv4("203.0.113.10") != "203.0.113.10":
        raise SystemExit("ipv4")
    try:
        require_ipv4("203.0.113.10\nDNS:evil.example")
    except Fail:
        pass
    else:
        raise SystemExit("advertise injection")
    readiness_self_test()
    budget_self_test()
    recovery_self_test()
    regression_r1_r5_self_test()
    if require_device_id("own-abc_1") != "own-abc_1":
        raise SystemExit("device id")
    try:
        require_device_id("bad id")
    except Fail:
        pass
    else:
        raise SystemExit("device id injection")
    try:
        public_port(True)
    except Fail:
        pass
    else:
        raise SystemExit("bool port")


def read_request() -> dict:
    raw = sys.stdin.buffer.read()
    if len(raw) > 1_000_000:
        raise Fail("request", "too large", False)
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise Fail("request", "json", False) from None


def write_error(code: str, detail: str) -> None:
    sys.stderr.write(json.dumps({"detail": detail, "error": code}) + "\n")
    sys.stderr.flush()


def report_rollback_failure(original: Fail | None, nested: BaseException) -> int:
    """The last stderr line is what the client shows. It must be the rollback."""
    if original is not None:
        write_error(original.code, original.detail)
    code, detail = rollback_error(nested)
    write_error(code, detail)
    return 2


# One mutating run at a time. Without a pty the remote commit keeps going
# for up to its 600s budget after the client's connection drops. A retry
# that starts meanwhile plans an update and its rollback would stop the
# units and put the old binary back under the first commit. /run is tmpfs,
# so a crashed run leaves no stale lock after a reboot; flock itself is
# released when the holder exits.
RUN_LOCK = Path("/run/aegis-own.lock")
MUTATING_COMMANDS = ("materials", "commit", "rollback", "remove", "ensure-firewall")
RUN_LOCK_FD: int | None = None


def hold_run_lock() -> None:
    """Take the run lock without waiting, or refuse with ``busy``.

    Runs before any journal, state, firewall or package write, and before
    the failure handler may call ``rollback``.
    """
    global RUN_LOCK_FD
    import fcntl

    require_root()
    try:
        fd = os.open(RUN_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    except OSError as exc:
        raise Fail("command_failed", "run lock: " + (exc.strerror or type(exc).__name__), False) from None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise Fail("busy", "another install, update or removal is still running on this server", False) from None
    except OSError as exc:
        os.close(fd)
        raise Fail("command_failed", "run lock: " + (exc.strerror or type(exc).__name__), False) from None
    RUN_LOCK_FD = fd


def release_run_lock() -> None:
    global RUN_LOCK_FD
    if RUN_LOCK_FD is not None:
        try:
            os.close(RUN_LOCK_FD)
        except OSError:
            pass
        RUN_LOCK_FD = None


def main(argv: list[str]) -> int:
    apply_private_umask()
    global PRIVATE_REGISTRY_MAINTENANCE
    PRIVATE_REGISTRY_MAINTENANCE = argv[-1:] == ["--repair-registry-private"]
    if PRIVATE_REGISTRY_MAINTENANCE:
        argv = argv[:-1]
    if len(argv) < 2:
        emit({"error": "usage"})
        return 2
    command = argv[1]
    try:
        return dispatch(command, argv)
    finally:
        release_run_lock()


def dispatch(command: str, argv: list[str]) -> int:
    locked = False
    try:
        if command in MUTATING_COMMANDS:
            hold_run_lock()
            locked = True
        if command == "self-test":
            self_test()
            return 0
        if command == "preflight":
            if len(argv) > 4:
                if JOURNAL.exists():
                    raise Fail("foreign_journal", "Recover the interrupted transaction explicitly before updating.", False)
                precheck_retained_update(Path(argv[4]), argv[5], argv[6], argv[7], argv[8])
            emit(preflight(len(argv) > 2 and argv[2] == "admit", argv[3] if len(argv) > 3 else REGISTRY_FORMAT))
            return 0
        if command == "ensure-firewall":
            ensure_firewall(argv[2:] == ["kernel-empty"])
            return 0
        if command == "materials":
            materials(
                Path(argv[2]), argv[3], argv[4], argv[5], argv[6], argv[7] if len(argv) > 7 else REGISTRY_FORMAT,
                argv[8] if len(argv) > 8 else "",
            )
            return 0
        if command == "commit":
            commit(read_request())
            return 0
        if command == "rollback":
            rollback()
            return 0
        if command == "remove":
            if len(argv) < 3 or argv[2] != "confirm":
                raise Fail("confirmation_required", "remove", False)
            remove()
            return 0
        raise Fail("usage", command, False)
    except Fail as exc:
        # Never roll back without the lock: that run may be another's commit.
        if exc.rollback and command != "rollback" and locked:
            try:
                rollback()
            except Exception as nested:
                return report_rollback_failure(exc, nested)
        write_error(exc.code, exc.detail)
        return 2
    except Exception as exc:
        if command != "rollback":
            try:
                if command in ("materials", "commit") and locked:
                    rollback()
            except Exception as nested:
                return report_rollback_failure(None, nested)
            detail = type(exc).__name__ + ": " + str(exc).splitlines()[-1][:140]
            write_error("command_failed", detail)
            return 2
        return report_rollback_failure(None, exc)


def silence_stdout() -> None:
    """Point fd 1 at /dev/null (the Python signal-handling docs' EPIPE pattern).

    The client may close stdout, e.g. after a lost connection during commit.
    Without this the interpreter flushes the unwritten reply again at exit,
    fails, and exits 120 instead of the installer's own status.
    """
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(devnull, sys.stdout.fileno())
    except (OSError, ValueError):
        pass
    finally:
        os.close(devnull)


def run_cli(argv: list[str]) -> int:
    try:
        code = main(argv)
    except BrokenPipeError:
        code = 2
    try:
        sys.stdout.flush()
    except (BrokenPipeError, OSError, ValueError):
        silence_stdout()
        # A reply that never left is not success.
        return code or 2
    return code


if __name__ == "__main__":
    sys.exit(run_cli(sys.argv))
