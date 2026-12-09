#!/usr/bin/env python3
"""Run the unchanged R10 native lane in a disposable, KVM-backed Ubuntu guest.

The host remains outside the guest's network namespace and nft policy. GitHub
and explicitly requested Linux-local runs have separate provenance receipts.
Only the stopped guest disk is read for the existing allowlisted CI receipts.
"""

import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[3]
IMAGE_URL = ("https://cloud-images.ubuntu.com/releases/noble/release-20260926/"
             "ubuntu-24.04-server-cloudimg-amd64.img")
# Canonical's release-20260926 SHA256SUMS, fixed rather than the moving release URL.
IMAGE_SHA256 = "6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2"
IMAGE_MAX = 750 * 1024 * 1024
GUEST_ROOT = "/var/lib/aegis-auto-ci"
VM_DEADLINE = 100 * 60  # Inside the unchanged 120-minute focused job bound.


def refuse(code):
    raise RuntimeError(code)


def run(argv, *, timeout=60, cwd=None, input_data=None, capture=True,
        check=True, env=None):
    result = subprocess.run(argv, cwd=cwd, input=input_data,
                            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                            stderr=subprocess.PIPE if capture else subprocess.DEVNULL,
                            timeout=timeout, check=False, env=env)
    if check and result.returncode:
        refuse("host_command_failed_" + Path(argv[0]).name.replace("-", "_"))
    return result


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def directory_sha(root, parent):
    digest = hashlib.sha256()
    entries = sorted(root.rglob("*"))
    if len(entries) > 10000:
        refuse("local_qemu_toolkit_roster_limit")
    for path in entries:
        info = path.lstat()
        if path.resolve().is_relative_to(parent) is False:
            refuse("local_qemu_toolkit_link_escape")
        relative = str(path.relative_to(root))
        if stat.S_ISDIR(info.st_mode):
            kind, value = "d", ""
        elif stat.S_ISLNK(info.st_mode):
            kind, value = "l", os.readlink(path)
        elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
            kind, value = "f", sha(path)
        else:
            refuse("local_qemu_toolkit_member_refused")
        digest.update((kind + "\0" + relative + "\0" + value + "\n").encode())
    return digest.hexdigest()


def bounded_image(path):
    request = urllib.request.Request(IMAGE_URL, headers={"User-Agent": "aegis-ci-r10"})
    deadline = time.monotonic() + 10 * 60
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=60) as source, path.open("xb") as target:
                size = 0
                while block := source.read(1 << 20):
                    size += len(block)
                    if size > IMAGE_MAX:
                        refuse("ubuntu_image_size_refused")
                    if time.monotonic() > deadline:
                        refuse("ubuntu_image_transfer_deadline")
                    target.write(block)
                target.flush()
                os.fsync(target.fileno())
            if sha(path) != IMAGE_SHA256:
                refuse("ubuntu_image_sha256_refused")
            return
        except (urllib.error.URLError, TimeoutError, ConnectionError,
                http.client.IncompleteRead):
            path.unlink(missing_ok=True)
            if attempt == 2 or time.monotonic() >= deadline:
                refuse("ubuntu_image_transfer_refused")
            time.sleep(2 * (attempt + 1))
        except BaseException:
            path.unlink(missing_ok=True)
            raise


def qmp(socket_path, command):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        deadline = time.monotonic() + 3
        channel.settimeout(3)
        channel.connect(str(socket_path))
        stream = channel.makefile("rwb", buffering=0)
        if "QMP" not in json.loads(stream.readline(8193)):
            refuse("qmp_greeting_refused")

        def request(name, identity):
            stream.write(json.dumps({"execute": name, "id": identity}).encode() + b"\n")
            for _ in range(16):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    refuse("qmp_reply_deadline")
                channel.settimeout(remaining)
                frame = stream.readline(8193)
                if not frame or len(frame) > 8192 or not frame.endswith(b"\n"):
                    refuse("qmp_frame_refused")
                answer = json.loads(frame)
                if "event" in answer and "id" not in answer:
                    continue
                if answer.get("id") != identity:
                    refuse("qmp_reply_identity_refused")
                if "error" in answer or "return" not in answer:
                    refuse("qmp_command_refused")
                return answer["return"]
            refuse("qmp_event_bound")

        request("qmp_capabilities", "aegis-capabilities")
        return request(command, "aegis-command")


def bounded_stop(process, qmp_path):
    if process.poll() is not None:
        return
    try:
        qmp(qmp_path, "system_powerdown")
        process.wait(timeout=20)
        return
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        pass
    try:
        qmp(qmp_path, "quit")
        process.wait(timeout=5)
        return
    except (OSError, RuntimeError, subprocess.TimeoutExpired):
        pass
    process.kill()
    process.wait(timeout=5)


def watchdog(qmp_path, pidfd, device, inode, deadline, floor_bytes=0):
    poller = select.poll()
    poller.register(pidfd, select.POLLIN)
    while time.monotonic() < deadline:
        if poller.poll(2000):
            return
        if floor_bytes:
            try:
                space = os.statvfs("/tmp")
                if space.f_bavail * space.f_frsize < floor_bytes:
                    break
            except OSError:
                break
    try:
        identity = qmp_path.lstat()
        if (stat.S_ISSOCK(identity.st_mode) and
                (identity.st_dev, identity.st_ino) == (device, inode)):
            qmp(qmp_path, "system_powerdown")
            if poller.poll(20000):
                return
            identity = qmp_path.lstat()
            if (stat.S_ISSOCK(identity.st_mode) and
                    (identity.st_dev, identity.st_ino) == (device, inode)):
                qmp(qmp_path, "quit")
    except (OSError, RuntimeError):
        pass
    if not poller.poll(1000):
        # The descriptor identifies this QEMU even if its numeric PID recycled.
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)


def private_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def admitted_qmp_path(work):
    path = work / "qmp.sock"
    if len(os.fsencode(path)) >= 100:
        refuse("host_qmp_socket_path_limit")
    return path


def write_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as target:
        target.write(data)
        target.flush()
        os.fsync(target.fileno())


def local_run_identity():
    """Allocate a fresh numeric guest prefix without impersonating a CI run."""
    if sys.platform != "linux" or os.geteuid() == 0:
        refuse("local_qemu_unprivileged_linux_host_required")
    if any(name in os.environ for name in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
                                            "GITHUB_ACTIONS")):
        refuse("local_qemu_github_identity_refused")
    # The number is a private attempt locator, never a GitHub run identifier.
    return str(secrets.randbelow(10**19 - 10**18) + 10**18), "1"


def local_qemu_toolkit():
    """Admit an owner-private rootless toolkit by exact executable hashes."""
    manifest_path = Path(os.environ.get("AEGIS_NATIVE39_QEMU_TOOLKIT", ""))
    if not manifest_path.is_absolute() or manifest_path.name != "native39-toolkit.json":
        refuse("local_qemu_toolkit_manifest_required")
    parent = manifest_path.parent
    parent_info, manifest_info = parent.lstat(), manifest_path.lstat()
    if (not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != os.geteuid()
            or parent_info.st_mode & 0o077
            or not stat.S_ISREG(manifest_info.st_mode)
            or manifest_info.st_uid != os.geteuid() or manifest_info.st_nlink != 1
            or manifest_info.st_mode & 0o077):
        refuse("local_qemu_toolkit_custody_refused")
    record = json.loads(manifest_path.read_bytes())
    required = {"qemu_system", "guestfs_hv", "qemu_img", "cloud_localds", "iso_maker",
                "iso_alias",
                "ovmf_code", "ovmf_vars", "firmware_dir", "module_dir", "lib_dir",
                "guestfs_python_dir", "appliance_dir"}
    if record.get("schema") != "aegis_native39_rootless_toolkit_v1" or set(record) != required | {"schema"}:
        refuse("local_qemu_toolkit_shape_refused")
    admitted = {}
    for name in sorted(required):
        value = record[name]
        if not isinstance(value, dict) or set(value) != {"path", "sha256"}:
            refuse("local_qemu_toolkit_shape_refused")
        path = Path(value["path"])
        if (not path.is_absolute() or not path.is_relative_to(parent)
                or not path.resolve().is_relative_to(parent.resolve())):
            refuse("local_qemu_toolkit_path_refused")
        info = path.lstat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            refuse("local_qemu_toolkit_owner_refused")
        if name.endswith("_dir"):
            if not stat.S_ISDIR(info.st_mode):
                refuse("local_qemu_toolkit_directory_refused")
            expected = directory_sha(path, parent)
        else:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                refuse("local_qemu_toolkit_file_refused")
            expected = sha(path)
        if value["sha256"] != expected:
            refuse("local_qemu_toolkit_digest_refused")
        admitted[name] = path
    if (admitted["iso_maker"].name != "genisoimage"
            or admitted["iso_alias"].name != "mkisofs"
            or sha(admitted["iso_maker"]) != sha(admitted["iso_alias"])):
        refuse("local_qemu_iso_child_identity_refused")
    appliance = admitted["appliance_dir"]
    if {p.name for p in appliance.iterdir()} != {"kernel", "initrd", "root", "README.fixed"}:
        refuse("local_qemu_fixed_appliance_roster_refused")
    for name in ("kernel", "initrd", "root", "README.fixed"):
        item = (appliance / name).lstat()
        if (not stat.S_ISREG(item.st_mode) or item.st_nlink != 1
                or item.st_uid != os.geteuid() or item.st_size <= 0):
            refuse("local_qemu_fixed_appliance_member_refused")
    if (admitted["firmware_dir"] != admitted["ovmf_code"].parent
            or admitted["firmware_dir"] != admitted["ovmf_vars"].parent):
        refuse("local_qemu_firmware_dir_refused")
    if (not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(admitted["qemu_system"]))
            or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(admitted["firmware_dir"]))):
        refuse("local_qemu_guestfs_hv_path_refused")
    wrapper = ("#!/bin/sh\nexec " + str(admitted["qemu_system"]) + " -L " +
               str(admitted["firmware_dir"]) + ' "$@"\n').encode()
    if (admitted["guestfs_hv"].parent != admitted["qemu_system"].parent
            or admitted["guestfs_hv"].read_bytes() != wrapper
            or not admitted["guestfs_hv"].stat().st_mode & 0o100):
        refuse("local_qemu_guestfs_hv_wrapper_refused")
    return admitted, sha(manifest_path)


def local_guestfs_library_binding(toolkit):
    """Refuse ambient Python/libguestfs libraries before creating a guest."""
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(toolkit["guestfs_python_dir"]))
    import guestfs
    module = Path(guestfs.__file__).resolve()
    if not module.is_relative_to(toolkit["guestfs_python_dir"]):
        refuse("local_qemu_guestfs_python_binding_refused")
    handle = guestfs.GuestFS(python_return_dict=True)
    handle.close()
    libraries = set()
    for line in Path("/proc/self/maps").read_text().splitlines():
        field = line.split()[-1]
        if "/libguestfs.so" in field:
            path = Path(field).resolve()
            if not path.is_relative_to(toolkit["lib_dir"]):
                refuse("local_qemu_guestfs_library_binding_refused")
            libraries.add(path)
    if not libraries:
        refuse("local_qemu_guestfs_library_binding_missing")
    return {"python_sha256": sha(module),
            "library_sha256": {str(path): sha(path) for path in sorted(libraries)}}


def local_host_preflight(work, head, deadline, toolkit_sha, guestfs_binding):
    """Record physical host identity and capacity before starting any VM."""
    root = work.parent
    info = root.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
            or stat.S_IMODE(info.st_mode) != 0o1777 or root != Path("/tmp")):
        refuse("local_qemu_execution_root_refused")
    capacity = os.statvfs(root)
    free = capacity.f_bavail * capacity.f_frsize
    # 30 GiB hard floor + 30 GiB maximum guest overlay + 5 GiB for image,
    # source transport, toolchain and logs. A detached watcher checks the floor.
    if free < 65 * (1 << 30):
        refuse("local_qemu_data_floor_refused")
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if not re.fullmatch(r"[0-9a-f-]{36}", boot_id):
        refuse("local_qemu_host_boot_id_refused")
    record = {"schema": "aegis_native39_linux_local_qemu_host_v1",
              "scope": "linux-local-qemu-x86_64", "head": head,
              "host_boot_id": boot_id, "nonce": secrets.token_hex(32),
              "image_sha256": IMAGE_SHA256, "guest_native_target": "x86_64-unknown-linux-gnu",
              "toolkit_manifest_sha256": toolkit_sha,
              "guestfs_binding": guestfs_binding,
              "client_features": "all-features", "server_features": "no-default-features",
              "deadline_epoch": int(time.time() + max(0, deadline - time.monotonic())),
              "free_before_bytes": free, "release_acceptance": False,
              "github_ci_acceptance": False}
    write_private(work / "local-host-preflight.json",
                  (json.dumps(record, sort_keys=True) + "\n").encode())
    return record


def sign_local_qemu_launch(work, preflight, process, qmp_path, disk,
                           checkout_sha, manifest_sha, toolchain_sha,
                           guest_boot_id):
    """Sign the host's exact QMP/disk identities with a fresh run-only key."""
    qmp_info, disk_info = qmp_path.lstat(), disk.lstat()
    if not stat.S_ISSOCK(qmp_info.st_mode) or not stat.S_ISREG(disk_info.st_mode):
        refuse("local_qemu_launch_identity_refused")
    if not re.fullmatch(r"[0-9a-f-]{36}", guest_boot_id):
        refuse("local_qemu_guest_boot_id_refused")
    payload = {**preflight, "schema": "aegis_native39_linux_local_qemu_launch_v1",
               "qemu_pid": process.pid, "qmp_dev": qmp_info.st_dev,
               "qmp_ino": qmp_info.st_ino, "disk_dev": disk_info.st_dev,
               "disk_ino": disk_info.st_ino, "stop_backend": "pidfd-qmp-watchdog",
               "guest_boot_id": guest_boot_id,
               "checkout_sha256": checkout_sha, "manifest_sha256": manifest_sha,
               "toolchain_sha256": toolchain_sha}
    raw = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
    signed = work / "local-qemu-launch.json"
    private, public, signature = (work / "local-signing-key.pem",
                                  work / "local-signing-public.pem",
                                  work / "local-qemu-launch.sig")
    write_private(signed, raw)
    try:
        run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private)],
            timeout=15)
        run(["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)],
            timeout=15)
        run(["openssl", "pkeyutl", "-sign", "-inkey", str(private), "-rawin",
             "-in", str(signed), "-out", str(signature)], timeout=15)
    finally:
        private.unlink(missing_ok=True)
    if (signature.stat().st_size != 64 or run(["openssl", "pkeyutl", "-verify",
             "-pubin", "-inkey", str(public), "-rawin", "-in", str(signed),
             "-sigfile", str(signature)], timeout=15, check=False).returncode != 0):
        refuse("local_qemu_launch_signature_refused")
    return signed, public, signature


def sign_local_qemu_result(work, launch, success, head):
    """Bind stopped-guest success to its exact compiled ELF and source."""
    summary = json.loads((success / "native39-success.json").read_bytes())
    keys = ("test_binary_sha256", "installed_client_sha256",
            "installed_relay_sha256")
    if (summary.get("head") != head or summary.get("passed") != 39
            or summary.get("native_target") != "x86_64-unknown-linux-gnu"
            or summary.get("cargo_features") != "all-features"
            or any(not re.fullmatch(r"[0-9a-f]{64}", str(summary.get(key)))
                   for key in keys)):
        refuse("local_qemu_result_binding_refused")
    record = {"schema": "aegis_native39_linux_local_qemu_result_v1",
              "scope": "linux-local-qemu-x86_64", "head": head,
              "launch_sha256": sha(launch[0]),
              "native_summary_sha256": sha(success / "native39-success.json"),
              "test_binary_sha256": summary[keys[0]],
              "client_binary_sha256": summary[keys[1]],
              "server_binary_sha256": summary[keys[2]],
              "native_target": summary["native_target"],
              "client_features": summary["cargo_features"],
              "server_features": "no-default-features",
              "passed": 39, "release_acceptance": False,
              "github_ci_acceptance": False}
    payload = success / "native39-linux-local-qemu-result.json"
    public = success / "native39-linux-local-qemu-public.pem"
    signature = success / "native39-linux-local-qemu-result.sig"
    private = work / "local-result-signing-key.pem"
    write_private(payload, (json.dumps(record, sort_keys=True,
                                       separators=(",", ":")) + "\n").encode())
    try:
        run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(private)],
            timeout=15)
        run(["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)],
            timeout=15)
        run(["openssl", "pkeyutl", "-sign", "-inkey", str(private), "-rawin",
             "-in", str(payload), "-out", str(signature)], timeout=15)
    finally:
        private.unlink(missing_ok=True)
    if (signature.stat().st_size != 64 or run(["openssl", "pkeyutl", "-verify",
            "-pubin", "-inkey", str(public), "-rawin", "-in", str(payload),
            "-sigfile", str(signature)], timeout=15, check=False).returncode != 0):
        refuse("local_qemu_result_signature_refused")


def toolchain(work):
    rustc = Path(run(["rustup", "which", "rustc", "--toolchain",
                      "1.97.1-x86_64-unknown-linux-gnu"], timeout=15).stdout.decode().strip())
    root = rustc.parent.parent
    if (rustc != root / "bin/rustc" or not (root / "bin/cargo").is_file()
            or root.name != "1.97.1-x86_64-unknown-linux-gnu"):
        refuse("pinned_host_toolchain_absent")
    archive = work / "toolchain.tar"
    run(["tar", "-C", str(root.parent), "-cf", str(archive), root.name],
        timeout=180, capture=False)
    return archive, sha(archive)


SANITIZED_GIT_CONFIG = (b"[core]\n\trepositoryformatversion = 0\n"
                        b"\tfilemode = true\n\tbare = false\n"
                        b"\tlogallrefupdates = false\n")


def sanitized_git_identity(work, head, names):
    """Transport commit objects and index without host Git config or hooks."""
    dotgit = ROOT / ".git"
    info = dotgit.lstat()
    if info.st_uid != os.geteuid() or not (stat.S_ISDIR(info.st_mode)
                                          or stat.S_ISREG(info.st_mode)):
        refuse("host_git_directory_refused")
    original = Path(run(["git", "rev-parse", "--absolute-git-dir"],
                        cwd=ROOT, timeout=15).stdout.decode().strip())
    common = Path(run(["git", "rev-parse", "--path-format=absolute",
                       "--git-common-dir"], cwd=ROOT, timeout=15).stdout.decode().strip())
    if (not original.is_absolute() or not common.is_absolute()
            or not stat.S_ISDIR(original.lstat().st_mode)
            or not stat.S_ISDIR(common.lstat().st_mode)
            or original.lstat().st_uid != os.geteuid()
            or common.lstat().st_uid != os.geteuid()
            or (stat.S_ISREG(info.st_mode) and
                dotgit.read_text().strip() != "gitdir: " + str(original))):
        refuse("host_git_directory_refused")
    target = work / "git-identity"
    target.mkdir(mode=0o700)
    git = target / ".git"
    git.mkdir(mode=0o700)
    (git / "objects").mkdir(mode=0o700)
    (git / "info").mkdir(mode=0o700)
    (git / "refs").mkdir(mode=0o700)
    write_private(git / "HEAD", (head + "\n").encode())
    write_private(git / "config", SANITIZED_GIT_CONFIG)
    allowed_files = {".git/HEAD", ".git/config"}

    def copy_regular(source, destination, maximum):
        identity = source.lstat()
        if (not stat.S_ISREG(identity.st_mode) or identity.st_uid != os.geteuid()
                or identity.st_nlink != 1 or not 0 < identity.st_size <= maximum):
            refuse("git_transport_source_refused")
        source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            target_fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                os.O_NOFOLLOW, 0o600)
            with os.fdopen(source_fd, "rb", closefd=False) as data, \
                    os.fdopen(target_fd, "wb") as output:
                shutil.copyfileobj(data, output, 1 << 20)
                output.flush()
                os.fsync(output.fileno())
            if destination.stat().st_size != identity.st_size:
                refuse("git_transport_copy_changed")
        finally:
            os.close(source_fd)

    copy_regular(original / "index", git / "index", 128 << 20)
    allowed_files.add(".git/index")
    shallow = common / "shallow"
    if shallow.exists() or shallow.is_symlink():
        copy_regular(shallow, git / "shallow", 4 << 20)
        lines = (git / "shallow").read_text().splitlines()
        if not lines or any(not re.fullmatch(r"[0-9a-f]{40}", line) for line in lines):
            refuse("git_shallow_identity_refused")
        allowed_files.add(".git/shallow")

    objects = common / "objects"
    object_info = objects.lstat()
    if not stat.S_ISDIR(object_info.st_mode) or object_info.st_uid != os.geteuid():
        refuse("git_object_store_refused")
    copied = 0
    pack_kinds = {}
    for folder in sorted(objects.iterdir()):
        if folder.name == "info":
            continue  # In particular, never copy alternates or commit-graphs.
        if folder.name != "pack" and not re.fullmatch(r"[0-9a-f]{2}", folder.name):
            refuse("git_object_store_shape_refused")
        folder_info = folder.lstat()
        if not stat.S_ISDIR(folder_info.st_mode) or folder_info.st_uid != os.geteuid():
            refuse("git_object_store_shape_refused")
        sources = sorted(folder.iterdir())
        if not sources:
            continue
        destination_folder = git / "objects" / folder.name
        destination_folder.mkdir(mode=0o700)
        for source in sources:
            if folder.name == "pack":
                match = re.fullmatch(r"(pack-[0-9a-f]{40}|pack-[0-9a-f]{64})\.(pack|idx|rev|bitmap)",
                                     source.name)
                if not match:
                    refuse("git_pack_member_refused")
                pack_kinds.setdefault(match.group(1), set()).add(match.group(2))
            elif not re.fullmatch(r"[0-9a-f]{38}", source.name):
                refuse("git_loose_object_member_refused")
            identity = source.lstat()
            copied += identity.st_size
            if copied > 2 * (1 << 30):
                refuse("git_transport_size_refused")
            destination = destination_folder / source.name
            copy_regular(source, destination, 2 * (1 << 30))
            allowed_files.add(str(destination.relative_to(target)))
    if any(not {"pack", "idx"} <= kinds for kinds in pack_kinds.values()):
        refuse("git_pack_pair_refused")
    # The index and HEAD must resolve through at least one copied object.
    if copied == 0:
        refuse("git_object_store_empty")
    if run(["git", "-C", str(target), "rev-parse", "HEAD"], timeout=15).stdout.decode().strip() != head:
        refuse("sanitized_git_head_refused")
    if run(["git", "-C", str(target), "ls-files", "-z"], timeout=30).stdout != names:
        refuse("sanitized_git_index_refused")
    run(["git", "-C", str(target), "cat-file", "-e", head + "^{commit}"], timeout=20)
    return target, allowed_files


def source_checkout(work):
    """Carry Git identity plus only admitted source files, with a SHA manifest."""
    if run(["git", "status", "--porcelain"], cwd=ROOT, timeout=30).stdout:
        refuse("committed_clean_source_required")
    head = run(["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=15).stdout.decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        refuse("source_head_refused")
    names = run(["git", "ls-files", "-z"], cwd=ROOT, timeout=30).stdout
    stages = run(["git", "ls-files", "--stage", "-z"], cwd=ROOT,
                 timeout=30).stdout.split(b"\0")
    if (not names or b"\0.git\0" in b"\0" + names
            or not stages or stages[-1] != b""
            or len(stages) - 1 != len(names.split(b"\0")) - 1):
        refuse("tracked_source_inventory_refused")
    indexed_objects = {}
    for entry in stages[:-1]:
        metadata, separator, path = entry.partition(b"\t")
        fields = metadata.split()
        if (not separator or len(fields) != 3 or fields[0] not in (b"100644", b"100755")
                or fields[2] != b"0" or not re.fullmatch(rb"[0-9a-f]{40}", fields[1])):
            refuse("tracked_symlink_submodule_or_conflict_refused")
        if path in indexed_objects:
            refuse("tracked_source_inventory_refused")
        indexed_objects[path] = fields[1].decode()
    if set(indexed_objects) != set(names.split(b"\0")[:-1]):
        refuse("tracked_source_inventory_refused")
    included = []
    excluded = 0
    for raw in names.split(b"\0")[:-1]:
        try:
            name = raw.decode("ascii")
        except UnicodeDecodeError:
            refuse("tracked_source_path_refused")
        if (not re.fullmatch(r"[A-Za-z0-9_./+@-]+", name)
                or name.startswith("/") or any(part in ("", ".", "..")
                                                 for part in name.split("/"))):
            refuse("tracked_source_path_refused")
        parts = name.split("/")
        if any(part in ("artifacts", "target") or part.startswith(".scratch-")
               for part in parts):
            excluded += 1
            continue
        path = ROOT / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            refuse("tracked_source_file_refused")
        git_blob = hashlib.sha1(f"blob {info.st_size}\0".encode())
        source_digest = hashlib.sha256()
        with path.open("rb") as source:
            for block in iter(lambda: source.read(1 << 20), b""):
                git_blob.update(block)
                source_digest.update(block)
        if git_blob.hexdigest() != indexed_objects[raw]:
            refuse("tracked_source_blob_changed")
        included.append({"path": name, "sha256": source_digest.hexdigest()})
    if not included or excluded + len(included) != len(stages) - 1:
        refuse("filtered_source_inventory_refused")
    manifest = {"schema": 1, "head": head, "included_members": len(included),
                "excluded_members": excluded, "files": included,
                "release_acceptance": False}
    manifest_path = work / "source-manifest.json"
    write_private(manifest_path, (json.dumps(manifest, sort_keys=True,
                                             separators=(",", ":")) + "\n").encode())
    inventory = work / "tracked-source-files.nul"
    write_private(inventory, b"\0".join(item["path"].encode() for item in included) + b"\0")
    git_identity, allowed_git_files = sanitized_git_identity(work, head, names)
    archive = work / "checkout.tar"
    tar_env = {**os.environ, "COPYFILE_DISABLE": "1"}
    run(["tar", "-C", str(git_identity), "-cf", str(archive), ".git"],
        timeout=180, capture=False, env=tar_env)
    run(["tar", "-C", str(ROOT), "--null", "-T", str(inventory), "-rf", str(archive)],
        timeout=180, capture=False, env=tar_env)
    # Before this temporary execution archive is used, check every member.
    # .git carries exact commit identity; no excluded working-tree file may ride
    # along with it. The retained evidence is the manifest, not this tarball.
    with tarfile.open(archive, "r:") as source:
        members = source.getmembers()
    selected = {entry["path"] for entry in included}
    selected_directories = set()
    for name in selected:
        parts = name.split("/")
        selected_directories.update("/".join(parts[:length])
                                    for length in range(1, len(parts)))
    source_members = []
    allowed_git_directories = {".git", ".git/objects", ".git/info", ".git/refs"}
    for name in allowed_git_files:
        parts = name.split("/")
        allowed_git_directories.update("/".join(parts[:length])
                                       for length in range(1, len(parts)))
    for item in members:
        name = item.name.removeprefix("./")
        if name == ".git" or name.startswith(".git/"):
            if not ((item.isdir() and name.rstrip("/") in allowed_git_directories)
                    or (item.isfile() and name in allowed_git_files)):
                refuse("git_transport_archive_member_refused")
            continue
        if item.isdir() and name.rstrip("/") in selected_directories:
            continue
        if not item.isfile() or name not in selected:
            refuse("filtered_source_archive_member_refused")
        source_members.append(name)
    if len(source_members) != len(included) or set(source_members) != selected:
        refuse("filtered_source_archive_member_refused")
    if (run(["git", "rev-parse", "HEAD"], cwd=ROOT, timeout=15).stdout.decode().strip() != head
            or run(["git", "status", "--porcelain"], cwd=ROOT, timeout=30).stdout):
        refuse("committed_source_changed_during_archive")
    return archive, sha(archive), manifest_path, sha(manifest_path)


def source_verifier():
    """Guest-only sparse checkout admission, with no product-gate changes."""
    return r'''#!/usr/bin/python3
import hashlib,json,os,re,stat,subprocess,sys
from pathlib import Path

def need(ok, code):
    if not ok: raise RuntimeError(code)
def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1<<20),b''):h.update(block)
    return h.hexdigest()
def git(root,*args,input_data=None):
    p=subprocess.run(['git','-C',str(root),*args],input=input_data,
                     stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=False)
    need(p.returncode==0,'guest_source_git_refused')
    return p.stdout
need(len(sys.argv)==4,'guest_source_arguments_refused')
root=Path('/home/ubuntu/aegis')
manifest_path=Path(sys.argv[1])
expected_manifest_sha,head=sys.argv[2:]
need(manifest_path==Path('/home/ubuntu/source-manifest.json')
     and re.fullmatch(r'[0-9a-f]{64}',expected_manifest_sha)
     and re.fullmatch(r'[0-9a-f]{40}',head)
     and digest(manifest_path)==expected_manifest_sha,
     'guest_source_manifest_identity_refused')
m=json.loads(manifest_path.read_bytes())
items=m.get('files')
need(m.get('schema')==1 and m.get('head')==head
     and type(m.get('included_members')) is int
     and type(m.get('excluded_members')) is int
     and type(items) is list and len(items)==m['included_members']
     and m['included_members']>0 and m['excluded_members']>=0
     and m.get('release_acceptance') is False,
     'guest_source_manifest_shape_refused')
names=[]
for item in items:
    need(type(item) is dict and set(item)=={'path','sha256'},
         'guest_source_manifest_entry_refused')
    name=item['path']
    need(type(name) is str and re.fullmatch(r'[A-Za-z0-9_./+@-]+',name)
         and not name.startswith('/')
         and all(part not in ('','.','..','artifacts','target')
                 and not part.startswith('.scratch-') for part in name.split('/'))
         and type(item['sha256']) is str
         and re.fullmatch(r'[0-9a-f]{64}',item['sha256']),
         'guest_source_manifest_entry_refused')
    names.append(name)
need(len(names)==len(set(names)) and names==sorted(names),
     'guest_source_manifest_order_refused')
need(git(root,'rev-parse','HEAD').decode().strip()==head,
     'guest_source_head_refused')
tracked=git(root,'ls-files','-z').split(b'\0')
need(tracked[-1]==b'','guest_source_index_refused')
selected=[];excluded=0
for raw in tracked[:-1]:
    try: name=raw.decode('ascii')
    except UnicodeDecodeError: raise RuntimeError('guest_source_index_refused')
    parts=name.split('/')
    if any(part in ('artifacts','target') or part.startswith('.scratch-')
           for part in parts): excluded+=1
    else: selected.append(name)
need(selected==names and excluded==m['excluded_members'],
     'guest_source_index_refused')
selected_set=set(names)
patterns=''.join('/'+name+'\n' for name in names).encode()
# `set` enables sparse checkout with the final patterns in one operation;
# no broad intermediate checkout can materialize an excluded tracked path.
git(root,'sparse-checkout','set','--no-cone','--stdin',input_data=patterns)
need(not git(root,'status','--porcelain'), 'guest_source_not_clean')
for item in items:
    p=root/item['path'];info=p.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_nlink==1
         and digest(p)==item['sha256'],'guest_source_member_changed')
for raw in tracked[:-1]:
    name=raw.decode('ascii')
    if name not in selected_set:
        need(not (root/name).exists() and not (root/name).is_symlink(),
             'guest_excluded_source_present')
print(json.dumps({'status':'filtered_source_verified','head':head,
                  'included_members':len(names),'excluded_members':excluded,
                  'manifest_sha256':expected_manifest_sha,
                  'release_acceptance':False},sort_keys=True))
'''


def nss_source():
    # This runs only inside the disposable guest before the product preflight.
    return r'''import hashlib,json,os,re,stat
from pathlib import Path
p=Path('/etc/nsswitch.conf')
fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
s=os.fstat(fd)
assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1 and s.st_size<=1<<20 and not s.st_mode&0o022
old=os.read(fd,(1<<20)+1)
assert len(old)==s.st_size
lines=old.decode().splitlines(keepends=True); seen=set()
for i,line in enumerate(lines):
    key=line.split(':',1)[0]
    if key in ('passwd','group','initgroups'):
        assert key not in seen and line.endswith('\n')
        seen.add(key); lines[i]=key+': files\n'
assert {'passwd','group'}<=seen
new=''.join(lines).encode(); base=Path('/var/lib/aegis-auto-ci')
base.mkdir(mode=0o700,exist_ok=True)
def save(name,data):
    out=os.open(base/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try: assert os.write(out,data)==len(data); os.fsync(out)
    finally: os.close(out)
save('original.nsswitch.conf',old)
replacement=Path('/etc/.nsswitch.conf.aegis-auto-ci')
out=os.open(replacement,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,stat.S_IMODE(s.st_mode))
# The worker runs under umask 077; keep the original mode, not the masked one.
try: os.fchmod(out,stat.S_IMODE(s.st_mode)); assert os.write(out,new)==len(new); os.fsync(out)
finally: os.close(out)
def ident(i): return (i.st_dev,i.st_ino,i.st_size,i.st_mtime_ns,i.st_ctime_ns,i.st_nlink,i.st_mode,i.st_uid,i.st_gid)
assert ident(os.fstat(fd))==ident(s)==ident(p.lstat())
os.replace(replacement,p); os.close(fd)
directory=os.open('/etc',os.O_RDONLY|os.O_DIRECTORY)
try: os.fsync(directory)
finally: os.close(directory)
current=p.lstat()
assert p.read_bytes()==new and stat.S_ISREG(current.st_mode) and current.st_uid==0 and current.st_nlink==1 and stat.S_IMODE(current.st_mode)==stat.S_IMODE(s.st_mode)
save('nss-normalization.json',(json.dumps({'schema':1,'original_sha256':hashlib.sha256(old).hexdigest(),'normalized_sha256':hashlib.sha256(new).hexdigest(),'files_only':sorted(seen),'product_gate_changed':False},sort_keys=True)+'\n').encode())
'''


def marker_profile():
    """Reuse the reviewed guest procedure and receipt admission, without Lima."""
    path = ROOT / 'scripts/qa/auto-native/cloud-init-marker-profile-r21.py'
    spec = importlib.util.spec_from_file_location('hosted_marker_profile', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def cloud_init_done(result):
    if result.returncode not in (0, 2) or len(result.stdout) > 1 << 20:
        return False
    try:
        statuses = [line.strip() for line in result.stdout.decode('utf-8').splitlines()
                    if line.strip().startswith('status:')]
    except UnicodeDecodeError:
        return False
    return statuses == ['status: done']


def wait_cloud_ready(work, ssh, process, deadline):
    until = min(deadline, time.monotonic() + 600)
    while time.monotonic() < until:
        if process.poll() is not None:
            refuse('ubuntu_guest_boot_refused')
        try:
            result = run(ssh + ['cloud-init status'], timeout=8, check=False)
        except subprocess.TimeoutExpired:
            time.sleep(2)
            continue
        if cloud_init_done(result):
            # Warnings are retained in execution storage; artifacts receive
            # only the reviewed profile's fixed, source-bound projection.
            write_private(work / 'initial-cloud-status.stdout', result.stdout)
            write_private(work / 'initial-cloud-status.stderr', result.stderr)
            return
        if result.returncode not in (0, 2, 255):
            refuse('ubuntu_guest_cloud_init_not_done')
        time.sleep(2)
    refuse('ubuntu_guest_ssh_or_cloud_init_timeout')


def guest_source_bootstrap(head, checkout_sha, manifest_sha):
    return f'''#!/bin/bash
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PYTHONDONTWRITEBYTECODE=1
test ! -e {GUEST_ROOT}
test ! -L {GUEST_ROOT}
mkdir -m 0700 {GUEST_ROOT}
if ! command -v git >/dev/null; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends git
fi
echo '{checkout_sha}  /home/ubuntu/checkout.tar' | sha256sum -c - >/dev/null
echo '{manifest_sha}  /home/ubuntu/source-manifest.json' | sha256sum -c - >/dev/null
test ! -e /home/ubuntu/aegis
test ! -L /home/ubuntu/aegis
mkdir -m 0755 /home/ubuntu/aegis
tar -C /home/ubuntu/aegis -xf /home/ubuntu/checkout.tar
chown -R ubuntu:ubuntu /home/ubuntu/aegis
cd /home/ubuntu/aegis
sudo -u ubuntu /usr/bin/python3 -I /home/ubuntu/source-verify.py /home/ubuntu/source-manifest.json {manifest_sha} {head} > {GUEST_ROOT}/profile-source-custody.json
test "$(sudo -u ubuntu git rev-parse HEAD)" = {head}
test -z "$(sudo -u ubuntu git status --porcelain)"
'''.encode()


def cloud_profile_guard(head):
    step = marker_profile().GUEST_STEP
    expected = {p: sha(ROOT / p) for p in marker_profile().BOUND_FILES}
    return f'''import hashlib,json,os,stat
from pathlib import Path
def need(ok):
    if not ok: raise RuntimeError('hosted_cloud_profile_guard_refused')
p=Path('{GUEST_ROOT}/cloud-profile.json'); parent=p.parent.lstat()
need(stat.S_ISDIR(parent.st_mode) and parent.st_uid==0 and stat.S_IMODE(parent.st_mode)==0o700)
meta=p.lstat()
need(stat.S_ISREG(meta.st_mode) and meta.st_uid==0 and meta.st_nlink==1 and
     stat.S_IMODE(meta.st_mode)==0o600 and meta.st_size<=65536)
fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
def facts(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,
            s.st_size,s.st_mtime_ns,s.st_ctime_ns)
with os.fdopen(fd,'rb') as stream:
    opened=os.fstat(stream.fileno()); raw=stream.read(65537)
    need(facts(opened)==facts(meta)==facts(os.fstat(stream.fileno()))==facts(p.lstat())
         and len(raw)==meta.st_size)
data=json.loads(raw)
need(data['schema']=='aegis_hosted_cloud_profile_v1' and data['head']=='{head}' and
     data['guest_image_sha256']=='{IMAGE_SHA256}' and
     data['status']=='attested_disabled_by_marker' and data['release_acceptance'] is False)
need(Path('/proc/sys/kernel/random/boot_id').read_text().strip()==data['after_boot_id'])
args=data['arguments']
need(args['checkout']=='/home/ubuntu/aegis' and args['expected_files']=={expected!r} and
     args['before_boot_id']==data['before_boot_id'] and args['marker_ino']==data['marker_ino'])
raw=Path('/home/ubuntu/aegis/scripts/qa/auto-native/cloud-init-marker-guest-r21.py').read_bytes()
need(hashlib.sha256(raw).hexdigest()=='{sha(step)}'==data['guest_step_sha256'])
scope={{'__name__':'hosted_cloud_guard','STEP_SHA256':'{sha(step)}'}}
exec(compile(raw,'cloud-init-marker-guest-r21.py','exec'),scope)
scope['main'](['attest',json.dumps(args,sort_keys=True)])
'''


def run_cloud_profile(work, ssh, process, deadline, head, host_public):
    """Exactly one documented reboot on the original watchdog-bound QEMU."""
    module = marker_profile()
    step = module.GUEST_STEP.read_bytes()
    step_sha = hashlib.sha256(step).hexdigest()
    expected = {p: sha(ROOT / p) for p in module.BOUND_FILES}
    args = {'checkout': '/home/ubuntu/aegis', 'expected_files': expected}

    def session(phase, arguments, timeout):
        if process.poll() is not None or deadline - time.monotonic() < timeout:
            refuse('hosted_cloud_profile_refused')
        result = run(ssh + [module.remote_command(phase, arguments)],
                     input_data=step, timeout=timeout, check=False)
        if max(len(result.stdout), len(result.stderr)) > 1 << 20:
            refuse('hosted_cloud_profile_refused')
        write_private(work / ('cloud-profile-' + phase + '.stdout'), result.stdout)
        write_private(work / ('cloud-profile-' + phase + '.stderr'), result.stderr)
        receipt = module.parse_receipt(result.stdout, phase, step_sha)
        return result.returncode, receipt

    try:
        code, first = session('phase-a', args, 1100)
        ident = first['identity']
        if (code != 0 or first['status'] != 'marker_created_reboot_pending' or
                host_public not in ident['host_public_keys'].values()):
            refuse('hosted_cloud_profile_refused')
        before = ident['boot_id']
        reboot_args = {'before_boot_id': before, 'marker_ino': first['marker']['ino'],
                       'marker_ctime_ns': first['marker']['ctime_ns']}
        code, reboot = session('phase-b', reboot_args, 45)
        if (code not in (0, 255) or reboot['status'] != 'reboot_requested' or
                reboot['boot_id'] != before or reboot['marker'] != first['marker']):
            refuse('hosted_cloud_profile_refused')
        until = min(deadline - 300, time.monotonic() + 180)
        after = None
        while time.monotonic() < until:
            if process.poll() is not None:
                refuse('hosted_cloud_profile_refused')
            try:
                probe = run(ssh + ['cat /proc/sys/kernel/random/boot_id'],
                            timeout=8, check=False)
            except subprocess.TimeoutExpired:
                time.sleep(2)
                continue
            if probe.returncode == 0:
                observed = probe.stdout.decode('ascii').strip()
                if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', observed):
                    refuse('hosted_cloud_profile_refused')
                if observed != before:
                    after = observed
                    break
            elif probe.returncode != 255:
                refuse('hosted_cloud_profile_refused')
            time.sleep(2)
        if after is None:
            refuse('hosted_cloud_profile_refused')
        attest_args = {**args, 'before_boot_id': before, 'marker_ino': first['marker']['ino']}
        code, final = session('attest', attest_args, 300)
        if (code != 0 or final['status'] != 'attested_disabled_by_marker' or
                final['identity']['boot_id'] != after):
            refuse('hosted_cloud_profile_refused')
        module.check_attestation({'before_boot_id': before, 'marker': first['marker'],
                                  'profile': first['profile'], **ident}, final)
        record = {'schema': 'aegis_hosted_cloud_profile_v1', 'head': head,
                  'guest_image_sha256': IMAGE_SHA256, 'guest_step_sha256': step_sha,
                  'status': 'attested_disabled_by_marker', 'before_boot_id': before,
                  'after_boot_id': after, 'marker_ino': first['marker']['ino'],
                  'arguments': attest_args, 'release_acceptance': False}
        raw = (json.dumps(record, sort_keys=True) + '\n').encode()
        # This root-private record survives the reboot and is re-attested by
        # the worker before setup and again immediately before product QA.
        writer = ("import os,sys; p='/var/lib/aegis-auto-ci/cloud-profile.json';"
                  "b=sys.stdin.buffer.read(65537);"
                  "f=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);"
                  "s=os.fdopen(f,'wb');s.write(b);s.flush();os.fsync(s.fileno());s.close()")
        command = ' '.join(shlex.quote(p) for p in (
            'sudo', '-n', '/usr/bin/python3', '-I', '-B', '-c', writer))
        run(ssh + [command], input_data=raw, timeout=20)
        write_private(work / 'cloud-profile.json', raw)
        return record
    except (RuntimeError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        # No guest-controlled error text enters uploaded artifacts.
        refuse('hosted_cloud_profile_refused')


def guest_worker(run_id, attempt, head, toolchain_sha, checkout_sha,
                 manifest_sha):
    prefix = f"/tmp/aegis-auto-{run_id}-{attempt}"
    script = f'''#!/bin/bash
set -Eeuo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1 AEGIS_AUTO_DISPOSABLE_CI=github-hosted
export PATH=/opt/aegis-ci-toolchain/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
mkdir -m 0700 -p {GUEST_ROOT}
finish() {{
  rc=$?
  trap - EXIT
  if [ "$rc" -eq 0 ]; then
    /usr/bin/python3 -I /home/ubuntu/aegis/scripts/qa/auto-native/retain-success-summary-r10.py --run-id {run_id} --attempt {attempt} --destination {GUEST_ROOT}/success || rc=1
  fi
  if [ "$rc" -ne 0 ]; then
    /usr/bin/python3 -I /home/ubuntu/aegis/scripts/qa/auto-native/retain-failed-diagnostics.py --run-id {run_id} --attempt {attempt} --runner-uid "$(id -u ubuntu)" --destination {GUEST_ROOT}/failed || true
  fi
  /usr/bin/python3 -I -c 'import json,os,sys; p=sys.argv[1]; f=open(p,"x"); json.dump({{"schema":1,"exit_code":int(sys.argv[2]),"head":sys.argv[3]}},f,sort_keys=True); f.write("\\n"); f.flush(); os.fsync(f.fileno()); f.close()' {GUEST_ROOT}/status.json "$rc" {head}
  sync
  systemctl poweroff --no-wall --no-block || true
  exit "$rc"
}}
trap finish EXIT
echo '{hashlib.sha256(cloud_profile_guard(head).encode()).hexdigest()}  /home/ubuntu/cloud-profile-guard.py' | sha256sum -c - >/dev/null
/usr/bin/python3 -I -B /home/ubuntu/cloud-profile-guard.py > {GUEST_ROOT}/cloud-profile-before-setup.log 2>&1
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends git sudo iproute2 iptables nftables kmod curl openssl ca-certificates build-essential pkg-config libssl-dev clang libclang-dev cmake ninja-build perl
modprobe tun
test -c /dev/net/tun
echo '{toolchain_sha}  /home/ubuntu/toolchain.tar' | sha256sum -c - >/dev/null
mkdir -m 0755 /opt/aegis-ci-toolchain
tar -C /opt/aegis-ci-toolchain --strip-components=1 -xf /home/ubuntu/toolchain.tar
rustc --version | grep -Eq '^rustc 1[.]97[.]1 '
echo '{checkout_sha}  /home/ubuntu/checkout.tar' | sha256sum -c - >/dev/null
test -d /home/ubuntu/aegis
test ! -L /home/ubuntu/aegis
cd /home/ubuntu/aegis
echo '{manifest_sha}  /home/ubuntu/source-manifest.json' | sha256sum -c - >/dev/null
sudo -u ubuntu /usr/bin/python3 -I /home/ubuntu/source-verify.py /home/ubuntu/source-manifest.json {manifest_sha} {head} > {GUEST_ROOT}/source-custody.json
test "$(sudo -u ubuntu git rev-parse HEAD)" = {head}
test -z "$(sudo -u ubuntu git status --porcelain)"
/usr/bin/python3 -I /home/ubuntu/nss-normalize.py
# Test VMs only: no unattended package or kernel change during the run.
systemctl mask --now apt-daily.timer apt-daily-upgrade.timer apt-daily.service apt-daily-upgrade.service unattended-upgrades.service
/usr/bin/python3 -I -B /home/ubuntu/cloud-profile-guard.py > {GUEST_ROOT}/cloud-profile-before-qa.log 2>&1
mkdir -m 0700 -p {GUEST_ROOT}/stages
sudo -u ubuntu env HOME=/home/ubuntu PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -I scripts/qa/auto-native/test-real-fd-admission.py > {GUEST_ROOT}/stages/real-fd.log 2>&1
/usr/bin/python3 -B scripts/qa/auto-native/validate-cohort-r10.py > {GUEST_ROOT}/stages/custody.log 2>&1
/usr/bin/python3 -I scripts/qa/auto-native/run-lane-r10.py preflight --directory {prefix}-preflight > {GUEST_ROOT}/stages/preflight.log 2>&1
sudo -u ubuntu env HOME=/home/ubuntu PATH="$PATH" AEGIS_AUTO_DISPOSABLE_CI=github-hosted PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3 -I scripts/qa/auto-native/run-lane-r10.py supervisors --directory {prefix}-supervisors > {GUEST_ROOT}/stages/supervisors.log 2>&1
sudo -u ubuntu env HOME=/home/ubuntu PATH="$PATH" AEGIS_AUTO_DISPOSABLE_CI=github-hosted PYTHONDONTWRITEBYTECODE=1 CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2 /usr/bin/python3 -I scripts/qa/auto-native/run-lane-r10.py build --directory {prefix}-build-receipts --build-directory {prefix}-build > {GUEST_ROOT}/stages/build.log 2>&1
/usr/bin/python3 -I scripts/qa/auto-native/run-lane-r10.py lists --directory {prefix}-lists --build-directory {prefix}-build > {GUEST_ROOT}/stages/lists.log 2>&1
/usr/bin/python3 -I scripts/qa/auto-native/run-lane-r10.py provision --directory {prefix}-provision --build-directory {prefix}-build > {GUEST_ROOT}/stages/provision.log 2>&1
/usr/bin/python3 -I scripts/qa/auto-native/run-lane-r10.py native --directory {prefix}-native --build-directory {prefix}-build > {GUEST_ROOT}/stages/native.log 2>&1
'''
    return script.encode()


def ssh_args(work, port, key):
    return ["ssh", "-i", str(key), "-p", str(port), "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + str(work / "known_hosts"),
            "-o", "ConnectTimeout=4", "ubuntu@127.0.0.1"]


GUESTFS_REFUSALS = frozenset({
    "offline_guest_create", "offline_guest_backend", "offline_guest_drive",
    "offline_guest_launch", "offline_guest_inspect", "offline_guest_mountpoints",
    "offline_guest_mount", "offline_guest_status_exists", "offline_guest_status_stat",
    "offline_guest_status_copy", "offline_guest_success_stat", "offline_guest_success_copy",
    "offline_guest_manifest_exists", "offline_guest_manifest_stat",
    "offline_guest_manifest_copy", "offline_guest_failure_stat",
    "offline_guest_failure_copy", "offline_guest_close",
})


def guestfs_call(code, operation, *args, **kwargs):
    """Never retain libguestfs exception text, which may contain guest paths."""
    if code not in GUESTFS_REFUSALS:
        refuse("offline_guest_operation_unclassified")
    try:
        return operation(*args, **kwargs)
    except RuntimeError:
        refuse(code)


def required_mountpoint(mountpoint, paths):
    """Require mounts that can contain a selected evidence path."""
    return mountpoint == "/" or any(
        path == mountpoint or path.startswith(mountpoint.rstrip("/") + "/")
        for path in paths)


def extract(disk, work, head, success, failed):
    import guestfs

    temporary = work / "offline"
    temporary.mkdir(mode=0o700)
    guest = guestfs_call("offline_guest_create", guestfs.GuestFS,
                         python_return_dict=True)
    try:
        guestfs_call("offline_guest_backend", guest.set_backend, "direct")
        guestfs_call("offline_guest_drive", guest.add_drive_opts, str(disk),
                     readonly=1, format="qcow2")
        guestfs_call("offline_guest_launch", guest.launch)
        roots = guestfs_call("offline_guest_inspect", guest.inspect_os)
        if len(roots) != 1:
            refuse("guest_offline_root_refused")
        points = guestfs_call("offline_guest_mountpoints",
                              guest.inspect_get_mountpoints, roots[0])
        for mountpoint, device in sorted(points.items(), key=lambda item: len(item[0])):
            try:
                guestfs_call("offline_guest_mount", guest.mount_ro, device, mountpoint)
            except RuntimeError as error:
                if required_mountpoint(mountpoint, (GUEST_ROOT,)) or str(error) != "offline_guest_mount":
                    raise
        copied = 0

        def copy(source, destination, maximum, role):
            nonlocal copied
            if role not in ("status", "success", "manifest", "failure"):
                refuse("offline_guest_operation_unclassified")
            info = guestfs_call("offline_guest_" + role + "_stat",
                                guest.lstatns, source)
            size = info["st_size"]
            if (not stat.S_ISREG(info["st_mode"]) or info["st_nlink"] != 1
                    or not 0 < size <= maximum or copied + size > 512 * 1024 * 1024):
                refuse("guest_offline_file_bound_refused")
            target = destination / Path(source).name
            if target.exists() or target.is_symlink():
                refuse("guest_offline_target_exists")
            staged = temporary / (role + "--" + Path(source).name)
            if staged.exists() or staged.is_symlink():
                refuse("guest_offline_target_exists")
            try:
                guestfs_call("offline_guest_" + role + "_copy",
                             guest.download, source, str(staged))
            except BaseException:
                staged.unlink(missing_ok=True)
                raise
            actual = staged.lstat()
            if (not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1
                    or actual.st_size != size):
                staged.unlink(missing_ok=True)
                refuse("guest_offline_copy_changed")
            staged.rename(target)
            copied += size
            return target

        if not guestfs_call("offline_guest_status_exists", guest.exists,
                            GUEST_ROOT + "/status.json"):
            refuse("guest_terminal_status_missing")
        status_file = copy(GUEST_ROOT + "/status.json", temporary, 4096, "status")
        status = json.loads(status_file.read_bytes())
        if (status.get("schema") != 1 or status.get("head") != head
                or type(status.get("exit_code")) is not int):
            refuse("guest_terminal_status_refused")
        if status["exit_code"] == 0:
            for name in ("native39-success.json", "server-source-closure.json"):
                copy(GUEST_ROOT + "/success/" + name, success, 1 << 20, "success")
            summary = json.loads((success / "native39-success.json").read_bytes())
            closure = json.loads((success / "server-source-closure.json").read_bytes())
            selection_path = ROOT / "scripts/security/installer-auto-native-selection-r10.json"
            selection = json.loads(selection_path.read_bytes())
            expected_closure = selection.get("server_source_closure_sha256")
            if (summary.get("schema") != 1
                    or summary.get("status") != "pass_filesystem_only"
                    or summary.get("head") != head
                    or summary.get("selection_sha256") != sha(selection_path)
                    or summary.get("native_target") != "x86_64-unknown-linux-gnu"
                    or summary.get("cargo_features") != "all-features"
                    or summary.get("selected_methods") != 39
                    or summary.get("passed") != 39
                    or summary.get("included_ignored_methods") != selection.get("include_ignored")
                    or len(selection.get("include_ignored", [])) != 4
                    or summary.get("release_acceptance") is not False
                    or summary.get("fulltun_stage_rechecked") is not True
                    or summary.get("relay_pid1_stopped") is not True
                    or summary.get("capture_topology_pid1_stopped") is not True
                    or summary.get("server_source_closure") != {
                        "sha256": expected_closure,
                        "file_count": closure.get("file_count")}
                    or closure.get("schema") != 1
                    or closure.get("head") != head
                    or closure.get("sha256") != expected_closure):
                refuse("guest_success_receipt_binding_refused")
            return True
        write_private(failed / "guest-terminal.json", (json.dumps({
            "schema": 1, "head": head, "exit_code": status["exit_code"],
            "release_acceptance": False}, sort_keys=True) + "\n").encode())
        if not guestfs_call("offline_guest_manifest_exists", guest.exists,
                            GUEST_ROOT + "/failed/retained-allowlist.json"):
            refuse("guest_failure_manifest_missing")
        manifest_file = copy(GUEST_ROOT + "/failed/retained-allowlist.json",
                             failed, 65536, "manifest")
        manifest = json.loads(manifest_file.read_bytes())
        entries = manifest.get("retained", [])
        names = [item.get("name") for item in entries]
        if (len(names) != len(set(names)) or len(names) > 40 or
                any(not isinstance(name, str) or not re.fullmatch(r"[a-z-]{1,30}--[A-Za-z0-9.-]{1,100}", name)
                    for name in names)):
            refuse("guest_failure_allowlist_refused")
        for item in entries:
            name = item["name"]
            target = copy(GUEST_ROOT + "/failed/" + name, failed,
                          64 * 1024 * 1024, "failure")
            if sha(target) != item.get("sha256"):
                target.unlink(missing_ok=True)
                refuse("guest_failure_evidence_digest_refused")
        return False
    finally:
        active_error = sys.exc_info()[0] is not None
        try:
            guestfs_call("offline_guest_close", guest.close)
        except RuntimeError:
            if not active_error:
                raise


def salvage_stopped_failure(disk, failed, run_id, attempt):
    """Recover only existing fixed receipt names from a guest that could not finish."""
    import guestfs

    prefix = f"/tmp/aegis-auto-{run_id}-{attempt}"
    names = (
        (GUEST_ROOT + "/nss-normalization.json", "nss-normalization.json", 4096),
        (prefix + "-build/build-record.json", "build--build-record.json", 65536),
        (prefix + "-build/server-source-closure.json", "build--server-source-closure.json", 65536),
        (prefix + "-provision/lane-stage-complete.json", "provision--lane-stage-complete.json", 4096),
        (prefix + "-native/exact-root-filesystem39.receipt.json", "native--exact-root-filesystem39.receipt.json", 4096),
        (prefix + "-native/exact-root-filesystem39.stdout", "native--exact-root-filesystem39.stdout", 131072),
    )
    guest = guestfs.GuestFS(python_return_dict=True)
    try:
        guest.set_backend("direct")
        guest.add_drive_opts(str(disk), readonly=1, format="qcow2")
        guest.launch()
        roots = guest.inspect_os()
        if len(roots) != 1:
            return
        for mountpoint, device in sorted(guest.inspect_get_mountpoints(roots[0]).items(),
                                         key=lambda item: len(item[0])):
            try:
                guest.mount_ro(device, mountpoint)
            except RuntimeError:
                if required_mountpoint(mountpoint, (GUEST_ROOT, prefix)):
                    refuse("offline_guest_mount")
        for source, label, maximum in names:
            target = failed / label
            if target.exists() or target.is_symlink():
                continue
            try:
                info = guest.lstatns(source)
            except RuntimeError:
                continue
            if (not stat.S_ISREG(info["st_mode"]) or info["st_nlink"] != 1
                    or not 0 < info["st_size"] <= maximum):
                continue
            guest.download(source, str(target))
            actual = target.lstat()
            if (not stat.S_ISREG(actual.st_mode) or actual.st_nlink != 1
                    or actual.st_size != info["st_size"]):
                target.unlink(missing_ok=True)
    finally:
        guest.close()


def failure_phase(phase, reason):
    if phase != "offline_evidence":
        return phase
    if reason in GUESTFS_REFUSALS:
        if reason in {"offline_guest_create", "offline_guest_backend",
                      "offline_guest_drive", "offline_guest_launch",
                      "offline_guest_inspect", "offline_guest_mountpoints",
                      "offline_guest_mount"}:
            return "offline_guest_mount"
        if reason in {"offline_guest_status_exists", "offline_guest_status_stat",
                      "offline_guest_status_copy"}:
            return "offline_guest_status"
        if reason in {"offline_guest_success_stat", "offline_guest_success_copy"}:
            return "offline_success_evidence"
        if reason == "offline_guest_close":
            return "offline_guest_close"
        return "offline_failure_manifest"
    return {"guest_terminal_status_missing": "offline_guest_status",
            "guest_failure_manifest_missing": "offline_failure_manifest"}.get(reason, phase)


def main():
    if len(sys.argv) in (7, 8) and sys.argv[1] == "--watchdog":
        watchdog(Path(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]),
                 int(sys.argv[5]), float(sys.argv[6]),
                 int(sys.argv[7]) if len(sys.argv) == 8 else 0)
        return
    local = len(sys.argv) == 2 and sys.argv[1] == "--linux-local-qemu"
    if not local and len(sys.argv) != 1:
        refuse("fixed_hosted_guest_arguments_required")
    os.umask(0o077)
    if local:
        run_id, attempt = local_run_identity()
        execution_root = Path("/tmp")
        toolkit, toolkit_sha = local_qemu_toolkit()
        qemu_env = {**os.environ, "QEMU_MODULE_DIR": str(toolkit["module_dir"]),
                    "LD_LIBRARY_PATH": str(toolkit["lib_dir"]),
                    "PYTHONPATH": str(toolkit["guestfs_python_dir"]),
                    "LIBGUESTFS_HV": str(toolkit["guestfs_hv"]),
                    "LIBGUESTFS_BACKEND": "direct",
                    "LIBGUESTFS_PATH": str(toolkit["appliance_dir"]),
                    "PATH": str(toolkit["iso_maker"].parent) + ":" +
                            str(toolkit["qemu_system"].parent) + ":" +
                            os.environ.get("PATH", "/usr/bin:/bin")}
        if (shutil.which("genisoimage", path=qemu_env["PATH"]) !=
                str(toolkit["iso_maker"]) or
                shutil.which("mkisofs", path=qemu_env["PATH"]) !=
                str(toolkit["iso_alias"])):
            refuse("local_qemu_iso_child_resolution_refused")
        # The dynamic loader reads LD_LIBRARY_PATH at process startup. Refuse a
        # late override that could make Python guestfs use ambient host libs.
        if (os.environ.get("LD_LIBRARY_PATH") != str(toolkit["lib_dir"]) or
                os.environ.get("LIBGUESTFS_PATH") != str(toolkit["appliance_dir"])):
            refuse("local_qemu_library_launch_environment_refused")
        os.environ.update({key: qemu_env[key] for key in
            ("QEMU_MODULE_DIR", "LIBGUESTFS_HV", "LIBGUESTFS_BACKEND",
             "LIBGUESTFS_PATH", "PATH")})
        guestfs_binding = local_guestfs_library_binding(toolkit)
    else:
        run_id, attempt = os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_RUN_ATTEMPT"]
        execution_root = Path(os.environ["RUNNER_TEMP"])
        toolkit = None
        toolkit_sha = None
        qemu_env = None
    if not re.fullmatch(r"[0-9]{1,20}", run_id) or not re.fullmatch(r"[0-9]{1,5}", attempt):
        refuse("current_run_identity_required")
    prefix = "aegis-auto-local-qemu" if local else "aegis-auto-guest"
    work = execution_root / f"{prefix}-{run_id}-{attempt}"
    work.mkdir(mode=0o700, exist_ok=False)
    qmp_path = work / "qmp.sock"
    deadline = time.monotonic() + VM_DEADLINE
    success, failed = work / "artifact-success", work / "artifact-failed"
    success.mkdir(mode=0o700)
    failed.mkdir(mode=0o700)
    base, disk = work / "ubuntu-base.qcow2", work / "guest.qcow2"
    process = None
    watcher = None
    pidfd = None
    outcome = False
    reason = "host_boundary_incomplete"
    phase = "host_preflight"
    error_type = None
    head = None
    local_preflight = None
    local_launch = None
    try:
        qmp_path = admitted_qmp_path(work)
        if not Path("/dev/kvm").exists() or not os.access("/dev/kvm", os.R_OK | os.W_OK):
            refuse("hardware_kvm_required")
        if run(["git", "status", "--porcelain"], cwd=ROOT).stdout.strip():
            refuse("committed_clean_source_required")
        head = run(["git", "rev-parse", "HEAD"], cwd=ROOT).stdout.decode().strip()
        if not re.fullmatch(r"[0-9a-f]{40}", head):
            refuse("source_head_refused")
        if local:
            local_preflight = local_host_preflight(work, head, deadline,
                                                  toolkit_sha, guestfs_binding)
        phase = "image_transfer"
        bounded_image(base)
        phase = "guest_disk_creation"
        run([str(toolkit["qemu_img"]) if local else "qemu-img", "create", "-q",
             "-f", "qcow2", "-F", "qcow2", "-b", str(base), str(disk), "30G"],
            timeout=30, env=qemu_env)
        phase = "source_archive"
        checkout, checkout_sha, source_manifest, manifest_sha = source_checkout(work)
        write_private(failed / "source-manifest.json", source_manifest.read_bytes())
        phase = "toolchain_archive"
        archive, archive_sha = toolchain(work)
        phase = "guest_seed"
        client_key, host_key = work / "client-key", work / "host-key"
        # Empty comments: the guest keeps only "type key", so a user@host comment
        # made the host-key comparison refuse the very same key on GitHub runners.
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(client_key)], timeout=15)
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(host_key)], timeout=15)
        client_public = (work / "client-key.pub").read_text().strip()
        host_public = (work / "host-key.pub").read_text().strip()
        host_private = host_key.read_text().rstrip("\n")
        user_data = ("#cloud-config\nssh_deletekeys: true\nusers:\n"
                     "  - name: ubuntu\n    groups: [sudo]\n    sudo: ALL=(ALL) NOPASSWD:ALL\n"
                     "    shell: /bin/bash\n    ssh_authorized_keys:\n      - " + client_public + "\n"
                     "ssh_keys:\n  ed25519_private: |\n" +
                     "\n".join("    " + line for line in host_private.splitlines()) + "\n"
                     "  ed25519_public: " + host_public + "\n")
        write_private(work / "user-data", user_data.encode())
        write_private(work / "meta-data", b"instance-id: aegis-auto-ci-r10\nlocal-hostname: aegis-auto-ci\n")
        run([str(toolkit["cloud_localds"]) if local else "cloud-localds",
             str(work / "seed.img"), str(work / "user-data"),
             str(work / "meta-data")], timeout=30, env=qemu_env)
        port = private_port()
        write_private(work / "known_hosts", f"[127.0.0.1]:{port} {host_public}\n".encode())
        ovmf = toolkit["ovmf_code"] if local else Path("/usr/share/OVMF/OVMF_CODE_4M.fd")
        vars_template = toolkit["ovmf_vars"] if local else Path("/usr/share/OVMF/OVMF_VARS_4M.fd")
        if not ovmf.is_file() or not vars_template.is_file():
            refuse("ubuntu_uefi_firmware_missing")
        vars_copy = work / "uefi-vars.fd"
        shutil.copyfile(vars_template, vars_copy)
        command = [str(toolkit["qemu_system"]) if local else "qemu-system-x86_64",
                   "-nodefaults", "-machine", "q35,accel=kvm",
                   "-cpu", "host", "-smp", "2", "-m", "5120", "-display", "none",
                   "-serial", "stdio", "-monitor", "none", "-qmp",
                   f"unix:{qmp_path},server=on,wait=off",
                   "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
                   "-drive", f"if=pflash,format=raw,file={vars_copy}",
                   "-drive", f"if=virtio,format=qcow2,file={disk}",
                   "-drive", f"if=virtio,format=raw,readonly=on,file={work / 'seed.img'}",
                   "-netdev", f"user,id=guest,hostfwd=tcp:127.0.0.1:{port}-:22",
                   "-device", "virtio-net-pci,netdev=guest"]
        if local:
            command[1:1] = ["-L", str(toolkit["firmware_dir"])]
        with (work / "serial.log").open("xb") as serial:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=serial,
                                       stderr=serial, start_new_session=True, env=qemu_env)
        phase = "guest_boot"
        pidfd = os.pidfd_open(process.pid, 0)
        for _ in range(50):
            if qmp_path.exists():
                break
            if process.poll() is not None:
                refuse("ubuntu_guest_early_exit")
            time.sleep(0.1)
        if not qmp_path.exists():
            refuse("host_qmp_boundary_missing")
        if qmp(qmp_path, "query-status").get("running") is not True:
            refuse("ubuntu_guest_qmp_not_running")
        qmp_identity = qmp_path.lstat()
        if not stat.S_ISSOCK(qmp_identity.st_mode):
            refuse("host_qmp_socket_identity_refused")
        watcher_args = [sys.executable, str(Path(__file__).resolve()), "--watchdog",
                        str(qmp_path), str(pidfd), str(qmp_identity.st_dev),
                        str(qmp_identity.st_ino), str(deadline)]
        if local:
            watcher_args.append(str(30 * (1 << 30)))
        watcher = subprocess.Popen(watcher_args,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True,
                                   pass_fds=(pidfd,))
        ssh = ssh_args(work, port, client_key)
        wait_cloud_ready(work, ssh, process, deadline)
        if local:
            guest_boot_id = run(ssh + ["cat /proc/sys/kernel/random/boot_id"],
                                timeout=10).stdout.decode().strip()
            local_launch = sign_local_qemu_launch(work, local_preflight,
                process, qmp_path, disk, checkout_sha, manifest_sha,
                archive_sha, guest_boot_id)
        phase = "guest_transfer"
        write_private(work / "nss-normalize.py", nss_source().encode())
        write_private(work / "source-verify.py", source_verifier().encode())
        write_private(work / "source-bootstrap.sh", guest_source_bootstrap(
            head, checkout_sha, manifest_sha))
        write_private(work / "cloud-profile-guard.py", cloud_profile_guard(head).encode())
        write_private(work / "worker.sh", guest_worker(run_id, attempt, head,
                                                       archive_sha, checkout_sha,
                                                       manifest_sha))
        scp = ["scp", "-q", "-i", str(client_key), "-P", str(port), "-o", "BatchMode=yes",
               "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + str(work / "known_hosts")]
        for source in (checkout, source_manifest, archive, work / "nss-normalize.py",
                       work / "source-verify.py", work / "source-bootstrap.sh",
                       work / "cloud-profile-guard.py", work / "worker.sh"):
            run(scp + [str(source), "ubuntu@127.0.0.1:/home/ubuntu/"], timeout=300)
        phase = "guest_source_bootstrap"
        run(ssh + ["echo '" + sha(work / 'source-bootstrap.sh') +
                   "  /home/ubuntu/source-bootstrap.sh' | sha256sum -c - >/dev/null && "
                   "sudo -n /bin/bash /home/ubuntu/source-bootstrap.sh"], timeout=300)
        phase = "guest_cloud_profile"
        run_cloud_profile(work, ssh, process, deadline, head, host_public)
        run(ssh + ["sudo systemd-run --no-block --unit=aegis-auto-ci-r10.service "
                   "--property=Type=oneshot /bin/bash /home/ubuntu/worker.sh"], timeout=20)
        phase = "guest_execution"
        remaining = max(0, deadline - time.monotonic())
        process.wait(timeout=remaining)
        if process.returncode:
            refuse("ubuntu_guest_abnormal_shutdown")
        phase = "offline_evidence"
        outcome = extract(disk, work, head, success, failed)
        if local:
            space = os.statvfs("/tmp")
            if space.f_bavail * space.f_frsize < 30 * (1 << 30):
                outcome = False
                refuse("local_qemu_data_floor_refused")
        if outcome:
            write_private(success / "source-manifest.json", source_manifest.read_bytes())
            write_private(success / "hosted-cloud-profile.json", (work / 'cloud-profile.json').read_bytes())
            if local:
                for item in local_launch:
                    write_private(success / item.name, item.read_bytes())
                sign_local_qemu_result(work, local_launch, success, head)
        reason = "guest_native_pass" if outcome else "guest_native_failed"
    except (Exception, KeyboardInterrupt) as error:
        reason = str(error) if isinstance(error, RuntimeError) and re.fullmatch(r"[a-z0-9_]{1,80}", str(error)) else "host_guest_boundary_failed"
        phase = failure_phase(phase, reason)
        error_type = type(error).__name__ if type(error).__name__ in {
            "TimeoutError", "HTTPError", "URLError", "OSError", "FileNotFoundError",
            "PermissionError", "CalledProcessError", "RuntimeError", "KeyError",
            "ValueError", "TypeError", "AssertionError", "IncompleteRead"} else "Other"
    finally:
        if process is not None:
            bounded_stop(process, qmp_path)
        if watcher is not None:
            watcher.terminate()
            try:
                watcher.wait(timeout=3)
            except subprocess.TimeoutExpired:
                watcher.kill()
                watcher.wait(timeout=3)
        if pidfd is not None:
            os.close(pidfd)
        if not outcome:
            if disk.exists() and process is not None and process.poll() is not None:
                try:
                    salvage_stopped_failure(disk, failed, run_id, attempt)
                except (OSError, RuntimeError, ImportError):
                    pass
            boundary = {"schema": 1, "status": reason, "phase": phase,
                        "error_type": error_type, "head": head,
                        "guest_image_sha256": IMAGE_SHA256,
                        "release_acceptance": False}
            if local:
                boundary["scope"] = "linux-local-qemu-x86_64"
                boundary["github_ci_acceptance"] = False
            write_private(failed / "host-boundary.json",
                (json.dumps(boundary, sort_keys=True) + "\n").encode())
            if local:
                for item in (work / "local-host-preflight.json",
                             work / "local-qemu-launch.json",
                             work / "local-signing-public.pem",
                             work / "local-qemu-launch.sig"):
                    if item.is_file():
                        write_private(failed / item.name, item.read_bytes())
    public_result = {"status": reason, "phase": phase,
                     "error_type": error_type, "head": head,
                     "release_acceptance": False}
    if local:
        public_result.update(scope="linux-local-qemu-x86_64",
                             execution_root=str(work), github_ci_acceptance=False)
    print(json.dumps(public_result, sort_keys=True))
    if not outcome:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
