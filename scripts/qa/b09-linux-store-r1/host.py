#!/usr/bin/env python3
"""One guarded, source-bound Linux arm64 B-09 store component in local Docker."""

# Standalone laboratory payloads deliberately do not import a repository helper.
def _aegis_fleet(template):
    """Resolve local configuration before any operation; no fleet defaults."""
    import os
    import re
    def required(match):
        name = match.group(1)
        value = (os.environ.get(name) or os.path.expanduser('~') if name == 'AEGIS_OWNER_HOME'
                 else os.environ.get(name, ''))
        # Values can enter quoted Python/shell payloads: forbid metacharacters.
        pattern = r'[A-Za-z0-9_./@:+-]+'
        if not value or not re.fullmatch(pattern, value):
            raise ValueError('fleet configuration required or unsafe: ' + name)
        if name.endswith(('_HOME', '_IDENTITY', '_CONFIG', '_KNOWN_HOSTS')) and not value.startswith('/'):
            raise ValueError('fleet configuration must be absolute: ' + name)
        if name.endswith('_SHA256') and not re.fullmatch(r'[0-9a-f]{64}', value):
            raise ValueError('fleet configuration requires SHA-256: ' + name)
        return value
    binary = isinstance(template, bytes)
    if binary:
        template = template.decode('utf-8')
    value = re.sub(r'\$\{(AEGIS_[A-Z0-9_]+)\}', required, template)
    return value.encode('utf-8') if binary else value



import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time

REPO = Path(__file__).resolve().parents[3]
HOST = "scripts/qa/b09-linux-store-r1/host.py"
GUEST = "scripts/qa/b09-linux-store-r1/guest.py"
IMAGE = "sha256:dad47ecf3724325ca3b28bf7acdf8b47e5dd59d54c32c45168251863c6dcc0c5"
DOCKER = Path("/opt/homebrew/bin/docker")
LOCKS = Path(_aegis_fleet("${AEGIS_OWNER_HOME}/.aegis-lab/locks"))
LOCK = LOCKS / "timing-reviewer_a"
COMPONENT = "B09 Linux store"
FLOOR = 35 << 30
C15 = REPO / "scripts/qa/run-final-source-contracts-r1.py"
C15_SHA = "0d1b216465385a0cc1f3c5ccd8ab32566c441a8f8e9563164d08eb1a5dbfa752"
EXEC_ROOT = Path(_aegis_fleet("${AEGIS_OWNER_HOME}/.aegis-cold-execution"))
EVID_ROOT = Path(_aegis_fleet("${AEGIS_OWNER_HOME}/.aegis-reviewer_a-evidence-20261102"))


def need(ok, label):
    if not ok:
        raise RuntimeError(label)


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for part in iter(lambda: stream.read(1 << 20), b""):
            digest.update(part)
    return digest.hexdigest()


def run(argv, *, timeout=30, valid=(0,), limit=1 << 20):
    process = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                             timeout=timeout)
    need(process.returncode in valid and len(process.stdout) + len(process.stderr) <= limit,
         "command_refusal_" + Path(argv[0]).name)
    return process


def write_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as output:
        json.dump(value, output, sort_keys=True, separators=(",", ":"))
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())


def stage_public_manifest(source, destination):
    raw = source.read_bytes()
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(raw);out.flush();os.fsync(out.fileno());os.fchmod(out.fileno(), 0o644)
    need(sha(source) == sha(destination), "transport_manifest_changed")


def source_check(commit, manifest, manifest_sha):
    need(re.fullmatch(r"[0-9a-f]{40}", commit) and
         re.fullmatch(r"[0-9a-f]{64}", manifest_sha) and
         Path(__file__).resolve() == REPO / HOST and sha(manifest) == manifest_sha,
         "operator_or_manifest_identity")
    need(run(["git", "-C", str(REPO), "rev-parse", "HEAD"]).stdout.decode().strip() == commit
         and not run(["git", "-C", str(REPO), "status", "--porcelain=v1",
                      "--untracked-files=all"]).stdout, "source_checkout_changed")
    row = json.loads(manifest.read_bytes())
    need(row.get("source_commit") == commit and
         row.get("included_count") == len(row.get("files", [])) and
         row.get("excluded_count", -1) > 0, "source_manifest_shape")
    paths = {}
    for name, pin in row["files"]:
        rel = Path(name)
        need(name not in paths and not rel.is_absolute() and ".." not in rel.parts and
             re.fullmatch(r"[0-9a-f]{64}", pin) and
             all(part not in ("target", "artifacts") and not part.startswith(".scratch-")
                 for part in rel.parts), "source_path_or_pin")
        path = REPO / rel
        facts = path.lstat()
        need(stat.S_ISREG(facts.st_mode) and facts.st_nlink == 1 and sha(path) == pin,
             "source_file_changed")
        paths[name] = pin
    need(HOST in paths and GUEST in paths and sha(C15) == C15_SHA and
         paths[HOST] == sha(REPO / HOST) and paths[GUEST] == sha(REPO / GUEST),
         "operator_or_c15_pin")
    return row, paths


def source_archive(commit, paths, output):
    git_tree = {}
    for line in run(["git", "-C", str(REPO), "ls-tree", "-r", commit],
                    limit=2 << 20).stdout.decode().splitlines():
        head, name = line.split("\t", 1)
        mode, kind, _ = head.split()
        git_tree[name] = (mode, kind)
    need(set(paths) <= set(git_tree), "source_git_tree_set")
    with output.open("xb") as archive:
        process = subprocess.run(["git", "-C", str(REPO), "-c", "tar.umask=0022",
                                  "archive", "--format=tar", commit, "--", *paths],
                                 stdout=archive, stderr=subprocess.PIPE, timeout=90)
        archive.flush()
        os.fsync(archive.fileno())
    need(process.returncode == 0 and not process.stderr and
         output.stat().st_size <= 192 << 20, "git_archive_refusal")
    seen = set()
    with tarfile.open(output, "r:") as archive:
        for member in archive:
            name = member.name.rstrip("/")
            rel = Path(name)
            need(name and not rel.is_absolute() and ".." not in rel.parts,
                 "archive_path")
            if member.isdir():
                need(any(p.startswith(name + "/") for p in paths), "archive_directory")
                continue
            need(member.isfile() and name in paths and name not in seen and
                 member.size <= 16 << 20 and
                 git_tree[name] == (("100755" if member.mode & 0o111 else "100644"), "blob")
                 and member.mode & 0o7777 in (0o644, 0o755), "archive_member_mode")
            seen.add(name)
            with archive.extractfile(member) as stream:
                raw = stream.read((16 << 20) + 1)
            need(len(raw) == member.size and hashlib.sha256(raw).hexdigest() == paths[name]
                 and raw[:4] not in (b"\x7fELF", b"MZ\x90\x00", b"\xcf\xfa\xed\xfe"),
                 "archive_member_hash")
    need(seen == set(paths), "archive_member_set")
    return {"sha256": sha(output), "members": len(seen), "bytes": output.stat().st_size}


def guard_script(cid, name, owner, deadline, token, receipts):
    # The detached launchd job is independently able to stop only this CID.
    values = {"CID": cid, "NAME": name, "OWNER": owner, "DEADLINE": deadline,
              "TOKEN": token, "RECEIPTS": str(receipts), "DOCKER": str(DOCKER)}
    code = _aegis_fleet('''import json,os,shutil,subprocess,time
from pathlib import Path
V=__VALUES__;R=Path(V['RECEIPTS']);L=Path('${AEGIS_OWNER_HOME}/.aegis-lab/locks');OWN=L/'timing-reviewer_a'
def stop(reason):
 try: result=subprocess.run([V['DOCKER'],'kill',V['CID']],capture_output=True,timeout=20);rc=result.returncode
 except Exception:rc=None
 with (R/'guard-stop.jsonl').open('a') as f:
  f.write(json.dumps({'reason':reason,'rc':rc,'epoch':time.time()})+'\\n');f.flush();os.fsync(f.fileno())
try:
 q=subprocess.run([V['DOCKER'],'inspect',V['CID']],capture_output=True,timeout=15)
 if q.returncode:raise RuntimeError('inspect')
 row=json.loads(q.stdout)[0]
 if row['Id']!=V['CID'] or row['Name']!='/'+V['NAME'] or row['Config']['Labels'].get('org.aegis.reviewer_a.owner')!=V['OWNER']:raise RuntimeError('identity')
 reason=None
 if time.time()>=V['DEADLINE']:reason='deadline'
 if shutil.disk_usage('/System/Volumes/Data').free < 35<<30:reason='data_floor'
 if [p for p in list(L.glob('timing-*'))+list(L.glob('reserve-*')) if p!=OWN]:reason='foreign_lock'
 if not OWN.is_file() or OWN.read_text()!=V['TOKEN']:reason='own_lock_changed'
 if reason:stop(reason)
 pending=R/'guard-heartbeat.pending'
 with pending.open('w') as f:
  json.dump({'cid':V['CID'],'running':row['State']['Running'],'reason':reason,'epoch':time.time()},f)
  f.flush();os.fsync(f.fileno())
 os.replace(pending,R/'guard-heartbeat.json')
except Exception:
 stop('guard_observation_refusal')
 raise
''')
    return code.replace("__VALUES__", repr(values))


def exact_container(row, cid, name, owner):
    host = row["HostConfig"]
    need(row["Name"] == "/" + name and row["Image"] == IMAGE and
         row["Config"]["Labels"].get("org.aegis.reviewer_a.owner") == owner and
         (cid is None or row["Id"] == cid) and host["NetworkMode"] == "none" and
         host["CgroupnsMode"] == "private" and host["Privileged"] is False and
         host["CapDrop"] == ["ALL"] and host.get("Init") is True and
         any(option.startswith("no-new-privileges") for option in host["SecurityOpt"]) and
         host["Memory"] == 4 << 30 and host["PidsLimit"] == 512 and
         not row["Mounts"] and not host["Binds"] and
         host["PidMode"] in ("", None), "container_identity")
    return row["Id"]


def closed_container(cid, name, owner):
    row = json.loads(run([str(DOCKER), "inspect", cid]).stdout)[0]
    exact_container(row, cid, name, owner)
    state = row["State"]
    return state.get("Running") is False and state.get("Pid") == 0


def disarm_and_recheck(cid, name, owner, label, receipts, armed):
    if armed:
        domain = "gui/" + str(os.getuid())
        unit = domain + "/" + label
        probe = run(["/bin/launchctl", "print", unit], valid=(0, 113), limit=65536)
        if probe.returncode == 0:
            run(["/bin/launchctl", "bootout", unit])
        need(run(["/bin/launchctl", "print", unit],
                 valid=(0, 113), limit=65536).returncode == 113,
             "guard_absence_unproved_lock_retained")
    # The second exact CID/label/PID0 read happens only after guard absence.
    intervened = (receipts / "guard-stop.jsonl").exists()
    need(closed_container(cid, name, owner), "postguard_cid_pid0_unproved_lock_retained")
    return intervened


def guard_alive(cid, receipts, running):
    beat = receipts / "guard-heartbeat.json"
    need(beat.is_file() and not (receipts / "guard-stop.jsonl").exists(),
         "guard_absent_or_intervened")
    row = json.loads(beat.read_bytes())
    need(row.get("cid") == cid and row.get("running") is running and
         row.get("reason") is None and time.time() - row.get("epoch", 0) < 15,
         "guard_heartbeat_refusal")


def collect_guest(cid, argv, helper, receipts, stop):
    raw_paths = [receipts / "guest.stdout", receipts / "guest.stderr"]
    handles = []
    child = None
    reason = "exit"
    group_closed = False
    try:
        for path in raw_paths:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            handles.append(os.fdopen(fd, "wb"))
        child = subprocess.Popen([str(DOCKER), "exec", cid, *argv],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True)
        began = time.monotonic()
        sizes = [0, 0]
        with selectors.DefaultSelector() as selected:
            selected.register(child.stdout, selectors.EVENT_READ, 0)
            selected.register(child.stderr, selectors.EVENT_READ, 1)
            while selected.get_map():
                if time.monotonic() - began >= 3700:
                    reason = "guest_deadline"; break
                if stop[0]:
                    reason = "operator_stop"; break
                guard_alive(cid, receipts, True)
                for key, _ in selected.select(timeout=.25):
                    chunk = os.read(key.fd, 1 << 16)
                    if not chunk:
                        selected.unregister(key.fileobj); continue
                    index = key.data
                    sizes[index] += len(chunk)
                    if sizes[index] > 4 << 20:
                        reason = "guest_log_cap"; break
                    handles[index].write(chunk)
                if reason != "exit": break
        if reason != "exit":
            run([str(DOCKER), "kill", cid], timeout=25, valid=(0, 1), limit=4096)
        if reason == "exit":
            deadline = time.monotonic() + 10
            while not helper.exited_unreaped(child.pid) and time.monotonic() < deadline:
                time.sleep(.1)
            if not helper.exited_unreaped(child.pid):reason = "guest_leader_after_eof"
        rc = helper.close_child(child)
        group_closed = True
        child.stdout.close();child.stderr.close()
        for handle in handles:handle.flush();os.fsync(handle.fileno())
    finally:
        if child is not None and not group_closed:
            try:
                helper.close_child(child)
            except BaseException as error:
                raise RuntimeError("guest_group_ambiguous") from error
        for handle in handles:handle.close()
    result = {"reason": reason, "exit_code": rc,
              "stdout_sha256": sha(raw_paths[0]), "stderr_sha256": sha(raw_paths[1]),
              "stdout_bytes": raw_paths[0].stat().st_size,
              "stderr_bytes": raw_paths[1].stat().st_size}
    write_json(receipts / "guest-process.json", result)
    return result


def copy_text(cid, execution, receipts):
    copied = execution / "guest-out"
    need(not copied.exists(), "guest_output_copy_exists")
    run([str(DOCKER), "cp", cid + ":/qa-out", str(copied)], timeout=90)
    need(copied.is_dir() and not copied.is_symlink(), "guest_output_directory")
    text_root = receipts / "guest-text"
    text_root.mkdir(mode=0o700)
    files = []
    total = 0
    for path in sorted(copied.rglob("*")):
        need(not path.is_symlink(), "guest_output_symlink")
        if path.is_dir(): continue
        facts = path.lstat()
        need(stat.S_ISREG(facts.st_mode) and facts.st_size <= 4 << 20 and
             len(files) < 32, "guest_output_special_or_large")
        raw = path.read_bytes()
        need(b"\0" not in raw and not raw.startswith(b"\x7fELF"),
             "guest_output_binary")
        raw.decode("utf-8")
        total += len(raw)
        need(total <= 40 << 20, "guest_output_total_cap")
        rel = path.relative_to(copied)
        target = text_root / rel
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(raw);output.flush();os.fsync(output.fileno())
        files.append({"path": str(rel), "sha256": hashlib.sha256(raw).hexdigest(),
                      "bytes": len(raw)})
    need(any(row["path"] == "result.json" for row in files), "guest_result_missing")
    write_json(receipts / "guest-text-index.json", {"files": files, "total_bytes": total})
    return json.loads((text_root / "result.json").read_bytes())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("commit", "manifest", "manifest-sha", "nonce"):
        parser.add_argument("--" + key, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    need(re.fullmatch(r"[0-9a-f]{32}", args.nonce), "nonce_shape")
    manifest = Path(args.manifest)
    need(re.fullmatch(r"[0-9a-f]{40}", args.commit) and
         re.fullmatch(r"[0-9a-f]{64}", args.manifest_sha) and
         manifest.is_file() and Path(__file__).resolve() == REPO / HOST,
         "minimal_source_identity")
    need(shutil.disk_usage("/System/Volumes/Data").free >= FLOOR and
         not list(LOCKS.glob("timing-*")) and not list(LOCKS.glob("reserve-*")),
         "floor_or_foreign_lock")
    name = "reviewer_a-b09-store-" + args.nonce[:16]
    label = "org.aegis.reviewer_a.b09-store-" + args.nonce
    execution = EXEC_ROOT / ("b09-linux-store-" + args.nonce)
    receipts = EVID_ROOT / ("b09-linux-store-" + args.nonce)
    token = f"{time.time_ns()} {COMPONENT} {args.commit} {args.nonce}"
    owner = hashlib.sha256(token.encode()).hexdigest()
    deadline = int(time.time()) + 3900
    archive_row = None
    source_ready = False
    receipts_ready = False
    cid = None
    created_attempted = created = armed = locked = stopped = False
    guest = None
    failure = None
    guard_intervened = False
    unsafe_cleanup = False
    stop = [False]
    signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__(0, True))
    signal.signal(signal.SIGINT, lambda *_: stop.__setitem__(0, True))
    try:
        fd = os.open(LOCK, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as lock:
            lock.write(token);lock.flush();os.fsync(lock.fileno())
        lock_stat = LOCK.lstat();locked = True
        need(not [p for p in LOCKS.glob("timing-*") if p != LOCK] and
             not list(LOCKS.glob("reserve-*")) and
             shutil.disk_usage("/System/Volumes/Data").free >= FLOOR,
             "postlock_admission")
        need(not execution.exists() and not receipts.exists() and
             run([str(DOCKER), "inspect", name], valid=(0, 1)).returncode == 1,
             "attempt_exists")
        execution.mkdir(mode=0o700)
        receipts.mkdir(mode=0o700)
        receipts_ready = True
        row, paths = source_check(args.commit, manifest, args.manifest_sha)
        source_ready = True
        write_json(receipts / "source.json", {"operator_source": args.commit,
                   "manifest_sha256": args.manifest_sha, "image": IMAGE,
                   "platform": "linux/arm64", "component": COMPONENT, "component_only": True})
        archive = execution / "source.tar"
        archive_row = source_archive(args.commit, paths, archive)
        write_json(receipts / "archive.json", archive_row)
        spec = importlib.util.spec_from_file_location("b09_registry", REPO / "scripts/qa/b09-linux-store-r1/offline_registry.py")
        registry = importlib.util.module_from_spec(spec);spec.loader.exec_module(registry)
        registry_row = registry.build(REPO / "Cargo.lock", Path.home() / ".cargo/registry",
                                      execution / "registry.tar")
        write_json(execution / "registry.json", registry_row)
        write_json(receipts / "registry.json", registry_row)

        # Public Git/registry transport leaves must be readable to capless
        # root even when docker cp preserves the Mac checkout UID. Their
        # private parents and retained receipts keep their original modes.
        archive.chmod(0o644)
        (execution / "registry.tar").chmod(0o644)
        (execution / "registry.json").chmod(0o644)
        manifest_transport = execution / "source-manifest.json"
        stage_public_manifest(manifest, manifest_transport)
        source_check(args.commit, manifest, args.manifest_sha)
        image = json.loads(run([str(DOCKER), "image", "inspect", IMAGE]).stdout)[0]
        need(image["Id"] == IMAGE and image["Os"] == "linux" and
             image["Architecture"] == "arm64", "image_identity")
        spec = importlib.util.spec_from_file_location("aegis_c15", C15)
        helper = importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
        need(not stop[0] and time.time() < deadline, "precreate_stop_or_deadline")
        created_attempted = True
        p = run([str(DOCKER), "create", "--init", "--name", name,
                 "--label", "org.aegis.reviewer_a.owner=" + owner,
                 "--network", "none", "--cgroupns", "private", "--cap-drop", "ALL",
                 "--security-opt", "no-new-privileges", "--cpus", "2", "--memory", "4g",
                 "--pids-limit", "512", "--stop-timeout", "10",
                 "--entrypoint", "/bin/sleep", IMAGE, "3900"], timeout=45)
        if re.fullmatch(rb"[0-9a-f]{64}\n?", p.stdout):cid = p.stdout.decode().strip()
        inspected = json.loads(run([str(DOCKER), "inspect", name]).stdout)[0]
        cid = exact_container(inspected, cid, name, owner);created = True
        guard = receipts / "detached-stop.py"
        guard.write_text(guard_script(cid, name, owner, deadline, token, receipts))
        guard.chmod(0o700)
        plist = receipts / "detached-stop.plist"
        plist.write_bytes(plistlib.dumps({"Label": label,
            "ProgramArguments": [sys.executable, "-I", "-B", str(guard)],
            "RunAtLoad": True, "StartInterval": 3,
            "StandardOutPath": str(receipts / "guard.stdout"),
            "StandardErrorPath": str(receipts / "guard.stderr")}, sort_keys=True))
        plist.chmod(0o600)
        domain = "gui/" + str(os.getuid())
        armed = True
        run(["/bin/launchctl", "bootstrap", domain, str(plist)])
        run(["/bin/launchctl", "print", domain + "/" + label], limit=65536)
        for _ in range(120):
            beat = receipts / "guard-heartbeat.json"
            if beat.is_file():
                b = json.loads(beat.read_bytes())
                if b.get("cid") == cid and b.get("running") is False and b.get("reason") is None:
                    break
            time.sleep(.1)
        else:raise RuntimeError("guard_not_armed")
        source_check(args.commit, manifest, args.manifest_sha)
        run([str(DOCKER), "start", cid], timeout=30)
        for _ in range(120):
            state = json.loads(run([str(DOCKER), "inspect", "--format", "{{json .State}}",
                                    cid]).stdout)
            if state.get("Running") and state.get("Pid", 0) > 0:
                try:guard_alive(cid, receipts, True);break
                except RuntimeError:pass
            time.sleep(.1)
        else:raise RuntimeError("container_running_guard_missing")
        run([str(DOCKER), "cp", str(archive), cid + ":/tmp/aegis-source.tar"], timeout=90)
        run([str(DOCKER), "cp", str(manifest_transport), cid + ":/tmp/aegis-source-manifest.json"])
        run([str(DOCKER), "cp", str(REPO / GUEST), cid + ":/tmp/aegis-guest.py"])
        run([str(DOCKER), "cp", str(execution / "registry.tar"), cid + ":/tmp/registry.tar"], timeout=90)
        run([str(DOCKER), "cp", str(execution / "registry.json"), cid + ":/tmp/registry.json"])
        stamp = run(["git", "-C", str(REPO), "show", "-s", "--format=%cI",
                     args.commit]).stdout.decode().strip()
        guest = collect_guest(cid, ["/usr/bin/python3", "-I", "-B", "/tmp/aegis-guest.py",
            "--source", "/qa", "--target", "/qa-target", "--out", "/qa-out",
            "--manifest", "/tmp/aegis-source-manifest.json", "--archive",
            "/tmp/aegis-source.tar", "--commit", args.commit,
            "--manifest-sha", args.manifest_sha, "--archive-sha", archive_row["sha256"],
            "--build-timestamp", stamp, "--registry-manifest-sha", sha(execution / "registry.json")], helper, receipts, stop)
        guard_alive(cid, receipts, True)
        source_check(args.commit, manifest, args.manifest_sha)
    except BaseException as error:
        label_text = str(error)
        failure = (label_text if isinstance(error, RuntimeError) and
                   re.fullmatch(r"[a-z][a-z0-9_]{3,96}", label_text)
                   else "host_" + type(error).__name__)
        unsafe_cleanup = str(error) in ("guest_group_ambiguous",
                                        "child_group_cleanup_ambiguous",
                                        "child_group_reappeared")
        if receipts_ready:
            write_json(receipts / "host-failure.json", {"failure": failure,
                       "guest_client_group_ambiguous": unsafe_cleanup})
    finally:
        if created_attempted and not created:
            probe = run([str(DOCKER), "inspect", name], valid=(0, 1))
            need(probe.returncode == 0, "create_ambiguous_lock_retained")
            cid = exact_container(json.loads(probe.stdout)[0], cid, name, owner)
            created = True
        if created:
            run([str(DOCKER), "kill", cid], timeout=25, valid=(0, 1), limit=4096)
            stopped = closed_container(cid, name, owner)
            need(stopped, "container_pid0_unproved_lock_retained")
        need(not unsafe_cleanup, "guest_client_group_ambiguous_lock_retained")
        result = None
        if created:
            try:result = copy_text(cid, execution, receipts)
            except Exception as error:
                failure = failure or "guest_text_" + type(error).__name__
        if created:
            guard_intervened = disarm_and_recheck(cid, name, owner, label,
                                                 receipts, armed)
        if source_ready:
            source_check(args.commit, manifest, args.manifest_sha)
        accepted = (failure is None and guest is not None and guest["reason"] == "exit" and
                    guest["exit_code"] == 0 and result is not None and
                    result.get("accepted") is True and not guard_intervened and stopped)
        if accepted:
            exact_container(json.loads(run([str(DOCKER), "inspect", cid]).stdout)[0],
                            cid, name, owner)
            run([str(DOCKER), "rm", cid], timeout=60)
            need(run([str(DOCKER), "inspect", cid], valid=(0, 1)).returncode == 1,
                 "own_container_removal_unproved_lock_retained")
        if locked:
            need(LOCK.lstat().st_ino == lock_stat.st_ino and
                 LOCK.lstat().st_dev == lock_stat.st_dev and
                 LOCK.read_text() == token, "own_lock_identity")
            LOCK.unlink()
        if receipts_ready:
            write_json(receipts / "closure.json", {"schema": "aegis_b09_linux_store_host_r1",
            "source": args.commit, "manifest_sha256": args.manifest_sha,
            "archive_sha256": archive_row["sha256"] if archive_row else None,
            "image": IMAGE,
            "cid": cid, "guest_process": guest, "guest_result": result,
            "failure": failure, "guard_intervened": guard_intervened,
            "container_stopped_pid0": stopped, "watchdog_absent": True,
            "timing_lock_removed": locked, "accepted": accepted,
            "installed_or_live_authority_acceptance": False})
        need(accepted, "component_failed")


if __name__ == "__main__":
    main()
