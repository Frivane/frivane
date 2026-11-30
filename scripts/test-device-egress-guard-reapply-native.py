#!/usr/bin/env python3
"""Native re-apply contract for the v2 guard transaction (CHG-2026-11-14-42).

Root on Linux only. The parent re-executes itself under
`unshare --net --mount --propagation private`; every nft command runs in that
fresh, empty network namespace and the host namespace is never modified.

The production `guard_apply_verified` block (extracted byte-exact from the
guard) applies the real full-wide-tun batch captured from the N1 Noble
24.04.5 install (`scripts/tests/fixtures/device_guard_n1_noble_full_wide_tun.nft`)
on a fresh table and again on the existing table. Both must return 0 with a
correct semantic readback. Foreign same-count substitutions after commit or
between readbacks, an exit 0 without a commit over the already correct table
and a failure after commit must not authenticate the transaction. A second
batch rendered by the production render() with real cgroups (the caller's
own session scope and init.scope; nothing is created) covers socket cgroupv2
grants with binding comments, meta mark tagging, the postroute mark twins and
the manager DHCP rules; a third, rendered with lan_access=allow, covers the
LAN accepts and the DNS/853 drops ahead of them (CHG-2026-11-15-04). The raw
`nft --json --echo` re-apply status
is recorded as the root-cause control only; it is not asserted because other
nft builds need not crash.

This is a transaction/readback proof, not installed-client or packet-leak
acceptance.
"""
import argparse
import hashlib
import json
import os
import pathlib
import platform
import resource
import shutil
import stat
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_GUARD = ROOT / "scripts/aegis-device-egress-guard.sh"
DEFAULT_BATCH = ROOT / "scripts/tests/fixtures/device_guard_n1_noble_full_wide_tun.nft"
TABLE = "aegis_device_guard"
BEGIN = "guard_apply_verified() (\n"
END = "\n\ntable_present() {"
NFT = "/usr/sbin/nft"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}


def need(value, reason):
    if not value:
        raise AssertionError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def put(path, data, mode=0o600):
    raw = data if isinstance(data, bytes) else (
        json.dumps(data, indent=2, sort_keys=True) + "\n").encode()
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw)


def run(argv, *, env=None, timeout=60, label, out, data=None):
    started = time.monotonic()
    result = subprocess.run(argv, input=data, capture_output=True, timeout=timeout,
                            env=env or ENV,
                            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_CORE, (0, 0)))
    put(out / (label + ".stdout"), result.stdout)
    put(out / (label + ".stderr"), result.stderr)
    return {"label": label, "argv": argv, "rc": result.returncode,
            "seconds": round(time.monotonic() - started, 3),
            "stdout_sha256": sha(result.stdout), "stderr_sha256": sha(result.stderr),
            "stderr_head": result.stderr[:400].decode(errors="replace")}


def render_bound_batch(guard, fixture, out, lan=False, scoped=False):
    """Production render() for a bound client and DHCP manager in this netns."""
    source = guard.read_text(encoding="utf-8")
    render = "render() {" + source.split("\nrender() {", 1)[1].split(
        "\n}\n\nselected_relay_script=", 1)[0] + "\n}\n"
    marker = "binding_marker() {" + source.split("\nbinding_marker() {", 1)[1].split(
        "\n}\n", 1)[0] + "\n}\n"
    for path in ("auto-local-redirect-intent.json", "auto-redirect-intent.json"):
        need(not os.path.lexists("/var/lib/aegis-install/client/" + path),
             "host AUTO intent present; bound render would read host state")
    own = pathlib.Path("/proc/self/cgroup").read_text().strip()
    need(own.startswith("0::/") and own != "0::/", "non-root cgroup v2 caller required")
    client = own[4:]
    need(os.path.isdir("/sys/fs/cgroup/" + client) and os.path.isdir("/sys/fs/cgroup/init.scope"),
         "existing cgroups required")
    env = ENV | {"schema": "aegis_device_guard_v2", "TABLE": TABLE,
                 "capture_profile": "full-wide-tun", "capture_interface": "aegis-tun0",
                 "capture_ifindex": "7", "uplink": "eth0", "management_ports": "22",
                 "dhcp4": "1", "dhcp6": "1", "manager_ifindex": "2",
                 "manager_dhcp4_server": "192.0.2.1", "manager_dhcp6_server": "fe80::1",
                 "client_path": client, "client_unit": "aegis-client.service",
                 "client_inode": "111", "client_invocation": "a" * 32,
                 "manager_inode": "222", "manager_invocation": "b" * 32,
                 "boot_id": "11111111-2222-3333-4444-555555555555", "state_digest": "c" * 64,
                 "STATE": str(fixture / "state/device-guard.conf"), "lan_access": "",
                 "AEGIS_GUARD_DIR": str(guard.parent)}
    if lan:
        env |= {"lan_access": "allow",
                 "lan_prefixes": "192.168.5.0/24,fd12:3456:789a::/64"}
    if scoped:
        # Inert authority input only: actual cgroups, emitted rules, nft apply,
        # JSON/text readback and the complete comparator remain real. This is
        # not a claim that a scoped listener/receipt has been installed.
        intent = fixture / "scoped-intent.json"
        put(intent, b"{}\n")
        old = "/var/lib/aegis-install/client/auto-redirect-intent.json"
        need(render.count(old) == 2, "scoped intent condition changed")
        render = render.replace(old, str(intent))
        marker += ('scoped_reply_fields() { printf "%s\\t%s\\t%s\\t%s\\t%s\\n" '
                   'eth0 192.0.2.5 15080 0x12345678 aegis-auto-scoped-reply-'
                   + "c" * 64 + '; }\n')
    result = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-c",
                             "set -eu\n" + marker + render + 'render "$client_path" init.scope\n'],
                            env=env, capture_output=True, timeout=30)
    need(result.returncode == 0, "bound render failed: " + result.stderr.decode()[:300])
    text = result.stdout
    needles = (b"socket cgroupv2 level", b"meta mark set 0xa361c001", b"meta mark set 0xa361c002",
               b'comment "aegis-v2-', b'comment "aegis-post-', b"meta oif 7", b"udp dport 67")
    if lan:
        needles += (b'postroute oifname "eth0" udp dport { 53, 853 } counter drop',
                    b'postroute oifname "eth0" tcp dport { 53, 853 } counter drop',
                    b"ip6 daddr fd12:3456:789a::/64 counter accept")
    for needle in needles:
        need(needle in text, "bound render lacks " + needle.decode())
    if scoped:
        need(b"ct reply saddr 192.0.2.5" in text and b"@th,0,8" in text,
             "scoped reply twins missing")
    name = "bound-scoped" if scoped else "bound-lan" if lan else "bound"
    put(out / (name + "-batch.nft"), text)
    put(fixture / (name + ".nft"), text)
    return fixture / (name + ".nft"), {"client_cgroup": client, "manager_cgroup": "init.scope",
                                       "bound_batch_sha256": sha(text)}


def production_block(guard):
    source = guard.read_text(encoding="utf-8")
    need(source.count(BEGIN) == 1 and source.count(END) == 1, "guard function boundary changed")
    block = source[source.index(BEGIN):source.index(END)]
    need(block.count("apply_rules() {") == 1 and
         block.count("guard_table_shape_present() {") == 1, "guard function roster changed")
    return block


WRAPPER = r'''#!/bin/bash
# Fixture nft: real nft plus one scripted foreign actor, by $MODE.
set -u
log="$FIXTURE/wrapper.log"
printf '%s\n' "$*" >> "$log"
foreign() {
  local h
  h="$(/usr/sbin/nft -a list chain inet aegis_device_guard output | awk '/oifname "lo" counter/ {print $NF; exit}')"
  [[ "$h" =~ ^[0-9]+$ ]] || exit 81
  /usr/sbin/nft replace rule inet aegis_device_guard output handle "$h" counter accept || exit 82
  printf 'foreign substitution handle %s\n' "$h" >> "$log"
}
once() { [[ ! -e "$FIXTURE/once-$MODE-$PHASE" ]] && : > "$FIXTURE/once-$MODE-$PHASE"; }
if [[ $# -eq 2 && "$1" == --file ]]; then
  case "$MODE" in
    commit-once) /usr/sbin/nft "$@" || exit; once && foreign; exit 0;;
    commit-always) /usr/sbin/nft "$@" || exit; foreign; exit 0;;
    no-commit) exit 0;;
    fail-after-commit) /usr/sbin/nft "$@"; exit 57;;
  esac
elif [[ "$*" == "--json list table inet aegis_device_guard" ]]; then
  case "$MODE" in
    readback-once) if once; then foreign; fi;;
    readback-always) foreign;;
  esac
fi
exec /usr/sbin/nft "$@"
'''

DRIVER = r'''#!/bin/bash
set -uo pipefail
TABLE=aegis_device_guard
STATE="$FIXTURE/state/device-guard.conf"
fail() { printf 'fixture refusal: %s\n' "$*" >&2; exit 1; }
source "$FIXTURE/production-block.sh"
rules="$(cat "$BATCH")"
rc=0
guard_apply_verified "$rules" "$rules" 0 || rc=$?
printf 'guard_apply_verified rc=%s\n' "$rc"
exit "$rc"
'''


def listing(out, label):
    raw = subprocess.run([NFT, "--json", "list", "table", "inet", TABLE], capture_output=True,
                         timeout=10, env=ENV, check=True).stdout
    put(out / (label + ".listing.json"), raw)
    text = subprocess.run([NFT, "--handle", "list", "table", "inet", TABLE], capture_output=True,
                          timeout=10, env=ENV, check=True).stdout
    put(out / (label + ".listing.txt"), text)
    rows = json.loads(raw)["nftables"]
    rules = [row["rule"] for row in rows if "rule" in row]
    unconditional = [r["handle"] for r in rules
                     if [next(iter(e)) for e in r["expr"]] == ["counter", "accept"]]
    return {"rules": len(rules), "unconditional_accept_handles": unconditional,
            "listing_sha256": sha(raw)}


def child(args):
    out = pathlib.Path(args.output)
    host_net = args.host_net
    own_net = os.readlink("/proc/self/ns/net")
    need(own_net != host_net, "fresh network namespace required")
    receipts = {"host_netns": host_net, "netns": own_net}
    need(subprocess.run([NFT, "list", "ruleset"], capture_output=True, env=ENV,
                        timeout=10).stdout.strip() == b"", "namespace ruleset not empty")
    guard = pathlib.Path(args.guard)
    batch = pathlib.Path(args.batch)
    fixture = out / "fixture"
    fixture.mkdir(mode=0o700)
    (fixture / "state").mkdir(mode=0o700)
    (fixture / "bin").mkdir(mode=0o700)
    put(fixture / "production-block.sh", production_block(guard).encode())
    put(fixture / "driver.sh", DRIVER.encode(), 0o700)
    put(fixture / "bin/nft", WRAPPER.encode(), 0o700)
    batch_text = batch.read_bytes()
    expected_rules = sum(1 for line in batch_text.decode().splitlines()
                         if line.startswith("add rule inet "))
    receipts.update({
        "nft_version": subprocess.run([NFT, "--version"], capture_output=True,
                                      env=ENV).stdout.decode().strip(),
        "nft_sha256": sha(pathlib.Path(NFT).read_bytes()),
        "guard_sha256": sha(guard.read_bytes()),
        "batch_sha256": sha(batch_text), "expected_rules": expected_rules,
        "kernel": platform.release(), "phases": []})
    try:
        receipts["packages"] = subprocess.run(
            ["dpkg-query", "-W", "nftables", "libnftables1", "libgmp10", "libnftnl11"],
            capture_output=True, env=ENV, timeout=10).stdout.decode()
    except OSError:
        receipts["packages"] = None
    failures = []

    def phase(label, mode, want_rc, *, want_unconditional=False, reset=False,
              want_intact=False, batch_path=None, rules=None):
        if reset:
            subprocess.run([NFT, "delete", "table", "inet", TABLE], env=ENV,
                           capture_output=True, timeout=10)
        want_rules = expected_rules if rules is None else rules
        env = ENV | {"FIXTURE": str(fixture), "BATCH": str(batch_path or batch), "MODE": mode,
                     "PHASE": label}
        if mode != "real":
            env["PATH"] = str(fixture / "bin") + ":" + ENV["PATH"]
        row = run(["/bin/bash", str(fixture / "driver.sh")], env=env, label=label, out=out)
        row["mode"] = mode
        row["want_rc"] = want_rc
        try:
            row["after"] = listing(out, label)
        except subprocess.CalledProcessError as error:
            row["after"] = {"listing_rc": error.returncode}
        ok = row["rc"] == want_rc
        if want_rc == 0 or want_intact:
            ok = ok and row["after"].get("rules") == want_rules and \
                not row["after"].get("unconditional_accept_handles")
        if want_unconditional:
            ok = ok and bool(row["after"].get("unconditional_accept_handles"))
        row["pass"] = ok
        receipts["phases"].append(row)
        if not ok:
            failures.append(label)

    # Fresh table, then the N1 failure point: re-apply over the existing table.
    phase("p1-fresh", "real", 0)
    phase("p2-reapply", "real", 0)
    phase("p3-reapply-again", "real", 0)
    # The table is already exactly this batch: only the generation can refuse
    # an nft exit 0 that committed nothing (no reset, readback stays correct).
    phase("p4-exit0-without-commit-over-correct-table", "no-commit", 2, want_intact=True)
    # One foreign commit after ours: the next attempt re-applies the batch
    # and authenticates only the clean result.
    phase("p5-foreign-after-commit-once", "commit-once", 0)
    phase("p6-foreign-between-readbacks-once", "readback-once", 0)
    # Persistent interference and failure after commit stay refused.
    phase("p7-foreign-after-every-commit", "commit-always", 2, want_unconditional=True)
    phase("p8-foreign-before-every-readback", "readback-always", 2, want_unconditional=True)
    phase("p9-failure-after-commit", "fail-after-commit", 2, reset=True)
    phase("p10-fresh-after-refusals", "real", 0, reset=True)
    # Bound grant batch from the production render() with real cgroups.
    bound, bound_receipt = render_bound_batch(guard, fixture, out)
    receipts["bound"] = bound_receipt
    bound_rules = sum(1 for line in bound.read_text().splitlines()
                      if line.startswith("add rule inet "))
    receipts["bound"]["expected_rules"] = bound_rules
    phase("q1-bound-fresh", "real", 0, reset=True, batch_path=bound, rules=bound_rules)
    phase("q2-bound-reapply", "real", 0, batch_path=bound, rules=bound_rules)
    phase("q3-bound-exit0-without-commit", "no-commit", 2, want_intact=True,
          batch_path=bound, rules=bound_rules)
    phase("q4-bound-foreign-after-commit-once", "commit-once", 0, batch_path=bound,
          rules=bound_rules)
    # The same bound render with lan_access=allow: LAN accepts and the
    # DNS/853 drops ahead of them (sets in both hooks) on the real nft.
    bound_lan, bound_lan_receipt = render_bound_batch(guard, fixture, out, lan=True)
    receipts["bound_lan"] = bound_lan_receipt
    bound_lan_rules = sum(1 for line in bound_lan.read_text().splitlines()
                          if line.startswith("add rule inet "))
    receipts["bound_lan"]["expected_rules"] = bound_lan_rules
    phase("q5-bound-lan-fresh", "real", 0, reset=True, batch_path=bound_lan,
          rules=bound_lan_rules)
    phase("q6-bound-lan-reapply", "real", 0, batch_path=bound_lan, rules=bound_lan_rules)
    scoped, scoped_receipt = render_bound_batch(guard, fixture, out, scoped=True)
    receipts["bound_scoped"] = scoped_receipt
    scoped_rules = sum(line.startswith("add rule inet ") for line in scoped.read_text().splitlines())
    phase("q7-bound-scoped-fresh", "real", 0, reset=True, batch_path=scoped, rules=scoped_rules)
    phase("q8-bound-scoped-reapply", "real", 0, batch_path=scoped, rules=scoped_rules)
    # Return the namespace to the N1 batch for the root-cause control below.
    phase("p11-n1-after-bound", "real", 0)
    # Root-cause control (informational): raw echo of the same batch.
    control = run([NFT, "--json", "--echo", "--file", str(batch)], label="c1-raw-json-echo-reapply",
                  out=out)
    receipts["control_raw_json_echo_reapply"] = control
    receipts["wrapper_log_sha256"] = sha((fixture / "wrapper.log").read_bytes()) \
        if (fixture / "wrapper.log").exists() else None
    receipts["failures"] = failures
    receipts["result"] = "PASS" if not failures else "FAIL"
    put(out / "receipt.json", receipts)
    print(json.dumps({"result": receipts["result"], "failures": failures,
                      "phases": [(r["label"], r["rc"], r["want_rc"], r["pass"])
                                 for r in receipts["phases"]],
                      "control_raw_json_echo_reapply_rc": control["rc"]}, indent=1))
    return 0 if not failures else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--guard", default=str(DEFAULT_GUARD))
    parser.add_argument("--batch", default=str(DEFAULT_BATCH))
    parser.add_argument("--output", required=True, help="new evidence directory")
    parser.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--host-net", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child:
        return child(args)
    if platform.system() != "Linux" or os.geteuid() != 0:
        print("NOT RUN: root on Linux with nft and unshare is required", file=sys.stderr)
        return 77
    need(shutil.which("unshare") and os.path.exists(NFT), "unshare and /usr/sbin/nft required")
    out = pathlib.Path(args.output)
    out.mkdir(mode=0o700)
    host_net = os.readlink("/proc/self/ns/net")
    argv = ["unshare", "--net", "--mount", "--propagation", "private", "--",
            sys.executable, "-I", str(pathlib.Path(__file__).resolve()), "--child",
            "--guard", str(pathlib.Path(args.guard).resolve()),
            "--batch", str(pathlib.Path(args.batch).resolve()),
            "--output", str(out.resolve()), "--host-net", host_net]
    result = subprocess.run(argv, env=ENV, timeout=600)
    need(os.readlink("/proc/self/ns/net") == host_net, "host namespace changed")
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
