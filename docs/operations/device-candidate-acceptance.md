# Signed device candidate acceptance

## B-11 24-hour endurance source preparation (29 October 2026)

Parent review compatibility repair `699d4cba244ece63c9a62f897b2abcd611ef478a` distinguishes the V2 DHCP numeric uplink pin from a capture grant after Stop; unknown numeric grants and every TUN/name grant still refuse cleanup. The source-bound Linux module passed 8/8 (macOS 7 PASS, one Linux-only skip); the red assertion and failed unshared Docker bind mount remain in `/private/tmp/aegis-b11-dhcp-bd07-r1/` and `/private/tmp/aegis-b11-dhcp-699d-r1/`. Zero installed endurance hours ran; exact signed r21 A01–A12, full independent evidence review and completed CI remain open.

This is a prepared procedure, not an executed 24-hour result. Do not start it
until the exact r21 signed packages pass installed B-03-A01–A12 and the
candidate's source, artifact, operator artifact, release manifest, installed
executable, configuration, platform and features are independently pinned.
Keep earlier failed attempts under unique paths. A short local contract is
source validation only.

The operator prepares a private `0600` JSON identity file with exactly these
fields. The SHA-256 values come from independently verified signed artifacts
and the installed executable/configuration, not from this harness:

```json
{
  "schema": "aegis_b11_candidate_identity_v1",
  "source_commit": "FULL_40_HEX_COMMIT",
  "release_manifest_sha256": "INDEPENDENT_64_HEX",
  "client_artifact_sha256": "INDEPENDENT_64_HEX",
  "operator_artifact_sha256": "INDEPENDENT_64_HEX",
  "installed_executable_sha256": "INSTALLED_64_HEX",
  "installed_config_sha256": "INSTALLED_64_HEX",
  "platform": "linux-x86_64",
  "features": ["full-wide-tun"],
  "target_networks": ["198.18.0.0/15"],
  "observer_capture_filter": "net 198.18.0.0/15"
}
```

The launch tool also requires a current package admission. It reads the
package bytes itself. Ubuntu `aegis-client` is admitted only for Debian
revision 16200–16299. Debian 13 `aegis-client` is admitted only for revision
16300–16399. An AlmaLinux 9.8 `aegis-client` RPM is admitted for release
`1.el9` or `1.el9` plus a numeric dist suffix; that spec has no revision
band, so an older internally consistent AlmaLinux 9.8 RPM is not separated
by number. The macOS app is admitted only when `CFBundleVersion` is the
string `64`. Installed executable bytes must equal the package payload, and
on Linux the identity's client artifact hash must equal the package file.
A current label on previous bytes is refused. The RPM reader takes the
package name, version, release, and architecture from the RPM header and
the payload hash from `usr/local/bin/aegis-client` inside the cpio archive
(gzip, xz, zstd, or uncompressed, size-capped). The release is compared as
a whole string: `1.el9` does not match `1.el9_8`. `--payload-file` is not
proof and is refused. Linux id and version come from `/etc/os-release`; an
argument that disagrees is refused.

`scripts/qa/b11_endurance_ctl.py` writes the start and stop receipts. Without
`--commit` it does not start or stop a run. The Linux day uses profile
`full-wide-tun` or `wide-redirect-safe`, duration 86400, and at least 30 GiB
free on the evidence volume. The disk floor is always checked;
`--require-disk` does not turn it off. No guest RAM floor is stated. With
`--commit`, the observer starts and then the soak replaces this process.
The observer still has to run in another network namespace and cgroup, and
the acceptance tool still requires its coverage. The macOS window is profile
`endurance`: 7200 seconds, a 60-second period, 121 cycles, a 99 percent
threshold, at least 31 GiB free on the output volume, and an RSS-growth limit
of 64 MiB. It is launched only from the admitted app directory (`APP`). The
window scenario rechecks the bundle version, the host hash, and the directory
hash immediately before that launch. Symbolic links and extra executable
files are refused. The directory hash covers every regular file. A zip's
package hash is the whole archive; its payload hash is still the host
binary. The macOS version comes from `sw_vers`. The stop receipt lists the
disconnect steps and does not signal a process. A receipt is not owner
acceptance and does not close B-11. The day and the window are not run by
preparing this procedure.

Use approved controlled endpoints and a private evidence directory with at
least 30 GiB free remaining. Provision an observer in a separately routed
network namespace **and** separate cgroup before the soak; it must see the
declared target traffic and retain packet-header JSONL. This same-host
namespace observer is independent of the worker process and its namespace,
but shares the host kernel and clock. A separate physical host and full PCAP
would be stronger and remain a distinct independent-review decision. The
observer refuses a shared namespace/cgroup, a missing explicit interface or
BPF filter, early tcpdump exit, worker PID birth change or a raw-file cap.
No payload, key or invitation is an input to its report.

After the observer is demonstrably running, run
`scripts/soak-linux-operator-modes.sh --duration 86400` with an explicit
`--live-profile full-wide-tun` or `wide-redirect-safe`, `--watch-pid`,
`--watch-unit`, `--identity-file`, `--package-admission`, `--installed-config`,
`--raw-samples` and a fresh `--out`. The FullTun live gate requires exactly one `aegis-tun0`
interface and at least one route to it; a Redirect live gate requires none.
The old `route_residual_*` report fields remain for short-contract readers,
but their live FullTun counts are expected and do not mean post-Stop residue.
The run uses a monotonic deadline and records each request's raw timestamp,
HTTP status and latency. The observer must begin before and end after the
complete soak window. Do not stop the client until both have ended. Then
record the authorized StopUnit completion and run the read-only
`scripts/qa/b11_post_stop_check.py` against that exact AUTO unit with a fresh
report path; it checks PID1 inactive, no TUN link/route, no numeric/name capture grant
and no capture/main binding receipts. Live and post-Stop observations are
separate gates.

Run `scripts/qa/b11_endurance_accept.py` with the identity, soak report/raw,
observer report/raw and post-Stop report, each at a unique path. Its mechanical
gate requires at least 86,400,000,000,000 monotonic nanoseconds of soak and
observer coverage of the whole interval; at most 30 seconds between request
samples, at most the configured observer interval plus five seconds between
heartbeats, and no five-minute gap in captured packet headers. It requires
at least 95% HTTP success, a successful final request, no worker death or
systemd restart, exact installed executable/configuration hashes, matching
identity hash in every report, valid mode-aware live observations and clean
post-Stop state. A failed or truncated raw file, changed namespace/cgroup,
early observer exit, missing route readback or wrong signed identity refuses.
The validator writes `mechanical_checks_passed`, never owner acceptance.
Independent evidence review, the signed installed release identity, full
B-03-A01–A12 and all other B-11 criteria remain mandatory.

This harness is an executable acceptance tool for an **empty disposable Linux VM**.
It is not part of the installed client, and a passing local controller contract is
not a native lifecycle result. The guest runs the signed client installer at its
real default paths and a signed operator server in a separate network namespace.
All device/issuer keys and invitations are synthetic and created inside the VM.
The device key is generated once at `/var/lib/aegis-identity/client/device.key`;
it is never placed in an access bundle or configuration snapshot.

A separate 13 October local operator-mode soak-harness contract passed after
authorized loopback access on source commit `4280aa751` (the first sandbox
attempt failed `EPERM`). The r2 receipt (`evidence-archive/testing/2026-10-13/B11-local-soak-selftest-r2/receipt.md`)
retains raw output and source hashes. It revalidated an older live artifact;
the signed candidate and full 24-hour installed acceptance below remain open.

A later B-11 soak-label repair (`evidence-archive/testing/2026-10-13/B11-soak-label-injection-r1/receipt.md`)
closed a report-construction injection: the prior unquoted Python heredoc
executed a synthetic operator label, while the corrected source passes labels
as quoted arguments to a quoted heredoc. Both malicious-shape labels stayed
literal in the report and created no markers. The canonical loopback contract
passed with exit 0; failed sandbox and wrapper attempts are retained. This
does not change the installed candidate or 24-hour acceptance gate.

The later R4 soak-gate receipt (`evidence-archive/testing/2026-10-13/B11-soak-gate-r4/receipt-r4.md`)
and independent review (`evidence-archive/testing/2026-10-13/B11-soak-gate-r4/independent-review-r4.md`)
bind a source-only fail-closed repair. An `ip` command that is missing or fails
can no longer become zero residual routes/interfaces, and a reused output path
is refused before requests; final JSON creation is exclusive. The inert focused
contract passed, as did the existing authorized loopback contract with an
explicit inert `ip` fixture. R1's false PASS, R2's stale-report finding and
R3's held test-fixture mistake remain in the same evidence directory. A bounded
Ubuntu CI step is present in source; exact successor-commit CI is pending. This
does not bind the report to a signed installed binary, release manifest,
independent capture or uninterrupted 24-hour interval. B-11 remains NO-GO.

On 2 November, an inert source regression at `4d76f48f` showed that an
explicit `--watch-unit` with a failed `systemctl show` was silently counted as
zero restarts. Source `68379615` now refuses a missing, failed or nonnumeric
unit restart observation before sending traffic or writing a success report.
The focused mock contract passed locally on that commit (stdout SHA-256
`c4d69941e07e329c6b48b7fb335ca3f63ca2d72967d7f9b5cc97ab37bd4ca2a5`);
the historical red stderr SHA-256 is
`d08cb9adea72bd06c816728acbbf3bc7bde1080b945a751c315d2aeab2fe739e`.
The filtered source manifest SHA-256 is
`7e8a782da79f01d8621d0afab3363b3dc77681f4f6215fcb2ac528f667160fe6`.
This is a local operator-contract repair, not a live soak or installed verdict.

Exact `41b200f18a7266d03b0fe6f6742ffac6c2372363` [dependency-security job](https://github.com/example-org/aegis/actions/runs/38416003810/job/115360491213) ran the bounded B-11 step, which exited 1 after about 2.2 seconds with no stdout or stderr; the job finished **FAILURE**. That silent hosted result does not identify the cause. A local deterministic one-second boundary fixture reproduced zero requests when the deadline crossed before the original loop's first condition. The old source with the new regression failed; an independently reviewed one-iteration minimum plus the fixture passed locally and is applied in the successor working tree. The private CI receipt is `evidence-archive/testing/2026-10-13/CI-41b200f-final-r1/dependency-security-receipt.md`, SHA-256 `383b73f8e0e34fb6d7216246524a1aed458b53a19c048a8fdfd64ae367921988`. Exact CI causality, successor commit/CI, installed signed candidate, independent capture and uninterrupted 24-hour interval remain open; B-11 stays **NO-GO**. A later disposable Ubuntu 24.04 ARM64 current-uncommitted-source preflight passed the repaired inert contract once with exact five script hashes verified in the guest, then deleted the VM without product mutation. Its frozen private receipt is `evidence-archive/testing/2026-10-13/B11-url-current-ubuntu-arm64-r1/receipt.md`, SHA-256 `62b1760f2a092b98a050ccca9a1b0fc8143bf403d64f355fe50eb4a68eef414c`. This does not establish the exact hosted CI cause or a 24-hour installed run. The B-11 deadline repair is part of the same uncommitted post-41b batch as five Rust catchall fixes; no CI-equivalent aggregate run or successor hosted verdict follows from the scoped Ubuntu method.

The later read-only six-alias fleet inventory (`evidence-archive/testing/2026-10-13/fleet-ssh-readonly-r1/receipt.md`)
reached all six pinned SSH aliases. The observed Ubuntu client was historical
source `d20e6259767693b77e57478784118b5b53224e10` with an active service;
the other aliases showed historical server/client roles. A sandboxed first
SSH attempt failed locally before an authorized bounded retry succeeded. No
exact current signed candidate, independent collector or controlled endpoint
was established, and no traffic, recovery or 24-hour run was executed. This
inventory cannot serve as a passing candidate receipt.

## Trust inputs and prerequisites

The operator supplies independent SHA-256 pins for both detached-signed manifests
and the release public key, a full source commit, exact RC tag, release authority,
and minimum sequence. The public client and private operator manifests must carry
the same current freshness policy. Both archives, nested provenance, exact public
payload allowlist, checksums, and executable hashes are checked before any candidate
executes. A sibling checksum fetched with an archive is never a trust anchor.
Signature staging uses validated fixed OS scratch parents and a private `0700`
directory. An inherited `TMPDIR` cannot redirect the OpenSSL input paths.

Do not rebuild the operator server from the same source and substitute it: it must
come from the pinned signed operator archive. Do not import an existing access
bundle, production token, device private key, or CA private key. The release key
provided here is the **public** verification key.

The VM must have Python 3.9+, OpenSSL with Ed25519 support, systemd as PID 1,
`ip`, `iptables`, `ip6tables`, their `*-save` tools, `sysctl`, `pgrep`, `curl`, and
`tar` preinstalled from its trusted OS image/repositories. The harness installs no
OS packages and makes no artifact/network downloads. Missing prerequisites are a
failed preflight, never simulated success. An Ubuntu/Debian pristine cloud image
may need prerequisite preparation before it is frozen for the offline test.
AlmaLinux specifically requires version 9, glibc 2.34, active firewalld, and SELinux
Enforcing. No SELinux/firewall disabling is performed to obtain a pass.

Prepare the following JSON outside the candidate, using independently approved
values and existing local absolute paths. No signing/private key belongs here:

```json
{
  "client_bundle_schema": "aegis_client_release_bundle_manifest_v2",
  "client_manifest": "/var/lib/candidate-input/client-release.manifest.json",
  "client_manifest_sha256": "INDEPENDENT_64_HEX",
  "operator_manifest": "/var/lib/candidate-input/release.manifest.json",
  "operator_manifest_sha256": "INDEPENDENT_64_HEX",
  "bootstrap": "/var/lib/candidate-input/bootstrap-install.sh",
  "public_key": "/var/lib/candidate-input/release-public.pem",
  "public_key_sha256": "INDEPENDENT_64_HEX",
  "source": "EXACT_40_HEX_SOURCE",
  "tag": "v0.3.50-rc.N",
  "authority": "EXACT_APPROVED_AUTHORITY",
  "minimum_sequence": 123,
  "arch": "x86_64"
}
```

New candidates explicitly select `client_bundle_schema` above. Version 2 permits
exactly the historical public client payload plus
`scripts/aegis-device-egress-guard.sh`; it permits no server binary, credentials,
configuration or source files. The archive digest in the signed outer manifest
binds its inner schema and complete checksummed inventory. The verifier compares
that schema with the independent expected value before extraction, and verifies
that the operator archive contains the same guard bytes. Unknown schemas,
missing guards, or v1/v2 substitution fail closed. Historical specs that omit the
field mean v1 and retain the original 17-file public payload policy.

An adapter pinned to an older verifier revision cannot run a v2 candidate. Update
its reviewed committed harness revision and exact source hashes together; changing
only candidate pins is insufficient. Adding the guard to a bundle does not prove
full-wide activation: this existing lifecycle harness still tests the scoped
SOCKS path and does not arm the new persistent guard.

For ARM64 use `aarch64` and its independently pinned sibling manifests. Place each
`.sig` beside its manifest, and each archive under the local leaf filename named
inside that signed manifest. Inputs must have trusted ownership/ancestors, no
symlinks/hardlinks or group/world writes. Store the operator spec mode `0600`.
The placeholders above deliberately fail validation.

## Guest invocation

A disposable-VM marker must be installed by the external VM provisioner, mode
`0600`, root owned. It is bound to the **guest's** actual `/etc/machine-id`, run ID,
and candidate source. The acceptance harness never creates its own authorization:

```json
{
  "schema": "aegis_disposable_vm_v1",
  "purpose": "device_candidate_acceptance",
  "machine_id": "ACTUAL_GUEST_MACHINE_ID",
  "run_id": "device19",
  "source_sha": "EXACT_40_HEX_SOURCE"
}
```

Run on the guest, using a root-owned checkout/copy of these controller scripts.
This small adapter reads the trusted spec and passes structured argv without
shell interpolation. Set `phase` to `verify-only` first, then `pre-reboot`:

```bash
python3 - /path/to/Aegis /var/lib/candidate-input/spec.json pre-reboot debian <<'PY'
import json, subprocess, sys
from pathlib import Path
root, spec_path, phase, os_id = sys.argv[1:]
spec = json.loads(Path(spec_path).read_text())
args = ['bash', str(Path(root) / 'scripts/run-device-candidate-acceptance.sh'), phase]
for key, value in spec.items():
    args.extend(['--' + key.replace('_', '-'), str(value)])
if phase != 'verify-only':
    args.extend(['--os-id', os_id, '--run-id', 'device19',
                 '--vm-marker', '/etc/aegis-disposable-vm.json'])
subprocess.run(args, check=True)
PY
```

Use `ubuntu`, `debian`, or `almalinux` as the final adapter argument. The OS ID,
version, kernel, architecture, systemd boundary and virtualization are observed;
results cannot be relabeled for a different OS. The root install guard rejects
existing product paths, units or processes before reading their configurations.
Do not run this on any of the six working fleet VPS directly.

A successful pre-reboot run produces `PRE_REBOOT_SCOPED_PASS` at:
`/var/lib/aegis-acceptance/device19/pre-reboot-receipt.json`. It proves:

- signed prepare/resume leave the product uninstalled and retain one key inode;
- public response completes against the CA fixed before the CSR;
- installed and running `/proc/PID/exe` bytes equal the signed client hash;
- root-private final identity/config paths, authenticated SOCKS, no key copy into
  bundle/config/installer trees, and an exact random 1 MiB response obtained from
  **relay namespace loopback** (the guest host has no listener there);
- bad response rejects with PID/config/binary/key unchanged, original durable
  freshness floor retained and a pending journal present; explicit inspect and
  discard occur only after that unchanged-state check, leaving the floor unchanged;
- actual same-candidate upgrade and validated device reinstall while retaining
  the admitted key; the installed client then remains enabled for the reboot.

Reboot the **guest only** through the external VM controller/guest SSH, then run
that adapter with `post-reboot`. A changed kernel boot ID is mandatory. The lab
namespace/relay is recreated, actual running signed bytes and full traffic are
checked again, then a full client purge erases the standard identity while
preserving the separate relay, network state and release floor, and the lab
namespace is removed. The final verdict
is `SYSTEMD_VM_SOCKS_INNER_TLS_LIFECYCLE_SCOPED_PASS` only if every required check passes.
Managed helpers, units/drop-ins, env, runtime/config files are checked absent;
release floor intentionally remains, while the standard private identity must
be absent. Routes/rules/iptables/resolver/forwarding must be preserved.
The guest reports its raw architecture, OS/kernel and boot ID. Those observations
alone do not distinguish emulation from hardware virtualization. Correlate the
independent host/controller receipt by `run_id` and `source_sha`: the KVM controller
checks matching host/guest architecture, starts QEMU with explicit `accel=kvm`,
and confirms the actual QEMU executable. Neither receipt proves physical Pi hardware.

The lab explicitly refreshes registry v2 to 3600 seconds after issuance. Before
relay startup/reboot it reads status without changing the policy; if fewer than
600 seconds remain, it performs a separate administrator refresh and writes a
`registry-policy-*.json` action receipt. After a long reboot, an expired registry
therefore requires a recorded refresh before traffic is tested. Reading status
must preserve the registry bytes and generation. Certificate expiry is separate
and is never extended by this policy refresh.

Logs named `private-*`, `private-state.json`, issuer material, invitations and the
VM console remain private. Share only the `*-receipt.json` results, after review.
Failures retain their failed receipt and VM for inspection; the script never
reports best-effort cleanup as a successful product rollback.

## Optional x86_64 KVM clone controller

`scripts/run-device-candidate-vm-controller.sh` is run **on the KVM host** only after
its mutation scope is authorized. It does not SSH, upload itself, search for keys,
or select an existing VM. It accepts a pinned standalone pristine qcow2 image and
creates a private standalone baseline plus a new writable overlay under
`/var/lib/aegis-candidate-vms/RUN`. The old RC18 guest disk is not a clean baseline:
it contains an existing installation and the guest guard correctly refuses it.

```bash
scripts/run-device-candidate-vm-controller.sh prepare \
  --run-id device19 --candidate-spec /private/operator/spec.json \
  --image /private/images/pristine-with-prerequisites.qcow2 \
  --image-sha512 "$INDEPENDENT_IMAGE_SHA512" \
  --ssh-public-key /private/operator/lab-admin.pub \
  --ssh-public-key-sha256 "$INDEPENDENT_PUBLIC_KEY_SHA256" \
  --ssh-port 22219
scripts/run-device-candidate-vm-controller.sh start \
  --run-id device19 --candidate-spec /private/operator/spec.json
```

The seed contains one public SSH key, locked password login, and the guest-bound
marker. There are no host mounts, no existing guest key/seed copies, display or
monitor. QEMU uses restricted user networking and loopback SSH forwarding only;
there is no guest Internet access. Runtime is limited to two hours.
The default VM has one CPU, 1536 MiB RAM, a 2048 MiB cgroup memory limit, and a
75% CPU quota. Immediately before start, `MemAvailable` must cover the entire
memory limit plus a 512 MiB host reserve (2560 MiB total for this profile).
No memory reclaim or stopping other processes is attempted. Exact QEMU argv and
resource settings are retained in protected state; changing future defaults
does not change the identity required to stop an already created VM.
Existing production services and older VM units are never stopped. Establish the newly
created guest's host key through the private VM console/trusted provisioner;
never disable SSH host-key checking. Stage only candidate runtime artifacts and
these test controllers into the new guest using that authenticated session.

`stop`, `inspect`, and `reset` require only the run ID and protected state. They operate only on the
recorded generated unit/disk paths and reject unit-name reuse. Stopping the owned
VM requires only systemd/systemctl and its owned state: missing candidate artifacts,
spec, public keys, QEMU build tools, KVM device, or expired release policy do not
prevent stopping it. `stop` does not claim it rechecked external image hashes.
`reset` requires the VM to be fully off. It creates and validates a staged overlay
before retaining the old one. A durable journal records the old/new hashes before
switching paths; after interruption, the next `start` or `reset` completes that
intent using the validated staged bytes and preserves the previous overlay.
Creation failure leaves the previous active inode intact. Original image hashes
are compared before/after reset. For an emergency owned stop:

```bash
scripts/run-device-candidate-vm-controller.sh stop --run-id device19
```

Cleanup of the guest lab checks both stored command identities, successful unit
stops, zero MainPIDs, empty cgroups and no remaining namespace PIDs before deleting
the namespace. A stop error or surviving process cannot produce a cleanup pass.
To additionally attest an untouched older guest image, `prepare` accepts
`--preserve-disk ABS --preserve-disk-sha512 INDEPENDENT_PIN`.
This is an **entire disposable VM reset**, not a release downgrade or deletion of
antirollback metadata on an installed machine. The x86_64 controller does not claim
ARM firmware provisioning. The reusable guest harness supports an independently
prepared ARM64 systemd VM, including a separate Colima profile with no host mounts.

## Local contract and explicit exclusions

```bash
bash scripts/test-device-candidate-acceptance-contract.sh
python3 -m py_compile scripts/lib/device_candidate_{verify,acceptance,vm}.py
bash -n scripts/run-device-candidate-acceptance.sh \
  scripts/run-device-candidate-vm-controller.sh \
  scripts/test-device-candidate-acceptance-contract.sh
```

The wrapper builds the current local `aegis-server` with `--locked` for its actual
registry-v2 CLI contract. Set `AEGIS_DEVICE_SERVER` to an already built trusted
binary when coordinating builds. The contract uses real ephemeral Ed25519 signatures, exact signed fixture bytes,
real bootstrap parsing/extraction/floor commits in a private test tree, and negative
trust/path/archive tests. Its VM stop checks are inert controller tests; no QEMU,
network or systemd lifecycle is claimed by the contract. Reset fault tests exercise
real filesystem journal/rename/fsync operations, including SIGKILL of an isolated
child after retaining the old overlay; QEMU image creation/format checks are inert
fixtures there, so they do not attest actual qcow2/QEMU operation.

This slice does **not** prove cross-version migration, full-wide/TUN/UDP/IPv6,
real CDN delivery, pool-wide rotation, Pi hardware, restricted-network behavior,
or supported release downgrade. Those gates require their separate evidence.

## Post-41b TPROXY fixture rerun, 13 October

The corrected fixture restricts its config to 0600 and prints bounded held helper output on refusal. On macOS arm64 it passed apply/status/teardown with fixture firewall/IP stubs and a compatible local client SHA-256 `076efee01f2b570ac087d3be2ded89c1bf190b38bccf70f8924f6d7a2c34d39e`, exit **0**. That client reports version 0.3.50 but its Git/lock identity is unknown. The stale local client refused before apply; an earlier zsh wrapper failed before recording exit. Frozen private receipt `evidence-archive/testing/2026-10-13/B11-tproxy-full-capture-r1/receipt.md` has SHA-256 `adeb26b87d09a6137e70e1ae1f386d9b0c0708f4c4c0ea9f6f3f6f6181581c82`. This is scoped fixture evidence, not exact-commit hosted CI, installed Linux TPROXY capture or B-11 24-hour acceptance.
