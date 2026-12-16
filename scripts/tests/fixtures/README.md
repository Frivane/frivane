# Public boot-assessment fixtures

[dracut-057](dracut-057/README.md) contains unmodified public AlmaLinux/dracut shell and rule files. The existing provenance README distinguishes the network-manager package inputs from later generic-cloud hooks and retains upstream references and license notices.

These files are inert parser inputs. Contracts compare or inspect their bytes; they must not execute, source, install or adapt these hooks on the host. The nested `03modsign`, `90crypt`, `90dm`, `95lunmask` and `95virtfs` directories are upstream data, not Aegis feature implementations. Their upstream content and licensing should remain intact rather than acquiring generated per-file documentation.

Boot assessment also checks host-specific integrity and bounded activation inputs. Recognizing these fixtures does not claim encrypted-root support or successful boot on another distribution. Begin with the parent [contract-support guide](../README.md) and the relevant dracut/device boot contract in `scripts/`; record a new package provenance and reviewed digest before accepting different input bytes.

## Local sink route JSON

`auto_sink_route_ipv4.json` and `auto_sink_route_ipv6.json` retain actual
`ip -j -4 route get 10.231.82.2` and
`ip -j -6 route get fd77:ae91:1::2` output captured on 18 October 2026 in the
existing offline Linux guard image, with an isolated container network.
Only those two fixture addresses were assigned to its loopback interface.
They demonstrate iproute2's `type: local`, `dst` and `dev: lo` representation;
there is no `local` object key. These are parser fixtures, not native AUTO
acceptance or an installed host routing claim.

## B+ shutdown classification readbacks (r20)

`auto_shutdown_nft_readbacks.json.gz` holds verbatim `nft --json list ruleset`
output for nft 1.0.9 (Ubuntu 24.04 image) and nft 1.0.6 (Debian 12 image).
Each guard batch was printed by the committed `render()` of
`scripts/aegis-device-egress-guard.sh` through `auto_guard_render_harness.py`
(its SHA-256 is recorded as `render_function_sha256` and checked by the test),
applied in a private network namespace of a disposable `--network none`
container, and read back. `pruned_*` readbacks were taken after the bound
cgroup was removed, so nft prints its id. `loose` readbacks add one foreign
change to the manager-only deny. Binding-marker comments use fixed inode
values so that variants compare; the real cgroup ids are in `cgroup_ids`.

`auto_shutdown_nft_readbacks_r26.json.gz` refreshes those same 14 variants and
12 negative controls on both real nft versions after the numeric TUN and DHCP
destination corrections. `scripts/qa/capture_shutdown_nft_readbacks.py` is the
reproducible collector; source and raw-receipt hashes are embedded in each
document. It renders a numeric capture predicate for comparison, without
claiming installed TUN ownership or packet acceptance. The earlier fixture is
retained for the historical source generation.

Refreshed on 7 Nov 2026 (source `26a71d2d`) after `71dabc24` made the guard
resolve its library directory once (`${AEGIS_GUARD_DIR}/lib`), which changed
the `render()` hash but no rendered batch: both nft versions were collected
again with the same collector on the same kernel (6.8.0-117-generic), in
images with `netbase` installed as before (without `/etc/protocols` nft 1.0.6
prints `l4proto` as numbers; that first attempt was discarded). Every
readback equals the previous one except the per-run cgroup ids.

Refreshed on 9 Nov 2026 (source `05ed942f`) after the task 89 LAN access
change to `render()` (hash `3814c508…`). The collector has no
`lan_access=allow` variant, and every readback again equals the previous one
except the per-run cgroup ids. No container image was used. Each version was
collected as root in a disposable KVM guest on linux-builder: a qcow2 overlay with
QEMU user-net `restrict=on`, so the guest had no egress. The collector ran
inside `unshare --net --cgroup --mount`, with a fresh cgroup2 mount over a
tmpfs on `/sys/fs/cgroup`. Its container check was satisfied by an empty
`/.dockerenv` created only inside that disposable guest.

- nft 1.0.9 ran on the Ubuntu 24.04.5 cloud image
  `noble-release-20260926-amd64.img` (sha256
  `6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2`),
  kernel 6.8.0-142-generic, with nftables 1.0.9-1ubuntu0.1 and netbase 6.4.
- nft 1.0.6 ran on Debian 12.15 `debian-12-genericcloud-amd64.qcow2` from
  `https://cloud.debian.org/images/cloud/bookworm/latest/`, kernel
  6.1.0-54-cloud-amd64, netbase 6.4. The image is 349831168 bytes and was
  verified against `SHA512SUMS` with sha512
  `0464b5d4ae3aa4f658468d88da83af7857b71548b30d46dcb6282770955a747fb95a983476db90d25afd0653af607224c7ebd05122ab71faa106fd712aaad652`.
  The image has no nftables. The three packages below came from
  `https://deb.debian.org/debian` bookworm; bookworm-updates and
  bookworm-security had no newer version. Each was verified as InRelease
  (gpgv with the guest's debian-archive-keyring 2023.3+deb12u2) →
  `main/binary-amd64/Packages.xz` → `.deb` sha256, then installed with dpkg in
  the offline guest:
  - `nftables_1.0.6-2+deb12u2_amd64.deb`
    `966ff20ce58c17163a771c02ddbca264291408f94c512bd85dd18da0ebdbe88c`;
  - `libnftables1_1.0.6-2+deb12u2_amd64.deb`
    `3a8223f9bfba99d97bf25296ac83de307ab036e1df63e5965f88809266851947`;
  - `libjansson4_2.14-2_amd64.deb`
    `3fc9742f9f1a37bcb9931df6074b4d1483419ef832ad5349f47323e75fc27864`.

  The InRelease sha256 values were: bookworm
  `77737fa4b34f2693e982cc9ee35736816c35a7778fc2d326cc1bbf5b301fe1aa`,
  bookworm-updates
  `a0db157b99326acca0fde39557f6b4f139ac79b27a413913459f0f381a13e633`, and
  bookworm-security
  `126180baf77c4be3b982c9e86f0b52597e8bf1e04e997e7ace8dfd78d83f6104`.

The first run in each fresh guest is kept as a cold warm-up receipt. During
that run, kernel module autoload made nfnetlink replay batches, which used up
table handles: `fwt-deny-mgr` got handle 6 and loose `foreign-nat-output` got
handle 3. The fixture holds the second (warm) run, which matches the earlier
captures taken on a host kernel whose modules were already loaded. Its 1.0.6
readbacks match the 6.8-kernel ones even though this kernel is 6.1. The raw
receipt sha256 values are below; the warm ones are also embedded in the gzip:

- 1.0.9 warm `6337244823467a5661a1308e47e1afe8a9e7daa67bf9c124da06707d009e494e`;
- 1.0.9 cold `b5c1db5fa2ffc4aba839cf9d49421adbf356b2499ebb0f4e7cf41781ab9470fe`;
- 1.0.6 warm `822d4a3427efce5e25e7ddf8fbc42f9f0b904686ce07bd32bdbaa6aecbc9a7b5`;
- 1.0.6 cold `f808a5d2e2a2961b9959aa6c5a6132d344ed5d2908f54cb44353634fa3cd4208`.

Refreshed on 15 Nov 2026 (source `25e0b5ad`) after CHG-2026-11-15-05 added the
LAN DNS/853 drops to `render()` (hash `558a6b07…`). The collector has no
`lan_access=allow` variant. Every warm readback again equals the previous one
except the per-run cgroup ids; only `render_function_sha256` changes.

This time no host sudo was used. Each version ran as root in a disposable
QEMU TCG guest on linux-builder, started as a user unit with user-net `restrict=on`
(no egress); its overlay disk was deleted afterwards. As before, the
collector ran inside `unshare --net --cgroup --mount` with a fresh cgroup2
mount over a tmpfs, and `/.dockerenv` was created only inside the guest.

- nft 1.0.9: the same Noble image (sha256 `6a81c375…`) and kernel
  6.8.0-142-generic, with nftables 1.0.9-1ubuntu0.1 preinstalled in the image
  and netbase 6.4. Both runs came after other nft work in the same boot, so
  both are warm and equal.
- nft 1.0.6: the same Debian 12.15 genericcloud base (sha512 as above) and
  kernel 6.1.0-54-cloud-amd64, with the same three bookworm packages (sha256
  as above, re-verified) installed with dpkg in the offline guest. The cold
  first run again differs only in the `fwt-deny-mgr` and
  `foreign-nat-output` table handles.

The fixture holds the second run of each version. Raw sha256:

- 1.0.9 run2 `3687500b9f1f521ef927b66ac5ad8876680477dc7dc8ab9c07857b50b1402c15`;
- 1.0.9 run1 `f41f61ae5401ad942c97190c4cff2ad47c65539e3edb7fd6f70adb282afb5b4d`;
- 1.0.6 run2 `86c72eba87545a4f4f4bdf291113ae26233c7882b481efcef6f46542022e720f`;
- 1.0.6 run1 (cold) `0c2b6bbab550f9cc3ebd498584284f6065891ab70a615fb36e10b011625b6bc5`.

Refreshed on 15 Dec 2026 (source `2f516e29`) after the neighbour discovery
split in `render()` (hash `7399bf84…`): router solicitation keeps the
link-local/multicast destination set, while neighbour solicitation and
advertisement now have their own rule without a destination match (output and
postroute). Every readback equals the previous one except the per-run cgroup
ids, the rule handles after the added rule, and that one rule now read back
as two. Collector unchanged; only the `scripts/` tree of `2f516e29` was
used. A first capture of `51c5ae95` (render `a6218c8c…`, same readbacks) was
superseded the same day when the rule comment moved onto the rule line; its
receipts are kept.

- nft 1.0.9: the arm64 Ubuntu 24.04.5 test VM on mac-builder, kernel
  6.8.0-151-generic, nftables 1.0.9-1ubuntu0.2 and netbase 6.4 as installed in
  the VM. No container: the collector ran as root inside
  `unshare --net --cgroup --mount` with a fresh cgroup2 mount, chrooted into a
  tmpfs-backed overlay of `/`, so `/.dockerenv` existed only in that private
  view and nothing persistent was written to the VM.
- nft 1.0.6: a disposable privileged `--cgroupns=private` `debian:12` (12.15)
  container (arm64, kernel 6.8.0-117-generic), with nftables and
  libnftables1 1.0.6-2+deb12u2, libjansson4 2.14-2 and netbase 6.4 installed
  from the Debian archive inside the container only. Its network was
  disconnected before the capture (only `lo`); it was removed afterwards.

Both 1.0.9 runs are equal except the per-run cgroup ids. The first 1.0.6 run
in the fresh container is cold and again differs only in the `fwt-deny-mgr`
handles. The fixture holds the second run of each version. Raw sha256:

- 1.0.9 run2 `9c768e7f97a0e21cd53deea51bae1fdf5b7b33217d41bcdd7158da527ff443ab`;
- 1.0.9 run1 `a761ca95c86a797b1be30d0866895b40f757b50c6a7993739226f73bc00bbb9a`;
- 1.0.6 run2 `9bb822502c08950cfb60d9f447f8818e7146ac131513d551a685f738340133e0`;
- 1.0.6 run1 (cold) `dfe78914df186b00c176bd3d68461fbe82980039f2ae402fc9e5881419479954`.

The gzip is `d2c0826c6fa11e0daacb33dde24b3935d0f8c6c31ea39667da937a2e30ac6636`.
The public-export reviewed exception still names the 15 Nov digest; it was
already stale and marked not to be renewed automatically (owner review), and
this file stays excluded from the public tree.

`auto_shutdown_pid1_readbacks.json.gz` holds `classifications`: every distinct
`systemctl` readback sequence (argv and stdout) that the B+ monitor read in the
r20 systemd 252/255 container rows, with the verdict derived from the strings
alone; and `unfiltered`: every distinct unfiltered `systemctl list-jobs`
listing with its `SystemState` from the earlier shutdown-redesign probes.

Both files are gzip (mtime 0) of compact JSON; the source custody paths and
hashes are in the archived change and incident log under the r20 B+ entry
(`docs/operations/evidence-archive.md`). They are parser fixtures, not installed or native acceptance.

## Rollback timer/service static-unit readbacks (r20, L-F1)

`rotation_static_pid1_readbacks.json` holds the verbatim `systemctl show`
stdout for the guardian's per-type property sets of
`aegis-auto-trace-rollback.timer` and `.service`, plus the `systemctl
list-jobs` stdout, in nine lifecycle states (never started, timer waiting,
service activating, elapsed, both stopped after firing, timer stopped before
elapse, `--no-block` start, unit files removed, not found after reload). They
were captured on real PID1 (systemd 255 Ubuntu 24.04, 252 Debian 12, 252
AlmaLinux 9) in disposable `--network none` containers by the r20 review of
`1db19afb`; each platform entry records its custody source path and SHA-256.
An inactive timer prints `NextElapseUSecMonotonic=infinity`, and after PID1
garbage-collects the inactive static timer the service prints an empty
`TriggeredBy`. These are parser fixtures, not installed acceptance.

## Explicit device role capture (b, 7 November 2026)

`device-legacy-capture-nft-1.0.9.json` retains `nft -j list ruleset`,
`iptables-save` and `ip6tables-save` from a throwaway Ubuntu 24.04 amd64 guest
(iptables 1.8.10 nf_tables, nft 1.0.9) after `setup-wide-linux-redirect.sh
apply` in the explicit device role (`present`) and after its `teardown`
(`residue`). The owned guard table is omitted; counters are as observed. They
are parser inputs for the exact device capture verifier, not a traffic claim.

The device capture now carries two mDNS returns (`224.0.0.251` and `ff02::fb`,
UDP 5353). On 17 November 2026 `present` of both fixtures was re-recorded with
`scripts/qa/record-device-capture-fixture.sh` (its output is committed byte for
byte; `residue` of the 1.0.9 fixture is the earlier guest recording). Each run
used a disposable container on an aarch64 Colima VM (kernel 6.8), only
CAP_NET_ADMIN, its own network namespace, and `--cgroupns host
--cgroup-parent /system.slice/aegis-client.service` so the xt cgroup path
exists: `ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8`
(iptables 1.8.10-3ubuntu2, nftables 1.0.9-1ubuntu0.1) and
`debian:12@sha256:268fb24c39bca92d326dd83ea3abebe4a3f7751c804ffef23bb6d857dd343ff8`
(iptables 1.8.9-2, nftables 1.0.6-2+deb12u2). First the same recorder on the
code before the change reproduced the previous fixtures (1.0.9 identical
including object order, 1.0.6 identical up to object order, both without
handles and counters); the new recordings differ from those only by the two
RETURN rules. The rule shape depends on the iptables/nftables versions; an
installed x86_64 system is still a stand check. `device-capture-mdns-rules-nft.json`
holds the two rule shapes from the first container runs.

## N1 Noble full-wide-tun guard batch (CHG-2026-11-14-42)

`device_guard_n1_noble_full_wide_tun.nft` (SHA-256 `b37f8ee8…c739d8a`) is
the exact `--file` operand the 9f13efb2 guard passed to nft during the fresh
N1 install of DEB r1436 on stock Ubuntu 24.04.5 (nft 1.0.9-1build1, libgmp
6.3.0), copied by the lifecycle lab's transparent nft wrapper. Lab addresses
and the `wan0` uplink are fixture values. It carries the anonymous interval set
`ip6 daddr { fe80::/10, ff02::/16 }` whose `--echo` re-apply segfaults that nft.
`scripts/test-device-egress-guard-reapply-native.py` applies it twice through
the production transaction in a fresh network namespace; it is not a packet or
installed-client claim.
