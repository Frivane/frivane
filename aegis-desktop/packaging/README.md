# Desktop delivery preparation

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, snapshot 07.12.2026 15:02Z:**
New guests **4/4**: Ubuntu 24.04.5 → Ubuntu 26.04.1 → Debian 13 →
AlmaLinux 9.8 x86_64 passed the full basic cycle of the new pair
`0.3.50-16411`: standard install, comparison of the installed files,
Welcome without an invitation, negative status/resume/connect, an ordinary
reboot, standard uninstall and a separate cleanliness check. The source of
all eight Desktop packages and four fresh client packages is
`cc805ded44f2fba2da7ab8c01fa7c0c35878bf16`; later documentation commits
do not change the package bytes. The lab unsigned manifest has SHA
`74e4e5fa2c59803e2a30d076ebf149e4d540c9159f3fbeebd571fbd492c96098`;
the full list of SHAs is in `delivery-r16/SHA256SUMS` of the private bundle.

On AlmaLinux 9.8 with kernel 5.14.0-687.5.3.el9_8 and SELinux Enforcing,
`dpkg-query` was absent. The four installed helpers matched Git,
the three ELF files matched the packages; after an ordinary reboot the
available files matched again, and the boot ID changed. The client stayed
inactive/dead/disabled, with no loaded Aegis units. The standard uninstall rc0
returned removed/disconnected. The DNF log confirmed
`dnf -y --setopt=clean_requirements_on_remove=False remove aegis-client`.
Both `rpm -q` calls returned rc1 with the exact message that the package is not
installed; all checked paths and units are absent, GDM/NetworkManager are
active, and SELinux stayed Enforcing. The first uninstall poll was PENDING; the
process itself was not repeated. The receipt
`receipts/r16/almalinux98-basic-cycle.json` is bound to the raw log and the
verified remote results.

All four accepted guest receipts were reconciled with an export of 422 files,
including screenshots and the preserved failed Ubuntu24 attempt01. The SHA of
the archive `remote-results-01.tar.gz` is
`650d0a62ef5f45f625b8ea484910bbc9d3c3d4fd712e1896c73104e4a12bb50b`.
After re-checking all 422 SHAs, only our own toolkit and remote results were
removed. All our own guest scopes are inactive; ISO files, disks and temporary
keys were removed. The KVM ACL was revoked, and the absence of the entry was
confirmed. Shared caches and the CI runner VM were not changed. There is no
deferred remote cleanup; 76 663 758 848 bytes are free. The receipt
`receipts/r16/guest-cleanup-01.receipt.json` records the result.

A successful mandatory CI of the final head is not confirmed; a separate
read-only receipt of the exact head is kept at hand-over. The targeted
contracts and Desktop test/clippy/fmt refer to source cc805ded; the full
workspace on macOS ended in a refusal because of the pinned libvpx and
Linux-only code, not a full PASS. Join/full-wide/DNS — NOT RUN. Signing,
the workflow, publication and push were not performed. Audit, grants, all
platforms, all eleven research items, and independent and long-running
acceptance remain OPEN.

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, snapshot 07.12.2026 14:25Z:**
New guests **3/4**: Ubuntu 24.04.5, Ubuntu 26.04.1 and Debian 13 x86_64
passed the full basic cycle of the new pair `0.3.50-16411`. The source of the
eight Desktop packages and four fresh client packages remains
`cc805ded44f2fba2da7ab8c01fa7c0c35878bf16`; the unsigned lab manifest has SHA
`74e4e5fa2c59803e2a30d076ebf149e4d540c9159f3fbeebd571fbd492c96098`.

On Debian 13 with ISO13.8 and kernel 6.12.117, the following were executed:
standard install, comparison of seven files, Welcome, negative commands from an
active GNOME session with polkit, an ordinary reboot with a boot ID change,
standard uninstall and an independent cleanliness check. The client stayed
inactive/dead/disabled, with no loaded Aegis units. No invitation was chosen.
The first uninstall poll returned PENDING; the process was not repeated, and
the final poll confirmed rc0. The separate cleanliness check gave rc0: both
packages and all checked paths are absent, and GDM and NetworkManager are
active. QEMU ended with rc0, our own ISO, disk and keys were removed, the KVM
ACL was revoked, and the absence of the entry was confirmed. There is no
deferred guest cleanup; 76 744 552 448 bytes are free. The receipt
`receipts/r16/debian13-basic-cycle.json` is bound by SHA to the raw log.

The public remote results of the three guests are kept until the common
verified export. AlmaLinux 9.8 received a slot; its installed RPM acceptance is
not yet accepted. Join/full-wide/DNS — NOT RUN. The full CI is not PASS.
Signing, the workflow, publication and push were not performed. Audit, grants,
all platforms, all eleven research items, and independent and long-running
acceptance remain OPEN.

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, snapshot 07.12.2026 13:56Z:**
New guests **2/4**: Ubuntu 24.04.5 and Ubuntu 26.04.1 x86_64 passed the full
basic cycle of the new pair `0.3.50-16411`. The source of the eight Desktop
packages and four fresh client packages remains
`cc805ded44f2fba2da7ab8c01fa7c0c35878bf16`, and the unsigned lab manifest has
SHA `74e4e5fa2c59803e2a30d076ebf149e4d540c9159f3fbeebd571fbd492c96098`.

On Ubuntu 26.04.1 with kernel 7.0.0-48, the following were executed: standard
install, comparison of seven installed files, the first Welcome, negative
commands from a GNOME session with polkit, an ordinary reboot with a boot ID
change, standard uninstall and an independent cleanliness check. The client
stayed inactive/dead/disabled, with no loaded Aegis units. No invitation was
chosen. All executed steps of this attempt gave the expected result. After
removal, both packages, the client, helpers, configuration and autostart are
absent; GDM and NetworkManager are active. QEMU ended with rc0, our own ISO,
disk and keys were removed, the KVM ACL was revoked and the absence of the
entry was confirmed. There is no deferred guest cleanup; 76 782 641 152 bytes
are free. The receipt `receipts/r16/ubuntu2604-basic-cycle.json` is bound by
SHA to the raw log.

The public remote results of both accepted guests are kept until the common
verified export. Debian 13 waits in the common queue; AlmaLinux 9.8 has not yet
been executed for the new bytes. The RPM fix remains a verified contract; the
installed Alma acceptance is not yet accepted. Join/full-wide/DNS — NOT RUN.
The full CI is not PASS. Signing, the workflow, publication and push were not
performed. Audit, grants, all platforms, all eleven research items, and
independent and long-running acceptance remain OPEN.

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, snapshot 07.12.2026 12:34Z:**
New guests **1/4**: Ubuntu 24.04.5 x86_64 passed the full basic cycle of the
pair `0.3.50-16411`. The source of all new packages remains
`cc805ded44f2fba2da7ab8c01fa7c0c35878bf16`; later documentation commits do not
change the byte identity. All eight Desktop packages and four fresh client
packages are bound to the unsigned lab manifest
`74e4e5fa2c59803e2a30d076ebf149e4d540c9159f3fbeebd571fbd492c96098`.

On Ubuntu 24.04, the following were executed: standard install, comparison of
four helpers and three ELF files, the first Welcome, negative
status/resume/connect from an active GNOME session with polkit, an ordinary
reboot with a boot ID change, standard uninstall and an independent
cleanliness check. The client stayed inactive/dead/disabled, with no loaded
Aegis units. No invitation was chosen. The installed helpers matched Git, and
the executables matched the accepted packages. Two protected files were
measured by the standard root install; the other five were re-checked by an
ordinary user. The failed QA steps of reading protected files, simultaneous CLI
and GUI, and authorization from SSH are preserved and are not counted as
product acceptance. The earlier attempt01 is also preserved; the real check of
the fixed Ctrl+A passed in attempt02.

The uninstall returned rc0 and removed/disconnected, and the separate
cleanliness check returned rc0. Both packages, the client, helpers,
configuration and autostart are absent; GDM and NetworkManager are active. QEMU
ended with rc0, our own ISO, disk and keys were removed. The KVM ACL was
revoked with rc0 and the absence of the entry was confirmed; there is no
deferred cleanup. After cleanup, 83 212 005 376 bytes are free. The receipt
`receipts/r16/ubuntu2404-basic-cycle.json` and the raw SHA are kept in the
private r16 bundle; the public remote screenshots and step-by-step JSON wait
for the common export. Ubuntu 26.04 waits in the common queue. Debian 13 and
AlmaLinux 9.8 have not yet been executed for the new bytes. The toolkit and the
results belong to r16 and stay only until their consumers finish.

Join/full-wide/DNS — NOT RUN. Signing, the workflow, publication and push were
not performed. The full CI is not PASS. Audit, grants, all platforms, all
eleven research items, and independent and long-running acceptance remain
OPEN.

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, snapshot 07.12.2026 11:45Z:**
Ubuntu 24.04 attempt01 loaded the verified ISO and the standard GUI installer,
but ended before the OS was installed because of a QA transport error: the key
combination was passed as an array instead of the string ctrl-a. This is not a
failure of the client uninstall; no product commands were executed. The failed
receipt and the earlier helper are preserved by SHA. QEMU ended with 0, our own
ISO, disk and private key were removed, the ACL was revoked with 0 and the
absence of the entry was confirmed, deferred=null. The helper's input format
was fixed before the command was sent; a separate retry02 is prepared with a
new job, paths and port. Its real QMP confirmation has not yet been executed.
All 8 Desktop packages, 4 client packages 16411 and manifest 74e4e5fa…c96098
keep source cc805ded; new guests 0/4. Signing, the workflow, publication and
push were not performed. Join/full-wide/DNS — NOT RUN; all other requirements
remain OPEN.

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, snapshot 07.12.2026 08:42Z:**
ARM64 attempt 1 ended with 137 before packaging. The cause was established from
the monitor's own marker: free space fell to 31 891 345 408 bytes, below its
30 GiB; the monitor removed only its own container. The OOM hypothesis was
dropped. Diagnostics confirmed an inactive scope, the absence of the container
and a clean source `cc805ded`. Retry 2 was queued with one worker and the same
6 GiB, the entry threshold of 30 GiB and the build stop threshold of 22 GiB.
The compiler, profile, features and the guest threshold of 30 GiB did not
change. The failed log is preserved. Accepted packages remain 4/8, new guests
0/4, ACL 0. The full manifest, ARM64 and four new installed cycles are not yet
accepted. Join/full-wide/DNS — NOT RUN; the other requirements remain OPEN.

**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, snapshot 07.12.2026 08:04Z:**
**4/8** new Desktop packages x86_64 of revision 16411 and two new client
packages were accepted. The whole new client and the administrative archive were
built from `cc805ded44f2fba2da7ab8c01fa7c0c35878bf16`; the published client r13
was not reused. The client ELF SHA is
`21a79ed568d269ae173baaf46f13095389929a96aefdb44173cd3913b432578d`,
GLIBC≤2.34, GLIBC_PRIVATE is absent. All four Desktop and both client SBOMs
passed. In the client DEB/RPM and the administrative archive, the four helpers,
including uninstall, manual-purge, the AUTO coordinator and the editions JSON,
are byte-for-byte equal to Git. The installed copy on the new guests has not yet
been measured. The artifacts and the full export were verified by SHA; this is a
package acceptance for x86_64, not an installed or protocol acceptance.

The second attempt additionally exposed an automatic reset of the CMake cache
when the compiler path changed, which reset DISABLE_GO and stopped the
configuration. The third attempt kept the same verified compiler path and the
standard flags; before it, the actual AWS-LC CMake ABI gave TRUE/8. The cache
was not cleared by hand, and the ASM/GLIBC checks were not weakened. The
standard build-release-delivery rc0 and four companion SBOMs rc0; the fresh
client SBOMs additionally rc0. The failed attempts 1/2 are preserved, and only
the results of attempt 3 are accepted.

After the consumers finished, our own EL9 root, the temporary export and all
x86_64 remote copies were removed; the six SHAs matched again before removal.
Our own scopes are inactive; the shared target and the CI runner are kept,
deferred=null. Free space: 60 232 114 176 → 63 792 828 416 bytes. A rootless
QEMU toolkit is ready in a separate directory of our own for the four future
guests; its download cache and the copy of the job were removed, after which
63 423 668 224 bytes are free. VMs and ACLs have not yet been created. The only
ARM64 build was put into the common queue; there is no execution output yet.
There is no new full manifest yet, **new guests 0/4**; the earlier 3/4 refer
only to the old SHAs.

The code RED/GREEN, notices, and the targeted Desktop test/clippy/fmt passed to
the extent stated earlier. The full workspace/CI remains not PASS.
Join/full-wide/DNS — NOT RUN; invitations were not opened. Audit, grants, all
platforms, eleven research items, and independent and long-running acceptance
remain OPEN. Signing, the workflow, publication and push were not performed.
The receipts are kept in the private bundle of builder r16 of 07.12.2026. The
toolkit remnants belong to builder r16 and are kept only until the four guest
consumers finish.


**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, snapshot 07.12.2026 07:15Z:**
The code head `cc805ded44f2fba2da7ab8c01fa7c0c35878bf16` pins revision 16411
in all static names of the client, Desktop, loader and policy. The workflow was
not run; only two name constants in its source were changed. The RPM path now
does not call dpkg even when the tools are installed together, does not fall
back to manual cleanup on an error of its own database, and requires proven
absence of the package before cleanup and in the separate verify. Active
ownership keeps the refusal. The fix is limited to the already shipped shell.

The contract was strengthened up to executing the real
`passive_package_uninstall()`: on RED `b6c0ab95` the source shell led to a real
FileNotFoundError in `_uninstall_dpkg_status`, line 11085, on the missing
dpkg-query fixture. The first strengthened attempt still used the old mock
launcher and did not pass the strengthened cause check; its receipt is
preserved. GREEN `cc805ded` executed 12 new and 76 earlier Python uninstall
tests, the shell contract, the loader, policy/hybrid-signing, the RPM SBOM, both
ratchets and coverage with rc0 on Linux arm64. On the permitted macOS site, the
same exact Git passed notices --check, Desktop tests all-targets/all-features,
the targeted Clippy with -D warnings, and fmt. Linux-only cfg was not checked
this way. The full workspace Clippy/tests rc101: the pinned libvpx 1.17.0 is
missing; Clippy also found dead_code in the Linux-only branches of the
diagnostic tool on macOS. The base was not run there; the full CI and these
checks are not declared PASS.

The first x86_64 build of snapshot `7b096822` ended with rc101 before
packaging. In the private EL9 PRoot the compiler did not see the host CMake's
ABI.c/ABI.cpp; the pointer size stayed empty and AWS-LC chose x86 ASM for
64-bit code. The full failed log and the CMake facts are preserved. The
controller of the second attempt shows the host CMake modules to the compiler
in the private PRoot; the independent C/CXX ABI checks gave compiled=TRUE and
pointer_bytes=8. The pointer size is not forced, and the ASM and GLIBC checks
are not weakened. The second standard build on `cc805ded` is still running. New
accepted packages 0/8, no manifest, **new guests 0/4**; the earlier 3/4 do not
carry over to the new bytes.

Our own macOS source/copy were removed, and the shared target is kept. The Linux
diagnostic copies are deferred under builder r16 until the shared heavy lock is
free; the EL9 root is kept for the active consumer of the second build. Guests
and ACLs have not been created yet. Join/full-wide/DNS — NOT RUN; invitations
were not opened. All requirements of audit, grants, platforms, eleven research
items, and independent and long-running acceptance remain OPEN. Push, signing,
the workflow and publication were not performed. Receipts: the private bundle
of builder r16 of 07.12.2026. The snapshot is not a final installed
acceptance.


**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r16, 07.12.2026:**
The r15 helper discrepancy is explained: r13 built Desktop from `a0aeb96e`,
but took the client and the administrative archive from the published v0.3.50 at
`d9bdf51d2f8aae0d17b42187ffcf15f042c6c8fa`. The helper of this Git has exactly
the SHA `bfc1a99d91d0b4acf1da1dc658ec4eb01af2cfccf36cbf20524c4d3d2e8ae266`,
like the installed copy and the RPM. Commit
`275d3456455fd51c1b03b43d00b0135d03bcf751` later added two editions JSON
references. No rewriting by packaging or intentional per-host changes were
found. The source `a0aeb96e` belongs to Desktop r13; it does not define the
source of the embedded published client.

In the sources, the existing shell path of passive uninstall on EL9 was fixed:
a real RPM system is chosen by the system marker and the standard rpm/dnf; DNF
removes the package, keeping foreign dependencies. Further cleanup requires
strict absence of `aegis-client` by `rpm -q`; a database error is not absence.
The same check is included in the separate verify. An active or interrupted RPM
state keeps the refusal before the transaction. The DEB path and its commands
are preserved. There is no new shipped Python. This is a limited fix of the
shipped shell, not a new uninstall mechanism.

RED `0d6b1c52` executed the EL9 fixture without dpkg-query: the old route
entered the DEB coordinator and refused. The first RED stopped earlier because
of an erroneous non-isolated nft probe of the fixture; both receipts are
preserved. GREEN `825a5494`: seven new tests, the earlier
shell/standard-input/passive/template/orchestration contracts (76 Python
tests), source-size/runtime-Python and coverage rc0 on Linux arm64. These
checks do not replace the installed outcome on EL9.

The code head `7b096822` pins the new revision `0.3.50-16411`. One own x86_64
build with the standard build-release-delivery is queued, with the new client
and administrative archive. The packages of the new revision are not yet
accepted, there is no manifest, **new guests 0/4**. The old basic cycles 3/4
are bound only to the earlier SHAs. The new order: Ubuntu 24.04 → Ubuntu 26.04
→ Debian 13 → AlmaLinux 9.8, with uninstall and cleanliness; each guest ≤20 GB,
start at ≥30 GiB. Before each guest only the grant ACL and the R/W check are
allowed; at the end or on a stop — revoke and a check of absence. The CI VM,
shared caches and the host configuration are kept.

Join/full-wide/DNS — NOT RUN; invitations are not opened. Audit, grants,
platforms, all eleven research items, and independent and long-running
acceptance remain OPEN. The full CI of the exact head has not been executed and
is not PASS. Signing, the workflow, publication and push are not performed.
Receipts and failures are kept in the private bundle of builder r16 of
07.12.2026.
Roadmap.
Log.


**B-02-DESKTOP-FULLWIDE / B-02-VM-GUEST, r15, 07.12.2026:**
The coordinator established the cause of the ACL loss: the KVM uevent on VM
creation and destruction triggers uaccess, which sets the seat ACL again. The
owner allowed, before each remaining guest, the single addition of an ACL for
the build account and a read/write check; after the stop the entry is removed
with a separate check of absence. Other permissions, groups, udev, logind and
the host configuration are not changed. The resources of the runner VM are
kept. Order of continuation: Ubuntu 26.04, Debian 13 GNOME, AlmaLinux 9.8 GNOME,
one at a time. The r13 packages are not rebuilt; for AlmaLinux EL9 x86_64 is
used. The virtual disk of each new guest is at most 20 GB; admission requires
at least 30 GiB of free space and the full ISO/disk budget.
Basic cycles **3/4**: Ubuntu 24.04 was executed in r14, Ubuntu 26.04.1
amd64 Desktop and Debian 13.8 amd64 GNOME finished in r15. For Debian,
on 07.12.2026 05:17:41Z the kernel `6.12.117+deb13-amd64`, ext4 on its own
vda1, and GDM/NetworkManager active were confirmed. The standard OS install
without a seed, the SHA of the exact r13 DEB files inside the guest, apt rc0,
the services and the refusals without an invitation, an ordinary systemctl
reboot rc0 with a boot ID change, the standard uninstall rc0/removed and a
separate cleanliness check rc0 were executed. Ubuntu 26 has the same scope of
executed basic steps with an ordinary GNOME Restart. For both guests, QEMU rc0,
their own ISO/disks/temporary QA keys and job copies were removed; the
permitted ACL revoke rc0, the absence of the entry was checked. After Debian,
59 390 177 280 bytes are free. The first Debian attempt failed before the
ISO/VM because of an overstated common ISO reserve; its receipt is preserved.
Retry 02 kept the 30 GiB reserve and all criteria. AlmaLinux 9.8 attempt01
stopped before the ISO/VM on an HTTP 404 of the official metadata; attempt02,
from the official vault, installed the same AlmaLinux 9.8 GNOME with SELinux
Enforcing. The SHA of the exact r13 RPM files, DNF rc0, the service state, the
refusals without an invitation and an ordinary reboot rc0 were executed. The
standard uninstall rc1: `passive_package / os_error`, line 11085; the separate
cleanliness check rc1. Desktop was removed, but the client RPM and remnants
stayed. Cause: the installed helper uses the DEB handoff and calls the missing
`/usr/bin/dpkg-query`. Its SHA matched the RPM payload; there is no workaround
and no rebuild. Alma is not counted: the result is **guests 3/4, REQUEST** for a
fix of the RPM uninstall and a new separate cycle. The guest was removed, QEMU
rc0, the permitted ACL revoke rc0, the absence of the entry was checked. All 301
files of the final export were reconciled by SHA; our own toolkit/results and
job copies were removed, deferred=null. After the cleanup 63 398 440 960 bytes
are free. These are basic cycles without an invitation; the full positive
installed acceptance remains open. The declared build source of r13 is
`a0aeb96e08496571e473aaa76eb48e29c6bc8b81`, features `none`, version
`0.3.50-16410`; the identity of the whole payload with this Git is not
confirmed: the RPM helper differs from Git by the removal of two references to
the classic editions JSON. The comparison is preserved; the cause of the
difference needs analysis. The PASS is limited to the executed steps of the
specific package SHAs, not a new release or the whole head. Join, full-wide and
DNS remain NOT RUN; invitations are not opened or requested. The requirements of
audit, grants, platforms, all eleven research items, and independent and
long-running acceptance are kept. The rows are not closed. Receipts are kept in
the private bundle of builder r15 of 07.12.2026. The full CI of this head has
not been executed; signing, the workflow, publication and push are forbidden.
Roadmap.
Log.


The DEB filenames distinguish distro-specific dependencies while retaining the
same package name/version. The shared Rust builder generates six DEBs (three
systems, two architectures) and two EL9 RPMs. The ordinary package builders
have an explicit `AEGIS_BUILD_DESKTOP=1` companion hook; existing split-role
completion markers continue to describe their original package pairs.

Collect the verified client packages and desktop companions in one private,
flat directory. Before handing it to the signing owner, run the build-only tool:

```sh
cargo run --locked -p aegis-desktop --bin aegis-desktop-package -- manifest \
  --packages /absolute/delivery --output /absolute/delivery/desktop-release.manifest.json \
  --tag v0.3.50 --sequence RELEASE_SEQUENCE --issued UNIX_TIME --expires UNIX_TIME
python3 -I -B scripts/render-get-frivane.py --check
```

The manifest builder refuses a missing package for any of the eight platform
pairs. Use a positive release sequence and validity of at most 30 days. The
output is **unsigned**. For a publishable manifest build it with the
placeholder freshness `--sequence 1 --issued 1 --expires 2` and pass its bytes
to the main-only `release-desktop-policy.yml` dispatch; that keyless hosted run
alone stamps sequence, issue time and the 30-day expiry (hybrid signing,
27 November 2026). A locally chosen freshness is a lab witness only. The signing owner must independently review all exact
packages/SBOMs, then supply `desktop-release.manifest.json.sig`. This task does
not read private keys, sign, upload or publish. The established public-client
publication allowlist does not yet accept administrative Desktop companions;
review of that delivery boundary remains required before publication.

For the Desktop RPM use `scripts/security/generate-rpm-artifact-sbom.py`.
The generator checks the full contents against the pinned recipe, the
documentation and resources against the source commit, the modes of the two ELF
files and the absence of install scripts. It allows only `.build-id` links to
these two ELF files; it hashes the link text without following it. The embedded
client RPM and the administrative archive are accounted for as separate opaque
files. Their SHAs must be checked separately against the signed published
release; this inventory does not replace the SBOM of the embedded ELF files or
the check that the notice scopes are current. The check of the finished arm64
RPM was done without changing its bytes.

In r14 the KVM access was granted by the coordinator, and the ACL management
stays with the coordinator. The SHAs of all eight r13 pairs were re-checked
without a rebuild. The toolkit errors (Nice, closed stdin and a temporary KVM
refusal) are preserved in the log; a read-only check confirmed that R/W was
restored, and this work did not change the ACL. On 07.12.2026 03:05:46Z Ubuntu
24.04 amd64 finished the basic installed cycle with the unchanged r13 packages.
The OS was installed through the ordinary GUI without a seed, root /dev/vda2
ext4, GNOME/GDM and NetworkManager active. The SHA of the manifest and of the
two DEB files were checked inside the guest before apt; the client and Desktop
0.3.50-16410 were installed, apt rc0. Status: welcome/disconnected,
invitation_consumed=false; resume and connect honestly refused without setup,
join with EOF demanded a path. Aegis services were not started, the client is
inactive/dead/disabled. After an ordinary reboot the boot ID changed, and the
packages stayed. The first uninstall attempt refused with Frivane is already
open because of the autostart after resume. After the standard closing of the
GUI the retry ended with rc0, step=removed; the standard helper passed its own
purge and verify. The separate rc0 check found neither package, no Aegis units,
no system directories, no recovery helper and no user autostart.
This is **1/4 executed basic cycles without an invitation**, not a full
positive installed acceptance. Ubuntu 26.04, Debian 13 GNOME and AlmaLinux 9.8
Workstation are still NOT RUN. Join/redeem, the two setup reboot barriers,
full-wide, TCP/UDP and DNS/no-leak remain NOT RUN: an invitation and an
independent global IPv4/IPv6 + DNS53 ready/liveness with source/host custody
were not provided. Independent, long-running, platform and all-eleven
acceptance are kept open. Signing, the policy workflow, publication and push
were not performed. The package source is a0aeb96e08496571e473aaa76eb48e29c6bc8b81,
features none; the new documentation head does not change the release identity.
QEMU ended with rc0; our own ISO/disk/private QA key and the job copy were
removed, the last df after this guest is 62 281 367 552 bytes. All 88 result
files were exported, the SHA of the archive
f9f402c7acccc2dc7b4af5bac91ec62dc673b8dddf4e240ee8039231aa03d4db and of each
file were checked. Ubuntu 26.04 attempt01 confirmed the channel, then refused
before the ISO/VM: os.access(/dev/kvm, R_OK|W_OK)=false. Read-only state
07.12 03:12:48Z: UID1000, the build account's ACL is absent, the ACL of the
graphical seat session is present. The cause of the ACL change is not
established; the management stays with the coordinator. New ISO/VM were not
created. REQUEST — restore the already granted R/W and keep it for the three
remaining sequential guests. The final cleanup at 03:16:15Z re-checked all 88
exported SHAs and the inactive own scopes, then removed our own
toolkit/results. After the removal of the job copy 60 068 769 792 bytes are
free, and there is no deferred remote cleanup. Shared caches, ACLs and runner
resources were not changed. The prepared Debian/Alma controllers were not
executed. The CI of this local head was not run; a read-only exact-head
snapshot is recorded separately.

In r13 all eight Desktop packages were rebuilt from the exact source commit
`a0aeb96e08496571e473aaa76eb48e29c6bc8b81`, features `none`, with the
published v0.3.50 clients. Six DEB SBOMs and two RPM inventories ended with rc0;
all notices matched the source, both lock digests are current, and the embedded
clients match the published SHAs. The two runtime ELF files of each
architecture are identical between the three DEB files and the RPM. x86_64 was
built by an ordinary user with the pinned EL9 GCC/ld/rpmbuild through PRoot,
GLIBC<=2.34 and without GLIBC_PRIVATE. ARM64 was built in the earlier pinned
image on a Linux ARM64 VM, with incremental build disabled and a free-disk
threshold of 12 GiB.

The notices were obtained by the standard generator after an explicit refresh
of the Cargo scopes through `scripts/refresh-third-party-notice-scopes.py`. All
earlier audited links of packages to profiles and the independent Android scope
are kept, and the upstream block of texts did not change byte for byte. The
public-client THIRD-PARTY-NOTICES.txt did not change. RED of source `9c592542`,
GREEN of the build source and 38 notices tests were executed on mac-builder; the
targeted Desktop Rust tests, Clippy and fmt also passed there. All 12 targeted
Linux contracts passed on Linux ARM64. This is not a full CI and not a check of
Linux-only cfg on macOS.

The new manifest was created by the standard packager from the same source
commit. SHA256: `0a42cd7c7f6574e50df48a7d8a74483e171e7c6282308ac4c47afe5091c0ce8e`.
It is unsigned and contains only the placeholders 1/1/2; the hosted policy was
not run. The SHAs of all files, the eight SBOM bindings and the full contents
are bound in the private bundle of builder r13 of 06.12.2026. The runtime
identity is set by the build source commit and the SHA of the exact packages;
later documentation changes do not replace this binding. The positive installed
acceptance remains 0/4: there is no KVM-GRANTED desktop line, and guests and
the ACL change were not executed. The policy, signature B, the full CI, and the
independent and installed acceptance remain separate open requirements.

Historically, on 06.12.2026 eight candidates were prepared from `448f7157`,
together with an unsigned manifest of the standard packager with the freshness
placeholders 1/1/2. The clients remain the published v0.3.50 files; their
signatures and SHAs were checked. In the x86_64 build Cargo/Rust run on the
Linux host, while GCC/ld and rpmbuild come from the pinned EL9 image through
PRoot with a real UID1000. Both ELF files passed GLIBC<=2.34, the absence of
GLIBC_PRIVATE and the stamp check. The RPM BuildRequires checks are preserved.
CDX/SPDX and the binding are ready for all eight packages; six DEB files record
a refusal because of outdated notice headers, two RPM files pass the inventory
check. The positive installed acceptance remains 0/4. These are candidates for
review, not a ready release: the notice scopes need an update, then the hosted
policy and signature B are required.

Release attachments consumed by the one-line loader are `get-frivane.sh`, that
manifest/signature pair and the named client/desktop packages. The public key
embedded by the renderer must match `scripts/release-ed25519-public.pem` and
the already reviewed SPKI SHA-256
`79f6f90f1b5a712c155b725842db75f114a417940974727765750489a4196eb4`.
The OpenSSL verification block is generated from `bootstrap-install.sh`, with
no operator key override. Generated drift is a CI error.

```sh
curl -fsSL https://github.com/Frivane/frivane/releases/latest/download/get-frivane.sh | sudo bash
```

On a disconnected lab guest use the exact same loader with
`--source file:///absolute/local-release-mirror`; it still requires the real
production signature and package hashes. Do not insert a lab trust key or
unsigned mode into the loader. Missing curl/OpenSSL/jq/coreutils are installed
through apt/dnf repositories; use a prepared guest if those are also offline.
The loader opens `aegis-desktop --join` as the original desktop user, or prints
`aegis-desktop --no-gui join` for a terminal. The latter prompts for a file path;
invitation bytes stay out of arguments and loader logs.

A signature verifies release metadata; it does not demonstrate an installed
Desktop cycle. In particular the existing RPM read-only assessment refusal
remains a blocker before invitation redemption. Preserve it for policy review.
