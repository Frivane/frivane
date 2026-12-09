# Linux foreign-policy monitor: detection guarantees and limits

Source: `scripts/lib/aegis_auto_foreign_monitor.py`. Task 114 follow-up to
`2851c2e1` (N1 and Low follow-up), 10 November 2026. This describes detection,
**not prevention of every action by root**, and does not constitute installed
Linux acceptance.

## Scheduling and admission

Subscriptions precede the first full assessment. nftables and link/TC
events, and inotify writes/renames/deletions, schedule a full assessment on a
leading edge of at most 100 ms; an event storm cannot extend that edge.
Overflow, lost watches, truncated events and failed tripwire reads request an
immediate full assessment, not an empty/unchanged observation. A missing initial
tripwire candidate retains a 1 Hz full-assessment backstop. Full-assessment
failure still follows the existing shutdown classifier and restrictive revoke;
the tripwire cannot admit policy, clear sticky drift, or disarm the guard.

In silence, an in-process, no-fork tripwire runs once per second:

- The client cgroup must have `nr_descendants 0` in `cgroup.stat`, both during
  the full membership proof and during the tripwire. This is necessary because
  the guard's `socket cgroupv2 level N` grant includes descendant cgroups.
  Membership is compared as `(pid, starttime)` (field 22 of `/proc/PID/stat`),
  not PID alone. A full proof still checks ancestry to PID1's Main/Control
  owners. A PID that exits before its stat read is omitted; other read errors
  still refuse. Normal fork/exit across the PID1 facts read does not require an
  identical second census: the exact proven snapshot is published, and subsequent
  membership changes trigger a fresh ancestry proof via the tripwire. An
  unexplained parent still refuses, as do descendant cgroups.
- All BPF link IDs are retained, and each link's type is checked against the
  forbidden XDP/netfilter/TCX/netkit types `{6, 10, 11, 13}` independently of
  any baseline. An ENOENT race opening a just-enumerated link restarts the
  complete census, at most three attempts within a 1 s retry window; exhaustion
  forces full assessment rather than publishing a partial inventory.
  `BPF_PROG_QUERY` (16) also requires zero programs at attach
  types `{37, 46, 47, 54, 55}` on `lo`, the configured uplink, and the live
  `aegis-tun0`. This covers linkless `BPF_PROG_ATTACH` as well as link create.
  Successful query revisions are compared too. Only the full policy's reviewed
  unsupported-hook errors are accepted; permission/device/read errors alarm.
- Forwarding sysctls and xtables table inventories are compared. Each listed
  IPv4/IPv6 legacy table is read with `IPT_SO_GET_INFO` / `IP6T_SO_GET_INFO`
  (64) and `GET_ENTRIES` (65). Entry count, size, hook metadata and a SHA-256
  hash of entries are compared. Only the per-entry packet/byte counters are
  excluded, so equal-size rule replacement is visible without traffic causing
  continuous wakeups. These are native x86_64/aarch64 UAPI layouts; unavailable,
  malformed, over-bound or racing reads restore immediate/1 Hz full checks.
  The aggregate hashing budget across all IPv4/IPv6 tables is **1 MiB and
  8192 entries**, checked before fetching each table's entries. Exceeding either
  bound disables the slow backstop and retains full assessment at 1 Hz while
  the input remains over budget; it is not an empty/unchanged inventory.

A persistent tripwire mutation therefore requests assessment within **1 s +
100 ms**, plus scheduler delay and the bounded assessment/revoke execution
time. A tripwire read failure requests assessment on that tick without the
100 ms debounce. These are scheduling bounds, not a claim that traffic cannot
escape before revoke completes. Silence keeps the 30 s full-assessment
backstop only while all tripwire and watch inputs are available.

`/proc/self/mountinfo` is opened before the initial proof and monitored in
`select`'s **exceptional** set (POLLPRI/POLLERR). Putting it in the ordinary
readable set would busy-loop. Mount-table changes coalesce on the same leading
100 ms deadline (later events cannot extend it) and rebuild directory watches
before the proof, including bind mounts that
do not produce `IN_IGNORED`. Lost watches are also rebuilt; failures retry at
1 Hz. Once a watch has been lost, this invocation keeps the 1 Hz full backstop
even after successful re-subscription. An unavailable mount notification input
also keeps the 1 Hz backstop.

Changes outside these event/tripwire classes still belong to the **30 s full
assessment class**. In particular ARP legacy rule content is not hashed (its
table-name inventory is watched); the fast legacy-content guarantee above is
for IPv4/IPv6 iptables, not arptables. The earlier idle CPU measurements do not
measure this follow-up: remeasure with the actual number/size of legacy tables
and BPF links on the guest.

## Slow policy readers under host load (B-11 r4 follow-up)

An elapsed reader deadline is not by itself evidence of policy drift. Before
timing out a child, the reader checks/reaps an already exited process, including
a prefetched result consumed after the parent was descheduled for over 3 s.
Only exit status zero and bounded, complete output can proceed through the
ordinary parsers. A running child at the deadline is killed/reaped; its output
file is discarded even if its prefix happens to be valid JSON.

The initial per-command limit remains **3 s**. A `TimeoutExpired`, including
under an unchanged nft generation, permits a fresh **whole assessment**, not
reuse of the interrupted snapshot. There are at most **three assessment
attempts total**. After the first timeout, the two possible retries share one
absolute **12 s monotonic deadline**, with at most **6 s per reader**, clipped
to the remaining shared budget. Six seconds allows a reader taking more than
the original 3 s to finish; twelve seconds allows two such attempts without
unbounded retry. A continuously hung first command therefore exhausts in
**3 + 6 + 6 = 15 s** of reader waiting. The 12 s window is not restarted by
another timeout or command. These are execution budgets, not real-time host
scheduler guarantees; the initial assessment's preceding checks, lock waits,
child cleanup and revoke can add elapsed time. A retry completing after the
shared deadline cannot be admitted.

Throughout retries the persistent guard stays **armed**: no disarm, temporary
ACCEPT, new grant, or network-opening operation is performed. Every attempt
reacquires/revalidates the existing guard owner, requires the guard, brackets
the proof with nft generations, and rechecks links and client membership.
Failed attempts neither refresh the baseline nor admit partial results. Parser
refusals and stable unsafe policy still fail immediately; the existing nft
transaction/owned-transition retry rules remain separate. A complete admitted
proof may differ from the event loop's previous proof when the new rules are
still acceptable (filter-only, including a Docker or libvirt filter table, a
reviewed UFW file set, or an installer step that only flips `ufw_enabled`).
`ufw_enabled` is not itself a projection comparison. Any other admitted
difference is re-recorded as `safe_foreign_policy_drift` and becomes the next
baseline; it does not revoke. An unacceptable policy still never returns a
proof: that refusal revokes and stays sticky. A package restart of
`aegis-client.service` writes a 90-second handoff naming the previous main
PID, starttime and executable inode, then removes it when the restart
returns. During that window the capture device may still be held by that
recorded process, by the replaced binary's successor in the same unit, or by
nobody. Any other holder is still `capture interface owner` and revokes. The
monitor unit reloads the unpacked helper inside that window, but the window
alone does not exempt a monitor stop. Immediately before its
`systemctl restart aegis-foreign-policy-monitor.service`, the drop-in refresh
writes a one-shot root-only 0600 nonce (`foreign-monitor-restart-nonce.json`:
random token, boot id, 30-second monotonic deadline) next to the handoff. The
`--stopped` handler first claims it by atomic rename and removes it; only a
claimed, same-boot, in-deadline nonce together with a live handoff skips the
revoke. Any other stop in the window (a root `systemctl stop`, a second stop,
an expired or other-boot nonce) revokes as before. Because `Restart=always`
does not respin an explicit stop and a Type=simple restart returns once PID1
forks, the refresh then requires `systemctl is-active` = `active` with one
unchanged non-zero `MainPID` for 1 s within 5 s; otherwise it runs the guard
`block` action and fails the step before the client restart. The window is
not consulted for nft or iptables; a foreign rule in the same restart still
revokes.

The same handoff now also covers dpkg unpack. On the 10 Nov `apt upgrade`
0.3.50-1172 to 1178 the monitor assessed while dpkg had already replaced
`/usr/local/bin/aegis-client`; the running client's `/proc/<pid>/exe` named the
deleted old inode, no window existed before postinst, and the sticky drift made
the next start fail with `foreign_policy_drift: explicit recovery required`.
The client `preinst upgrade` therefore names that process as its first effect,
before `cold_dir_fd` may tighten the client directory and before unpack: the
unit's `MainPID`, whose `/proc/<pid>/cgroup` equals PID1's `ControlGroup`
(`system.slice`, or the B-14 `aegisgateway.slice`), whose executable is the
installed binary's inode or, on a host left by an earlier failed upgrade, an
unlinked inode on the same filesystem. Anything else refuses before any change
and tells the operator to stop `aegis-client.service` and retry. It writes two
root-only 0600 atomic records. The identical `aegis_client_restart_handoff_v1`
record keeps its 90 s span, because the monitor assessing during unpack is the
previous release and its loaded reader admits nothing else. The
`aegis_client_upgrade_handoff_v1` record (`client-upgrade-handoff.json`) also
names the unit cgroup and the frontend that runs this preinst (apt, or dpkg
alone): an ancestor holding a POSIX write lock on `/var/lib/dpkg/lock-frontend`.
This release's reader admits it only on the same boot, while that pid at its
recorded starttime still holds that lock inode in `/proc/locks`, and never past
30 minutes, so apt's unpack-triggers-configure gap is covered and the window
ends when the run does. Without such a holder only the 90 s record exists. A
deleted executable reaches these windows under an AUTO digest receipt too,
instead of an executable-trust refusal. The drop-in refresh also restarts a
client whose executable is no longer the installed inode (a current drop-in
previously skipped the restart, leaving the old inode to be refused once the
window ended). postinst removes both records on every exit, postrm
`abort-upgrade` after a failed unpack, and a refused preinst removes what it
armed; `failed-upgrade` keeps them because dpkg then continues to configure.
A missed window fails closed. At startup there is no previous
live proof to compare: the complete ordinary admission checks still apply.
Exhaustion without a whole consistent proof follows the existing shutdown
classifier and sticky revoke (`leak_possible=true` outside its proven shutdown
exception). Thus the change tolerates bounded inability to read, not proven
interference, and does not widen the guard's packet permissions. Detection may
take the additional retry budget when reads are unavailable; it does not claim
to eliminate the sampling/root limitations below.

## Residual risk requiring an owner decision: transient cgroup socket grant

**Sampling cannot close the enter → socket() → leave bypass.** A socket keeps
the cgroup attribution acquired at creation. Root can enter the client cgroup,
create a socket and leave between ticks, or use `clone3(CLONE_INTO_CGROUP)`
and pass the socket out with `SCM_RIGHTS`. Neither the 1 Hz membership/PID
tripwire nor the 30 s full proof necessarily observes the transient process;
the socket can retain the guard's grant after the process leaves or exits.
Brief descendant-cgroup creation/removal and BPF attach/detach between samples
are likewise not a continuous event history. `starttime` is a kernel clock-tick
identity discriminator, not a held pidfd or an anti-root identity primitive.

The coordinator must escalate this socket-grant gap to the security owner.
Candidate fixes (not implemented here) are an authenticated, loss-detecting
`cgroup_attach_task` tracepoint observer that latches unauthorized entries,
including a separate audit of clone-into-cgroup coverage, or preferably a
`cgroup/sock_create` program on the client cgroup that refuses socket creation
by callers outside the exact admitted owner/descendant identities. An observer
must treat overflow/detachment/loss as revoke; notification alone is detection,
not prevention. Socket creation, clone entry, inheritance/SCM_RIGHTS, legitimate
owner transitions and the lifetime of the enforcement attachment require a
separate reviewed design and Linux tests. No BPF program is added by this fix.

Root can also copy an **already existing client socket** into an unrelated
process via `pidfd_getfd` or `ptrace`, without changing cgroup membership.
A `cgroup/sock_create` program does not prevent this copying, and does not cover
sockets created before the program was attached. These gaps require a separate
owner decision even if socket-creation enforcement is added.

## Linux guest acceptance still required

Use a disposable protected guest, independent packet witness and recovery path;
do not mutate the operator's firewall. Timestamp mutation, assessment start,
sticky revoke/block readback and client stop separately. Test:

1. TCX egress `BPF_LINK_CREATE` on `lo` and the uplink; repeat ingress and
   netkit on supported kernels. Confirm forbidden link type detection.
2. TCX `BPF_PROG_ATTACH` **without a bpf_link**, especially egress redirect on
   `lo`/uplink; verify global link IDs remain unchanged but query triggers
   assessment within 1.1 s scheduling time, not the 30 s full poll.
3. Move an unrelated process into the client cgroup; then create a child cgroup
   and move it there. Both persistent cases must be refused within the same
   bound. Exercise PID reuse with changed starttime. Keep transient socket
   entry/exit + SCM_RIGHTS as an explicit residual-risk demonstration, not PASS.
4. Add a legacy IPv4 rule to an already registered table; repeat IPv6 and an
   equal-size `-R` replacement. Table names must remain constant; detection
   must be within the tripwire bound. Ordinary counter increments must not
   trigger reassessment. Test actual kernel GET_INFO/GET_ENTRIES layouts.
5. Bind-mount over `/etc/ufw`, replace/delete a watched directory, and overflow
   inotify. Confirm leading-edge 100 ms coalescence for mount storms, immediate
   proof for overflow/loss, replacement watches (including a subsequent file
   edit), 1 Hz fallback after loss, and no readable-mountinfo busy loop.
6. Deny/fail BPF, legacy and watch reads after a good baseline. Confirm immediate
   proof on the failed tick and no silent empty inventory; measure idle CPU
   again with real tables/links. Unit mocks do not prove kernel notification
   delivery, live detection times, traffic containment or installed acceptance.
7. Measure tripwire CPU and elapsed time on the guest's **real UFW ruleset**:
   record table bytes/entry counts for IPv4/IPv6, idle and under counter traffic,
   and verify the 1 Hz full-check fallback above either aggregate hashing bound.
   No real-UFW performance result is claimed by the local tests.
8. Exercise legitimate client child fork/exit during membership proof (including
   exit before stat), with real cgroup/PID1 inputs: no sticky revoke. Repeat with
   an unrelated process moved in: revoke must remain. Churn BPF links between
   GET_NEXT_ID and GET_FD_BY_ID: bounded retries, then full checks on exhaustion.

## Local regression evidence

On macOS, isolated `python3 -I -B` with this worktree and `scripts/tests` added
to `sys.path`: `test_auto_foreign_monitor` (87),
`test_auto_monitor_consistency` (15), `test_auto_clean_shutdown` (64):
**166 run, 155 passed, 11 skipped** (Linux/root prerequisites), no failures.
Additionally `test_auto_foreign_policy`: **47 passed**. Five new focused B-11
regressions were RED on the original source and GREEN after the fix: completed
prefetch after deadline, a 4 s reader returning unchanged/changed policy (zero/
one revoke), a hung reader (one revoke after 15 s fake time), and truncated
successful output (refused, not admitted). These drive the actual event loop,
`stable_assessment`, `run` and `_wait` with fake clocks/processes; a separate
test checks shared-deadline clipping across multiple commands and restoration
of the default reader budget. No real 24-hour loaded guest run is claimed.
Six focused regressions replayed against the in-memory `2851c2e1` source were
RED; the corrected source is GREEN. The turnover regression runs actual child
processes through the event loop, with synthetic cgroup/PID1 inputs; on macOS
only the unavailable proc stat UAPI is also synthesized. It verifies no revoke
on exit/fork and revoke on an unexplained parent. `git diff --check` passes.
No Cargo, commit, installed mutation or real Linux timing run was performed.
R10 source pins are renewed and checked locally; this is not installed Linux
acceptance.
