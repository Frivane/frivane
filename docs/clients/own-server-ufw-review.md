# Own-server UFW admission and update compatibility

The initial facts probe runs as the SSH user. A second, privileged `preflight
admit <registry_format>` runs after sudo authentication and before journal
recovery, package installation or materials. It is read-only. Materials repeats
the firewall check before its first write. UFW must already explicitly allow
the unique established SSH socket in this process's sshd ancestry; extra sshd
listeners and a forwarded/dialed port are not admission requirements.

Admission reads expanded numeric tuples from `user.rules` or `user6.rules`, not
the display table. App profiles, LIMIT, comma lists, colon ranges, source CIDRs
and portless source rules are supported. IPv4-mapped tcp6 sockets use IPv4 rules.
Ambiguous session sockets and unreadable rules/status fail closed. An allow
with constraints that cannot be proven (for example a restricted interface or
route rule) does not grant admission, but does not hide a later explicit allow.
A matching deny/reject remains a refusal, including unknown interface
constraints. No default-policy or unknown/custom-chain permission is inferred.
`route` tuples (forwarded traffic only) and protocols that cannot carry TCP
(`udp`, `ipv6`, `vrrp`, `gre`, `esp`, `ah`, `igmp`, ICMP) are skipped; an
unknown protocol still refuses.

Admission also reads the session family's `before.rules`/`before6.rules`,
which runs ahead of the user tuples. A file matching a ufw package checksum
(dpkg conffile, ucf hashfile or the `/usr/share/ufw/iptables` template; MD5
with `usedforsecurity=False`, skipped on FIPS hosts) is stock. Any other
file is analysed fail-closed over every table (`filter`, `nat`, `mangle`,
`raw`, `security`; any other table or line shape is unparsable and refuses):
raw/mangle/nat PREROUTING and INPUT, filter INPUT, `ufw-before-logging-input`,
`ufw-before-input` up to the bare `-j ufw-user-input` (a qualified jump does
not end the scan), and every chain reached from them or by ufw itself (the
logging chains; `ufw-not-local` up to its `--dst-type LOCAL` RETURN). There
only ACCEPT and logging pass; DROP, REJECT, MARK, CT/NOTRACK, DNAT/REDIRECT,
a non-ACCEPT policy, RETURN from `ufw-before-input`/INPUT and any jump or goto
to another chain refuse with "custom rule in before.rules blocks SSH port N:
<rule>" when the rule could match TCP to the session's SSH port. Only the
protocol, `--dport`/`--dports`, `--dst-type`, INVALID-only conntrack and IPv6
RH0 prove a rule cannot; `--ports` and source ports never do (the client's
source port is any ephemeral port). The reply path is walked the same way:
raw/mangle/nat/filter/security OUTPUT, mangle POSTROUTING,
`ufw-before-logging-output` and `ufw-before-output` (up to the bare
`-j ufw-user-output`) plus reached chains, where a rule matches when it may
touch TCP with source port = the SSH port (`--dport` proves nothing there,
the client's port varies). A missing stock `ESTABLISHED` accept in
`ufw-before-output` refuses when `DEFAULT_OUTPUT_POLICY` is not ACCEPT. nat
POSTROUTING (WireGuard/OpenVPN MASQUERADE/SNAT) only sees new connections,
never these replies; FORWARD rules and `after*.rules` (ufw-docker) never
decide. A mark (MARK/CONNMARK) on SSH packets still refuses: `ip rule
fwmark` policy routing outside this file could steer the replies.
`/etc/ufw/before.init` and `after.init` run on every `ufw reload` when
executable; an executable one that matches no package checksum refuses.

The installer self-test points every host path (AEGIS dirs, `/etc/ufw`,
`/etc/default/ufw`, systemd units, `/usr/share/ufw`, the ucf hashfile, the
run lock) at a temp root and records any `open`/`stat` of `/etc`,
`/usr/share/ufw` or `/var/lib` as a failure, so a Linux runner whose
`/etc/ufw/*.rules` are root-only fails the same way macOS does. A real run
of ufw, nft, iptables/ip6tables, systemctl, user/group tools or apt-get is
refused and recorded too (tests stub them); the self-test reports those
tools as installed so macOS takes the same branches as a Linux runner. An
IPv6 session also needs `IPV6=yes` in `/etc/default/ufw`.

With active UFW the commit admits the session again before it changes any
UFW file or reloads. A refusal there changes nothing; a failure after its
write but before a finished reload puts the exact previous bytes of
`user*.rules` back and, when an update from the nft/iptables backend had
retired the AEGIS filter for UFW, loads that filter again at once. Rollback restores only files that differ from their
snapshot, restores `user*.rules` only when this run armed its firewall step,
and reloads UFW only when it restored a UFW file, so a refused admin edit is
never made live by AEGIS.

The refusal detail names the cause (deny/reject first, interface- or
address-limited allow, no allow, unreadable rules) and ends with a command
that puts a client-scoped allow first: `ufw insert 1 allow from <client> to
any port <p> proto tcp` (IPv4), `ufw prepend allow from …` (IPv6, whose
positions follow the IPv4 rules), or plain `ufw allow from …` when the family
has no rules yet. A bare `ufw allow <p>/tcp` is never suggested: it would land
behind a deny, or open SSH to everyone when the admin had it only on `wg0`.

### Tuple format verification (review 5)

The repository has no UFW Python source fixture. Verified against upstream
UFW 0.36.2 in Debian's unmodified source archive:
<https://deb.debian.org/debian/pool/main/u/ufw/ufw_0.36.2.orig.tar.gz>
(SHA-256 `2a57a99eecef6b44db3537ed2520b30bae3759f8465456e22e404cd643838bf5`).
`src/backend_iptables.py:857–897` writes seven fields, or nine with destination
and source app names **before** direction; `697–765` also reads the legacy
six/eight-field forms with implicit `in`. The writer prefixes routed actions
with `route:` and appends `_log`/`_log-all` for logging. Thus the regression
fixture is the actual app tuple shape, not a hex-comment substitute:

```text
### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in
```

The regression cases also include the verbatim logged Samba app tuple from
that archive's `tests/ipv6/logging/result.1.3:33`, exercising both app fields
and comma-expanded ports against an actual upstream output fixture.

Without active UFW, the nft/iptables filter keeps **every** LISTEN port of
the sshd daemon (an `sshd` whose parent is not sshd, running with effective
uid 0 from `/usr/sbin/sshd`, `/sbin/sshd` or the binary `ssh.service`/
`sshd.service` ExecStart names; a user's own `sshd -p 4444` or another
binary called sshd is not opened), and with socket
activation every `ssh.socket`/`sshd.socket` `Listen=` port that PID 1 holds
in LISTEN (Debian `Accept=yes`: no sshd owns the listener). Per-session
listeners (`-R`, X11) live in the session's user process and are never
opened. The session's established ports are added only when none is a daemon
port, plus the dialed/form port (`2222 → 22` NAT). The rule is frozen into
`firewall.nft`, so a dropped second sshd port would stay closed on every
boot. `ssh_ports` and `session_endpoint` share one sshd-ancestry walk.
Active-UFW admission still requires the unique actual session socket, not
the fallback port set.

The client's materials allowance is 160s: the former 90s work allowance,
two 20s UFW status probes, the 10s ufw package checksum query and 20s slack.
The privileged `preflight admit` returns right after its verdict (with
`os_id`/`os_version` only) inside the client's 60s admit limit. The client's
commit limit is 600s (the self-test allows no more). It covers the
modelled worst failed update, 582s: authority restart and readiness, the UFW
re-admission and its 75s reload, and a rollback of 315s (one `systemctl stop` of all units, unit
reload, restored filter, two restored-binary checks, one `systemctl start` of
the restored units, two is-active checks). A self-test runs a worst-case
update rollback, sums every timeout it passes and holds it to that model.
Install cleanup calls are not part of this model.

Every mutating mode (`materials`, `commit` including its finish, `rollback`,
`remove`, `ensure-firewall`) first takes a non-blocking `flock` on
`/run/aegis-own.lock`. A second run while one holds it gets `busy` before any
write and never rolls back: a dropped client's commit keeps running for up to
600s, and a retry's rollback would otherwise stop its units. The lock covers
one command, so materials also writes a random `run_id` into the journal and
returns it; the client sends it with commit. A commit whose id is missing or
no longer the journal's (another client rolled it back or claimed the server
in between) gets `run_superseded`, writes nothing and does not roll back.
Finish shreds only a journal carrying its own id. A closed stdout
no longer turns the installer's status into CPython's 120: fd 1 is pointed at
`/dev/null` and the status stays 2.

Reuse ("New invitation") runs no admission and writes no firewall file. It
writes back a committed journal's state, starts the relay and authority and
issues an invitation. Through their `Requires=aegis-own-firewall.service`,
that start also starts the AEGIS firewall unit if it is inactive, which
reloads the installed filter (`firewall.load`/`firewall.restore`, or `ufw
reload` via `firewall.ufw`). Reuse does not re-check admission, so a UFW
reload there makes live whatever the admin's files hold at that moment.

New public error codes (RU/EN text in `aegis-provision/src/text.rs`):

* `ufw_ssh_not_allowed`: no writes; the detail names the cause (including a
  custom before.rules rule, shown) and a client-scoped `ufw insert 1` /
  `ufw prepend` / `ufw allow from` command. Diagnose an unknown status/socket first.
* `update_registry_incompatible`: package registry compatibility epoch differs,
  or the restored binary's `enrollment check` failed. Do not start restored
  units on failed validation; preserve backups and journal for recovery.
* `legacy_journal`: old backups have no SHA-256. No guessed checksum migration;
  keep the live server and recover manually or explicitly confirm Remove.
* `commit_applied`: the server reached commit, but state finalization/response
  delivery failed. Do not roll it back. Save the installed-server marker and
  offer Reuse/New invitation instead of treating this as an uninstalled server.
  Raised only by `commit()` after its own `committed` journal step.
* `state_recovery_failed`: an earlier update's committed journal could not be
  written back as `state.json` (full or read-only disk) during materials,
  rollback or reuse. This run applied nothing; the journal stays for the next
  try. An ordinary error, never "installed".
* `busy`: another installer run holds `/run/aegis-own.lock`. Nothing was
  written; wait up to 10 minutes and retry. An ordinary error.
* `run_superseded`: another client run claimed the server between this run's
  materials and commit. Nothing written, no rollback; retry. An ordinary error.
* `commit_timeout` (client side): the commit hit the client's limit or its
  connection ended without an installer error. The server may still be
  finishing; wait up to 10 minutes, a retry meanwhile gets `busy`. An ordinary
  error, never "installed".

Signed package manifests declare `registry_format`, currently
`aegis-device-registry-v2`. It is a **reader compatibility epoch**, not just the
registry's JSON version. Bump it for fields/structures an older reader rejects.
Old manifests and installed states without the field mean exactly this v2
epoch; do not change that legacy default when introducing a future format.
Own-server updates across epochs require a separate explicit migration and
are refused before writes. Same-epoch rollback validates the live registry
with the restored binary rather than restoring a stale registry snapshot;
concurrent enrollments and the registry floor must not move backwards.

Remove returns a `warnings` JSON array for malformed UFW markers/read/write
failures and for removed service allows without an equivalent administrator
tuple. A legacy `aegis-own` hex comment alone is not unambiguous ownership:
only the exact service tuple/rule shape is removed after UFW rewrites markers.
Adjacent arbitrary iptables lines and scoped admin rules are retained. An
identically shaped administrator rule with the same reserved comment cannot
be distinguished, so removal warns about the lost allow. The UFW boot script
tolerates a removed executable but still propagates real reload failures.

## VM matrix (not replaced by the local self-test)

* Jammy: default deny + `ufw allow OpenSSH`; install/update/remove/reload/reboot.
  Include LIMIT, lists/ranges, source-only allow, first matching DENY/REJECT,
  source mismatch, custom/interface constraints and an additional closed sshd
  listener. A refusal must leave files, accounts, registry and units unchanged.
* Native IPv6 SSH: source CIDR allow in user6.rules, deny/mismatch negatives.
* Dual-stack socket activation (`ListenStream=22`): mapped IPv4 in tcp6 must
  select user.rules; native IPv6 must select user6.rules. Include NAT/dialed
  port different from the established socket's local port.
* Rollback: enroll during update; inject an unreadable/new registry and confirm
  the **old** binary check precedes every restored-unit start, with the precise
  code, retained journal/backups and no start on failed check. Reject a future
  manifest epoch before materials. Test legacy binary and file journals.
* Remove: marker corruption, rewritten UFW tuples, same-comment admin rules,
  adjacent iptables rules, duplicate-deduplicated 443 allow; inspect warnings.
* Remove UFW after install and reboot: relay/authority must still start.
* Interrupt stdout after committed; confirm `commit_applied` with exit 2 (not
  120), no rollback, state recovery from the committed journal, then Reuse.
* No UFW, nft path: sshd on 22 and 2222 (second daemon or two `Port` lines),
  install over 22, reboot: both stay reachable. An open `ssh -R 8080:…` and
  X11 forward during install: 8080/6010 are not in `firewall.nft`.
* Debian 12 `ssh.socket` with `Accept=yes` and `ListenStream=22`/`2222`: both
  ports are in `firewall.nft` and reachable after reboot.
* `busy`: hold `/run/aegis-own.lock` (or keep a commit running) and start a
  second install/update/remove: `busy`, no file/unit/journal change.
* `run_superseded`: run materials as client A, then a full client B attempt
  (its rollback/materials), then A's commit: `run_superseded`, B's state kept.
* before.rules: stock, stock + `*nat` POSTROUTING MASQUERADE, ufw-docker
  after.rules all admit; each refuses with the rule shown: a `--dport 22` DROP
  in `ufw-before-input`, `*raw`/`*mangle` PREROUTING DROP or MARK, `*nat`
  PREROUTING REDIRECT/DNAT of 22, `-I INPUT … DROP`, a DROP in
  `ufw-before-logging-input` or `ufw-logging-deny`, `--ports`/`--sport` DROPs,
  and a DROP after a conditional `-j ufw-user-input`. A pre-reload refusal (edit user.rules between materials and
  commit) runs no `ufw reload`, also on update rollback.
* A non-root `sshd -p 4444` during a no-UFW install is not in `firewall.nft`.
* `state_recovery_failed`: committed journal plus a read-only or full
  `/var/lib/aegis-own`; materials and rollback report it, no "installed" UI.
* Refusals: deny-first, `wg0`-only allow and empty rules give the `insert 1`
  / `prepend` / plain-allow command; run it and admission passes. A modified
  `before.rules` refuses; the stock file (ucf/template checksum) admits.

## Client integration audit

No mobile source trees/branches are modified. This worktree's NE host displays
the FFI-provided message/code dynamically in
`tools/macos/aegis-network-extension/src/bin/host/own_server_window.rs`
(`read_error`/`show_code_text`), not an exhaustive provisioning-code list.
The shared exhaustive RU/EN code test in `aegis-provision/src/text.rs` includes
the new codes. `aegis-provision/src/ffi.rs::error_json` serializes code/text
generically and has no separate allowlist. The window treats only
`commit_applied` as installed (`install_failure_result`); `busy` and
`state_recovery_failed` are ordinary errors with the FFI text (unit test in
`result_tests`). Mobile branches must likewise update any exhaustive error-code
fixtures/allowlists and retain these codes rather than map to `remote_failed`.
The CLI and `remove_remote_with_warnings` retain the installer's `warnings`
array. The additive FFI `aegis_provision_remove_with_result` returns
`{"removed":true,"warnings":[...]}` through `out_result` (free with
`aegis_provision_string_free`). The old `aegis_provision_remove` ABI and Rust
`remove_remote` remain unchanged and omit warnings. The macOS window uses the
new entry point and shows successful-removal warnings in an explicit alert,
not its clipped two-line status field.

On `commit_applied`, macOS follows its installed/settings path and saves a
marker even on a fresh install. The confirmed/pinned SSH key is retained;
no device ID or invitation is invented when the response was lost. A matching
existing marker's device ID is preserved. The status explains that the server
is installed and asks for a new invitation, not a reinstall.

**Android/iOS follow-up:** recognize `commit_applied` as installed and persist
the server marker/accepted host key even without an invitation; offer Reuse.
Treat `busy`, `state_recovery_failed`, `run_superseded` and `commit_timeout` as ordinary errors (show the FFI
text, save no marker, keep any existing marker unchanged); add both to any
exhaustive code list/fixture.
Bind the additive removal FFI result (or Rust warnings API), display `warnings`
on successful removal, and free result/error buffers. Update the bundled
provision library with the client bindings; do not change the legacy remove
signature in place. Mobile source trees are intentionally untouched here.
