# Ubuntu live-drill relay and SSH inputs

[`aegis-full-ubuntu-live-drill.sh`](../../scripts/aegis-full-ubuntu-live-drill.sh)
operates an already installed Ubuntu client and can alter native routing. Use it
only with the original authorized guest, capture readiness and independent
rollback. Changing SSH inputs does not accept any client, network or release.

Before invocation, obtain each server's host key through an independent trusted
channel and put that public key under a chosen SSH alias in a private
`known_hosts` file. Do not obtain trust by scanning or automatically accepting the
same connection being tested. Keep the operator-owned private-key and
`known_hosts` files at absolute paths, as regular files with mode0400 or0600 and
a single link (`nlink=1`). Every directory on the path must be a real directory,
not a symlink, owned by root or the operator and not writable by group or other.
A root-owned sticky directory such as `/tmp` on Linux is accepted, because each
child is then checked separately. On macOS `/tmp`, `/var` and `/etc` are symlinks
into `/private`: give the real path (for example under `/private/tmp` or your
home directory), never the alias. Symlink, hardlinked or `..` inputs are refused.
Admission checks key-file metadata without reading its contents. The drill needs
local `python3` for this check, besides Bash4+, `ssh`, `scp` and `ssh-keygen`;
a missing interpreter refuses. It holds no-follow descriptors for every directory
and the file, then rechecks each name against the held inode, and records the
admitted file's device and inode. Every SSH/SCP call rechecks its own key and
`known_hosts` against that admitted inode, so a replacement under the same name
refuses even when its metadata looks safe. Extended ACLs on directories are not
inspected; this low residual stays documented. Admission uses the real
`ssh-keygen -F` locally to find the alias using OpenSSH matching rules without
printing the record. This lookup also accepts OpenSSH wildcard/hash entries;
it does not independently prove that the pin was obtained from a trusted source.
Missing identity, missing alias pin or any incomplete downstream tuple refuses
before the result directory and before SSH/SCP. It does not provision credentials.

```sh
RELAY_HOST=192.0.2.30 \
VPS_A_HOST=192.0.2.10 \
VPS_A_SSH_ALIAS=ubuntu-a \
VPS_A_SSH_KEY=/private/ssh/ubuntu-a.key \
AEGIS_SSH_KNOWN_HOSTS=/private/ssh/known_hosts \
ARTIFACT_DIR=/private/evidence/new-unique-attempt \
scripts/aegis-full-ubuntu-live-drill.sh
```

`RELAY_HOST` is mandatory and has no product default. Supply the relay IPv4
address independently chosen for this authorized attempt; missing or malformed
input refuses before key lookup, evidence creation or SSH/SCP. Only canonical
IPv4 literals are supported here, matching the unchanged IPv4 direct-exemption
and egress-comparison lanes. This input does not discover a relay, authenticate
its authority or verify its egress identity.

The example addresses are documentation placeholders. `VPS_A_HOST` and optional
`VPS_B_HOST` are literal IPv4 addresses used by the existing GRE topology. The
SSH alias does not replace those physical peer addresses. `HostName` explicitly
maps that address to the selected alias; `HostKeyAlias` selects the independently
pinned record at port22. For a downstream host, supply all of `VPS_B_HOST`,
`VPS_B_SSH_ALIAS` and `VPS_B_SSH_KEY` before starting; leaving all three absent
keeps the original optional gateway behavior.

SSH and both SCP directions use `-F /dev/null`, the explicit key, the same private
`UserKnownHostsFile`, empty global host-key sources and
`StrictHostKeyChecking=yes`. They disable password/keyboard authentication,
agent identities and interactive prompting. Existing `~/.ssh/config` aliases,
ProxyCommand and port overrides are deliberately not imported. This command
supports port22 only. An encrypted key needing an interactive passphrase fails
in batch mode; unlock/setup is an operator responsibility outside this drill.
SSH key and known-hosts paths must not contain whitespace, control characters,
quotes, backslashes, `$` or `%`, so OpenSSH cannot split or expand the inspected
pathname into a different file. OpenSSH reopens both paths itself, so the
operator UID changing its own files during one transport call, or a compromised
trusted executable, is outside this metadata check; ordinary SSH still validates the
actual private key and server signature when contacted. A matching public record
alone does not establish independent trust provenance or successful authentication.

Unset legacy `VPS_A_PASS` and `VPS_B_PASS`, even if they are empty. Their presence
causes a static refusal; no password value is read, logged or passed in argv.
There is no sshpass fallback, TOFU, DNS discovery, automatic host-key enrollment
or change to native lane assertions, capture guards, rollback or timing budgets.
The original SSH connection timeout remains10s; SCP's original timing is unchanged.
The original evidence directory lifecycle remains unchanged: choose a new unique
attempt and preserve failures rather than rerunning into the same directory.

A refused input at any later SSH/SCP call stops the whole drill with a non-zero
status: 2, or termination by SIGTERM when the call ran inside a command
substitution or pipeline. No lane verdict, `result.json` or `summary.md` is
written after it, and an empty capture is never graded. The `dns_off` and
`cleanup` lanes, which read empty output as success, also require a successful
capture first: if SIGTERM was already ignored when the drill started, it runs on
only to its next top-level SSH call, and such a lane is PARTIAL, never PASS.
Once the remote lanes have begun, the refusal is logged to stderr
and `commands.log` with a warning that VPS_A may remain in AEGIS wide mode with
a changed client config. The drill never tears down with refused inputs. Restore
safe inputs, then recover as root on VPS_A:

```sh
/tmp/aegis-wide-helpers/aegis-wide-disable.sh
/tmp/aegis-wide-helpers/aegis-gre-gateway-setup.sh teardown
# Restore the saved config if one exists; otherwise set primary = "socks5".
ls /etc/aegis/client/aegis.toml.transport-matrix.bak /etc/aegis/client/aegis.toml.tproxy-gateway.bak
systemctl restart aegis-client
```

If VPS_B was used, run the same GRE teardown there. Compare the host with
`state-BEFORE.txt` in the evidence directory.

[`test-full-ubuntu-live-drill-ssh-contract.sh`](../../scripts/test-full-ubuntu-live-drill-ssh-contract.sh)
loads the complete actual admission/helper prefix and substitutes local command
recorders for ssh/scp/sshpass. It uses the real public-key lookup, synthetic public
pins and inert private-key files to test refusal, argument mapping, both transfer
directions, optional/downstream behavior and error propagation. It also checks
missing/malformed relay refusal and retention of a distinct explicit relay input
through the actual admitted prefix. These controls use synthetic TESTNET inputs;
no fleet default or address lookup is reintroduced. It runs no SSH,
SFTP, remote lane, fleet mutation, packet capture or native route change. Bash4+
and Python3 plus the installed `ssh-keygen` are required; missing dependencies
are an environment failure, not a passing skip. Generated evidence stays private.
On macOS set `AEGIS_SSH_CONTRACT_EVIDENCE` to a new directory under a real path:
the default temporary directory is under the `/var` symlink and its positive
cases are refused by design.

[`test_live_drill_ssh_path_custody.py`](../../scripts/test_live_drill_ssh_path_custody.py)
tests the metadata check itself: links, writable or replaced parents, modes and
hardlinks.
[`test_live_drill_ssh_transport_refusal.py`](../../scripts/test_live_drill_ssh_transport_refusal.py)
runs the actual admission, helpers, `dns_off`/`cleanup` lanes and the whole drill
with local `ssh`/`scp`/`ssh-keygen` recorders. It checks that a refusal inside
`$(...)` or a pipeline stops the drill without a verdict, that each helper
rechecks its own key and `known_hosts`, and that a replaced file is refused.
CI runs both with `python3 -I -B`.

The drill is an operator QA tool and is not shipped, so it may use Python, which
the owner allows only in tests and QA. The parsers contract
[`test-aegis-full-ubuntu-drill-parsers-contract.sh`](../../scripts/test-aegis-full-ubuntu-drill-parsers-contract.sh)
allows exactly one call, the metadata-only `python3 -I -B` check inside
`ssh_private_file_ready`, and fails on any other python in the drill.
[`test_live_drill_python_scope_contract.py`](../../scripts/test_live_drill_python_scope_contract.py)
checks that contract against altered copies of the drill; CI runs both.
This is a command contract, not proof of real key authentication, server trust
provenance, native rollback, target-network privacy or beta acceptance.
