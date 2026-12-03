# Your AEGIS server

Checked against source on 2 December 2026. [Русский](server-guide.ru.md) ·
[Install a client](client-guide.en.md).
AEGIS runs on your VPS; there is no central account or required project relay.
This is the controlled-beta procedure, not a stable-release announcement.

## 1. Prepare a VPS

The installer accepts exactly **Ubuntu 22.04, 24.04, 26.04; Debian 12, 13**
(`ID`/`VERSION_ID`, not derivatives), on **x86_64 or aarch64**. It requires
systemd, openssl, python3, IPv4 reachability, SSH and root or sudo access.
Free space on `/` must be at least **max(1 GiB, three times the package size
+ 256 MiB)**. The preflight does not set a RAM minimum. Use a fresh VPS and
keep the provider console available. See [the source preflight](../../aegis-provision/src/preflight.rs).

Allow inbound your SSH TCP port (normally 22), **TCP 443**, and **UDP 443**
for the default QUIC profile. A `tcp-only` installation needs no UDP 443.
New installations carry enrollment and renewal through TCP 443;
**127.0.0.1:9445 is private: do not open it in the provider firewall**.
Legacy installations can still expose TCP 9445: migrate their profile before
closing it. The installer cannot change the provider's firewall. An existing
UFW must already allow your SSH session; the installer preserves unrelated rules.

## 2. Obtain trusted software

Obtain the administrator's verified release delivery: `aegis-provision` for
your administrative computer, an `own-server-ARCH.aegis` package for the VPS,
and `own-server.pub` (64 hex characters). Use the delivery's independently
approved hashes/signatures and source identity, not a checksum from an unknown
download alongside that download. The Mac app also carries signed packages;
its [Own Server window](../platforms/macos/own-server-guide-ru.md) is an alternative interface.

The [compiled roster](../../aegis-own-server-policy/src/release_keys.rs) contains
one Ed25519 public key. Its SHA-256 key ID is
`1b16de3ea75bb78aa15ab39ea0727194bf99d59cf1c721c45c9c57b41171e0fa`.
This is the **package key**, not an SSH or TLS fingerprint. A supplied `.pub`
cannot add trust. Before connecting, run:

```sh
aegis-provision release-gate --package /trusted/own-server-ARCH.aegis --pub /trusted/own-server.pub
```

Stop if the gate fails or no matching approved delivery is available. There
is no general public server-package download selected by this guide; ask the
release administrator for the exact delivery. Generating your own signing key
does not authorize installation by an ordinary build.

## 3. Install and obtain the first invitation

Run the following in **Bash on the administrative computer**. Replace paths,
`ARCH`, SSH login and the fingerprint placeholder. Use a fresh private directory.
Get the VPS's **SSH host-key fingerprint from the provider console first**.
The CLI must compare that value during SSH, before remote installation; never
accept an unexplained changed key.

Choose the profile once: `full-wide-tun` for desktop/phone apps and system-wide
Linux; `socks-only` for the per-application Linux CLI route. A bundle fixes this
choice; changing a client setting does not convert it to the other profile.

```bash
umask 077
PRIVATE="$HOME/aegis-own-device-1"
mkdir -m 700 "$PRIVATE"
MODE=full-wide-tun
SSH=(--host vps.example.org --user owner
  --identity-file /absolute/private/vps-login.key
  --fingerprint 'SHA256:REPLACE_WITH_CONSOLE_VERIFIED_FINGERPRINT'
  --state-dir "$PRIVATE/ssh-state")
aegis-provision install "${SSH[@]}" \
  --package /trusted/own-server-ARCH.aegis --pubkey /trusted/own-server.pub \
  --device-id laptop-a --product-mode "$MODE" --out-dir "$PRIVATE/first-device"
```

The example uses a key and passwordless sudo (or root). For an encrypted SSH
key add `--passphrase-file /absolute/private/passphrase`; for password login
replace the key option with `--password-file /absolute/private/password`.
The latter also supplies password-requiring sudo. Keep those files 0600;
never put their contents in command arguments. To deliberately select TCP only,
add `--carriers tcp-only` on the first install. The default is QUIC with TCP fallback.

Check that the reported fingerprint equals the console-verified value. A
successful operation saves the pin under `ssh-state`. It also creates locally:

| Under `first-device/` | Contents / fresh Unix permissions |
| --- | --- |
| `bundle/bundle.json`, `bundle/outer-ca.pem`, `bundle/inner-ca.pem`, `bundle/device-ca.pem` | Public profile and CA certificates; 0600 with the umask above |
| `invitation` | Single-use token; 0600 |
| `device.aegis-invite` | Same token, device ID and four bundle files, packaged for apps; 0600 in this source revision |
| `result.json` | Public operation metadata, no token; 0600 with the umask above |

The output directory and its bundle directory are 0700 with this umask. Public
files request mode 0644 in source; umask 077 narrows new files to 0600. Use a new output directory, never existing files or
symlinks. Standard output does not print the token. Older provision binaries
may lack `device.aegis-invite`: use a compatible updated binary, not a text editor
or an improvised converter. Transfer only that device's invitation file to an
app, or its bundle plus raw `invitation` to the CLI, using your authenticated
private channel. Invitations last 24 hours and work once. Remove spare token
copies after successful enrollment. Keep SSH and server CA private keys off clients.
Continue with the [client guide](client-guide.en.md).

## 4. Invite more devices

In the same Bash session, choose a **different device ID and output directory**:

```bash
aegis-provision invite "${SSH[@]}" \
  --package /trusted/own-server-ARCH.aegis --pubkey /trusted/own-server.pub \
  --device-id phone-b --product-mode "$MODE" --out-dir "$PRIVATE/second-device"
```

The same files appear there. Each device creates its own private key during
enrollment. Never share an enrolled identity. Invite requires owner SSH again;
the server receives the token hash, not the bearer token.

## 5. Revoke a device or cancel its unused invitation

```bash
aegis-provision devices "${SSH[@]}"
aegis-provision revoke-device "${SSH[@]}" --device-id phone-b
aegis-provision devices "${SSH[@]}"
```

Confirm the ID before revoking. The action permanently cancels that ID's
unused invitation and revokes an enrolled device. To invite it again, use a
new ID. A durable revoke is not proof that a particular live session has closed:
read `live_sessions_confirmed` in the reply. A dropped SSH reply can follow an
already committed action; inspect the state before deciding what to repeat.

## 6. Check certificates and renewal

```bash
aegis-provision status "${SSH[@]}"
```

Read each role's expiry, `seconds_left`, state and renewal deadlines. Current
policy warns for CA at 180 days (critical 120 days); for a server leaf at the
smaller of 20% of its lifetime or 30 days (critical: 10% or 14 days).
Installation/invitation configures `aegis-own-leaf-renewal.timer`: it checks
after boot and every six hours, renewing the common public leaf at two-thirds
of its lifetime. This is not CA rotation. A binary update alone does not extend a CA.

From a verified VPS console/root session, check or retry the installed job:

```sh
systemctl status aegis-own-leaf-renewal.timer aegis-own-leaf-renewal.service
/opt/aegis-own/bin/aegis-server own-server renew-leaf
/opt/aegis-own/bin/aegis-server own-server status
```

A oneshot service can be inactive after a successful run. `renewed=false` can
mean renewal is not due. Expired leaves require explicit owner recovery;
expired/expiring CAs and legacy split-certificate layouts need the
[rotation/recovery procedure](../design/own-server-cert-rotation.md). Keep TLS
verification enabled and the clock correct. Devices renew their own certificates
through the authenticated enrollment channel; retain their identity and bundle.

## 7. Update the server

Obtain the next approved package/key, run its `release-gate` as above, then:

```bash
aegis-provision install "${SSH[@]}" --existing update \
  --package /trusted/next/own-server-ARCH.aegis --pubkey /trusted/next/own-server.pub \
  --device-id laptop-next --product-mode "$MODE" --out-dir "$PRIVATE/after-update"
aegis-provision status "${SSH[@]}"
```

Update preserves authority, enrolled devices and the existing profile. It also
issues an invitation; protect/cancel it if unused. Package security floors
refuse rollback. A profile change or legacy-state adoption needs explicit
review; do not delete the floor, registry or update journal to force it.

## 8. Remove the server

This disconnects **every device** and deletes the server authority/registry:

```bash
aegis-provision remove "${SSH[@]}" --confirm-remove
```

It removes AEGIS services, owned firewall entries, `/opt/aegis-own`,
`/etc/aegis-own`, `/var/lib/aegis-own` and its service account. SSH and system
packages remain; package anti-rollback state is retained. Read cleanup warnings
and check through the provider console before disposing of the VPS. Remove
clients separately using the client guide.

## Errors and current limits

| Code | Action |
| --- | --- |
| `host_key_unconfirmed`, `host_key_mismatch` | Compare with the provider console; stop on an unexplained mismatch. |
| `auth_failed`, `sudo_required`, `sudo_password_required` | Correct SSH/sudo access; do not put passwords inline. |
| `os_unsupported`, `arch_unsupported`, `systemd_required` | Use the exact supported OS/architecture and systemd. |
| `disk_full`, `tool_missing`, `packages_unavailable`, `port_busy` | Resolve disk/packages or port ownership on the VPS, then retry. |
| `package_invalid`, `package_signature`, `package_arch` | Obtain the correct trusted delivery; never bypass signature admission. |
| `ufw_ssh_not_allowed` | Fix the specific SSH allowance from the console before retrying. |
| `busy`, `commit_timeout` | Wait up to ten minutes, inspect state; the earlier operation may still finish. |
| `commit_applied`, `enroll_failed` | Server may already exist; inspect it and explicitly request a fresh invitation if necessary. |
| `update_profile_changed`, `update_registry_incompatible`, `legacy_journal` | Preserve state/backups; use the reviewed update recovery, not a forced retry. |
| `rollback_failed`, `state_recovery_failed`, `remote_failed` | Keep the exact code/detail, resolve its named step via console; do not reset security state. |

[Full error reference](../clients/own-server-user-guide.en.md#error-codes).
Not yet released as a stable product: the final signed delivery and exact-build
platform acceptance remain subject to [B-02/B-05/B-06/B-13](../operations/beta-exit-roadmap.md).
There is no installer support for other server OSes, 32-bit/IPv6-only VPSes,
automatic provider firewall configuration or automatic CA rotation. Source and
historical tests do not promise service availability or censorship bypass.
