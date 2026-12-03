# Your VPS → invite your devices → connect the client

> Superseded entry point, retained for existing links. Start with the
> [server guide](server-guide.en.md) ([RU](server-guide.ru.md)) and
> [client guide](client-guide.en.md) ([RU](client-guide.ru.md)).

**No central AEGIS service.** The product is a client and a server on **your
VPS**, administered by you. Project relays are a temporary beta test stand;
they are neither a hosted offering nor a required bootstrap/enrollment hop.
There is no promise of their availability. Do not reuse test-stand credentials
or copy its private CA/registry as your server's identity.

This guide follows the commands that exist in the source. It is not a finished
one-click release. Exact signed-build acceptance is still required; see
[profile limits](../architecture/profile-limits.md). Run one command at a time
and stop on any refusal. The original writing of this page was source-only;
that historical scope does not describe subsequent lab runs or current acceptance.

## 0. Obtain software and your own management access

You need a compatible trusted `aegis-provision` and `aegis-client`, a signed
own-server package for your VPS architecture, and its independently trusted
Ed25519 public key. Binary/software distribution is not a central runtime
service. A checksum/signature generated *after* receiving an untrusted binary
does not authenticate that binary. The compiled release-key list contains one
key, SHA-256 `1b16de3ea75bb78aa15ab39ea0727194bf99d59cf1c721c45c9c57b41171e0fa`.
Use the ordinary binary's `release-gate` and an approved matching package. See
[Check a developer-built server package](#check-a-developer-built-server-package).

### What to prepare

The installer source recognizes Ubuntu 22.04/24.04/26.04 and Debian 12/13 VPS hosts,
x86_64 or aarch64. This is a preflight allowlist, not accepted compatibility for
every hosting image. You supply IPv4 reachability, SSH, systemd/openssl/python3,
adequate disk space and the hosting firewall policy. Follow the exact
[own-server requirements](../clients/own-server-user-guide.en.md#what-to-prepare).
Keep an independent console or recovery route, and try the procedure on a server
you can afford to reinstall.

Ports on a new server:

- TCP 443 is public. It carries relay traffic, enrollment and renewal.
- UDP 443 is also public when the profile offers QUIC, the default of a new
  installation. `--carriers tcp-only` does not open it.
- The enrollment authority listens on `127.0.0.1:9445`. Do not open port 9445.
- The SSH port you use stays open.

A server installed before enrollment moved to the relay port keeps its earlier
layout with public TCP 9445 until you migrate it. Do not close that port by hand.

### Create a private working directory

Create a **fresh** private working parent on the administrative/client machine:

```sh
umask 077
PRIVATE="$HOME/aegis-selfhosted-device-1"
mkdir -m 700 "$PRIVATE"
```

Do not reuse that name if it already exists. Keep SSH keys/passphrases and
outcomes out of shared logs, tickets and command arguments. Obtain the VPS
host-key fingerprint from its hosting console or an already authenticated
management channel. The fingerprint is public verification data, not a password.
`--identity-file` below is an existing private SSH key. For an encrypted key,
use the CLI's private `--passphrase-file`; for password login use
`--password-file`. Never supply a password/token as an inline option value.

### Check a developer-built server package

This developer path does not approve a release. First
obtain a trusted/reviewed Linux server ELF for the VPS architecture; a macOS
host binary is not a Linux server. Keep the signing private key local:

```sh
aegis-provision keygen --private "$PRIVATE/package-signing.key" --public "$PRIVATE/own-server.pub"
aegis-provision pack --build-number 1 --server /trusted/linux-x86_64/aegis-server --arch x86_64 \
  --key "$PRIVATE/package-signing.key" --pub "$PRIVATE/own-server.pub" \
  --output "$PRIVATE/own-server-x86_64.aegis"
aegis-provision verify --package "$PRIVATE/own-server-x86_64.aegis" --pub "$PRIVATE/own-server.pub"
```

The commands above exercise developer package signing and verification locally.
A new key does not authorize installation by the standard client. The
[package policy](../../aegis-own-server-policy/README.md) requires compiled
release authority; raw `verify` alone does not establish that authority.

## 1. Install on your VPS and issue the first device invitation

Example for your x86_64 VPS and a basic per-application SOCKS profile:

```sh
aegis-provision install --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:REPLACE_WITH_VERIFIED_VPS_FINGERPRINT' \
  --state-dir "$PRIVATE/ssh-state" \
  --package /trusted/own-server-x86_64.aegis --pubkey /trusted/own-server.pub \
  --device-id laptop-a --product-mode socks-only --carriers tcp-only \
  --out-dir "$PRIVATE/first-device"
```

Replace the host, login, public fingerprint and package/key paths with your
verified inputs. The example is deliberately not a usable credential. Use the package and key authorized for that client build. A second `--package` may offer the other VPS architecture. A refused
preflight or signature is not permission to force an incompatible package.

The VPS installer creates the user's relay/authority, roots and registry; it
does not contact a project enrollment service. Your hosting firewall and SSH/sudo
policy must permit the ports listed under [What to prepare](#what-to-prepare).
Without `--carriers`, a new server offers QUIC first and HTTP/2 over TCP as its
fallback. The example chooses `tcp-only`. Do not switch carriers to work around
a refusal.

On success, the existing CLI writes:

```text
first-device/bundle/bundle.json
first-device/bundle/outer-ca.pem
first-device/bundle/inner-ca.pem
first-device/bundle/device-ca.pem
first-device/invitation          private token file, mode 0600 on fresh Unix output
first-device/device.aegis-invite  private app envelope, mode 0600 in the current source
first-device/result.json         metadata, no invitation token
```

Standard output reports metadata and the output path, not the invitation. Use a fresh output
directory under your private parent; do not pre-create permissive files or
symlinks there. If the client is on another device, transfer its four-file
bundle plus its private invitation through your own authenticated channel.
Do not send the package-signing key or VPS authority key to that device.

## 2. Enroll and connect that client

For the basic CLI path on the device holding the transferred files:

On another device, first create its own fresh private parent and set PRIVATE
to that local path. Place only its `first-device/bundle` and private invitation
under it; keep SSH administration state and package-signing keys on the
administrative machine. The following shell examples are Unix source/CLI
procedures; system-wide installation uses the platform-specific guides linked below.

```sh
aegis-provision enroll-local --client-bin /trusted/aegis-client \
  --bundle-dir "$PRIVATE/first-device/bundle" \
  --identity-dir "$PRIVATE/client-identity" --config-dir "$PRIVATE/client-config" \
  --invitation "$PRIVATE/first-device/invitation" --device-id laptop-a
/trusted/aegis-client --config "$PRIVATE/client-config/client.toml" --validate-config
/trusted/aegis-client --config "$PRIVATE/client-config/client.toml"
```

This helper invokes the existing device prepare → bundle-inspect → redeem →
bundle-render sequence. The client key is created locally. Enrollment talks to
the authority declared by **your own VPS bundle**, not to the project. A
successful enroll removes its local invitation file; a failed/pending exchange
needs the documented authenticated resume procedure, not repeated fresh key
creation. Config/bundle and installed-client ownership rules are mandatory.

Use only applications explicitly configured for the resulting local SOCKS
listener; this does not install a system-wide tunnel. Local proxy credentials
stay in their private configuration/credential store: installers do not print
passwords. Use a trusted local editor/credential UI, not logs or a secret in a
curl/process argument. A running client does not by itself prove packet, DNS or
carrier behavior on your network.

For a system-wide client use the **platform-specific** approved profile and
installation procedure, not this foreground SOCKS example:
[Linux](linux/install.md) or [macOS](../platforms/macos/install-and-enable.md). Windows is not included in this release. Do not reuse user-owned
CLI identity paths as root/service credentials, and do not bypass the bootstrap,
guard, signing or DNS checks to make a refused installation proceed.

## 3. Add your other devices and keep control of your server

Issue a different one-time invitation and fresh output for each device:

```sh
aegis-provision invite --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:REPLACE_WITH_VERIFIED_VPS_FINGERPRINT' \
  --state-dir "$PRIVATE/ssh-state" \
  --package /trusted/own-server-x86_64.aegis --pubkey /trusted/own-server.pub \
  --device-id tablet-b --product-mode socks-only --out-dir "$PRIVATE/tablet-b"
```

This reuses your installed authority; it is not an AEGIS account invitation.
Use a compatible package and the installed server's actual profile/offer.
Transfer only that device's bundle/invitation, then enroll with that device ID.
Never clone one device's private identity to another. Keep your authority data,
pin/renewal records, recovery material and backups private. Revocation,
updates and explicit server removal are your administrative responsibilities;
the [own-server flow](../clients/own-server-user-guide.en.md) and
[server lifecycle guide](../clients/own-server-lifecycle.md) describe
the source contracts. No project operator performs them for you.

Optional CDN/fronting requires **your** provider account/domain and its own
trust/configuration; it is not needed for the direct own-VPS route above and
does not guarantee reachability. External hosting, OS repositories and optional
public resolvers remain third-party dependencies, not a central AEGIS service.

## What this guide does not settle

| Topic | Boundary |
| --- | --- |
| Getting trustworthy software | You need trusted packages, keys and client binaries. No command here approves a release. |
| New VPS to an installed platform client | These steps follow the source. They are not an end-to-end test on real systems. Mac, Windows and mobile clients, and system-wide traffic capture, have separate procedures. |
| Reachability and renewal | Check your public ports, certificate lifetimes and carriers on your own server. No project server acts as a fallback. |
| File permissions | Fresh invitation and output files use mode 0600. Some root-owned runtime configuration deliberately uses 0640 with a service group; do not change it blindly. |
| Privacy | Self-hosting does not hide traffic from your VPS or its provider. It does not make sessions indistinguishable from a browser, and DNS leak protection has not been established. |
| Release | No stable release exists. |
