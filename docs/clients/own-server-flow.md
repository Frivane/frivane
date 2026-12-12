# Own server

[English](own-server-flow.md) · [Русский](own-server-flow.ru.md)

Product model: the client and the user's own VPS, with no central AEGIS service.
The project relays are a temporary beta test stand. Below is a source/UI
contract, not a guarantee of delivery or of acceptance of every Android/iOS/Mac
screen. The CA role and the issuing of invitations belong to the VPS owner, not
to the project. See the [self-hosted path](../users/self-hosted.md) and the open
B-13.

Text for a person who sets up the server themselves:
[own-server-user-guide.ru.md](own-server-user-guide.ru.md) (Russian) and
[own-server-user-guide.md](own-server-user-guide.md) (English). The
"Help" item in the "Server" section opens this text in the app's language. No
separate screen and no new form fields are needed for this.

This is a source/UI contract for the `aegis-provision` integration, not proof of
a finished Android/iOS/Mac app. The JNI/C API and `aegis_provision_install_set`
define the connection points; the actual calls, embedded packages, signing and
the installed Mac→VPS path are checked on the exact delivery
(B-06,
B-10,
B-13). Wiping the buffers owned by the
code does not prove that all SSH/UI/OS copies are removed from memory
(B-09).

Do not call `aegis_provision_install` from a thread that already runs Tokio.

## Color and size

Dark theme: background `#0B1220`, cards `#111A2E` and `#17223A`, text `#E6EDF7`,
secondary text `#94A3B8`. Calm state `#2DD4BF`, waiting `#F59E0B`, not connected
`#64748B`, error `#EF4444`. Light theme: background `#F8FAFC`. A destructive
action is `#B91C1C` on a light background and `#EF4444` on a dark one. The
contrast between text and background is at least 4.5. The font is the system
font. Any tappable area is at least 48 dp. Texts exist in Russian and English.

## First screen

Next to "Paste link", "Scan QR" and "Open file" there is a fourth button, "Own
server". It opens a form, not a list of other people's servers. In the macOS
menu the same entry is called "Own server…".

## Form

Fields from top to bottom:

1. Address. A name or IPv4.
2. SSH port. 22 by default.
3. Login.
4. A "Password" / "Key" switch. One of the two, not both at once.
5. In password mode, one hidden field.
6. In key mode, pasting the key text or choosing a file, and a separate
   passphrase field if the key is encrypted.

The button at the bottom: "Install". While the installation runs, the form
cannot be edited.

If the person signed in with a key and sudo on the server asks for a password,
we show `sudo_password_required`: a password login or passwordless sudo is
needed. We do not store the sudo password separately.

## Fingerprint

After the TCP connection and before the password or key is checked, the server
shows its key. The screen shows the full SHA256 fingerprint, for example
`SHA256:…`, and two buttons: "This is my server" and "Cancel". There is no
silent acceptance.

If this address was already confirmed and the fingerprint matches, the screen
does not ask again. If it does not match, this is the `host_key_mismatch` error:
the connection stops, the old fingerprint is not replaced, and the question is
not asked again. A host certificate instead of a key is not accepted
(`host_key_certificate`).

## Installation progress

Five states, one per screen. The code is stable; the caption depends on the
language.

| Code | Russian UI label (translated) | EN |
| --- | --- | --- |
| connecting | Connecting | Connecting |
| checking | Checking the server | Checking the server |
| installing | Installing | Installing |
| configuring | Configuring protection | Configuring protection |
| enrolling | Connecting this device | Connecting this device |

The check, before any changes, looks only for Ubuntu 22.04, 24.04 and 26.04,
Debian 12 and 13, architecture x86_64 or aarch64, systemd, free space, free
relay and enrollment ports, openssl and python3. The core reads the architecture
with `uname -m` before writing any files. `amd64` is x86_64, `arm64` is aarch64.
The package of that architecture is taken from the set. If there is none, the
code is `arch_unsupported` and nothing is written to the server. A refusal is
one clear error, without a partial installation.

Debian genericcloud (12 and 13) does not contain nftables. If the server has no
`nft`, no UFW and no firewalld, and the kernel answers that there are no filter
tables at all (as in the Debian 13 cloud image; the signed server program asks,
read-only), the installer, after this check and before downloading the package,
installs `nftables` through the apt of this VPS (`DEBIAN_FRONTEND=noninteractive`,
without recommends). The stage in the installer log is `packages`. If apt cannot
install the package, the code is `packages_unavailable` and no AEGIS files are
written. In all other cases apt is not called: the code is
`packages_unavailable`, and the administrator installs the `nftables` package.
Acceptance in the `nft` table does not cancel a later UFW filter. When UFW is
enabled, the app adds its ports to the UFW rules and does not install its own
block. The filter unit runs after `ufw.service`. A disabled UFW is not enabled.
An enabled UFW with a file that is not in iptables-restore format gives a
refusal that tells the user to run `ufw disable`. Distribution packages are not
removed when AEGIS rolls back: they belong to the system, not to the
installation journal. In an offline lab, apt looks at pre-verified packages, not
at the network.

The contract provides for x86_64/aarch64 packages and an Ed25519/SHA check
before sending, but does not prove that they are already present in every
platform delivery. An actual inventory of the signed artifact set is needed
(B-05,
B-10).

A repeated run, when an own server is already installed, asks: update or use as
is. An update replaces the program and keeps the CA and the device registry.
Using as is keeps the program and the CA, and only issues a new invitation.
Nothing is erased silently. Someone else's AEGIS (`aegis-server.service` and
other units not from `aegis-own-*`) is not touched: the error is
`unmanaged_install`.

If the installation breaks off in the middle, the core rolls back the units, the
`inet aegis_own` table and the directories `/var/lib/aegis-own`,
`/etc/aegis-own`, `/opt/aegis-own`. The next run sees a clean machine. An
unfinished trace without a state file is rolled back by itself, without a
question.

## Errors

The error code is stable. The human phrase is taken from `aegis-provision` in
the selected language. The error text never contains the password, key,
passphrase or invitation.

Common codes: `empty_host`, `bad_port`, `empty_user`, `auth_missing`,
`auth_ambiguous`, `key_invalid`, `key_encrypted`, `key_passphrase`,
`auth_failed`, `sudo_required`, `sudo_password_required`, `os_unsupported`,
`arch_unsupported`, `systemd_required`, `disk_full`, `port_busy`,
`packages_unavailable`, `package_signature`, `existing_choice_required`,
`unmanaged_install`, `host_key_unconfirmed`, `host_key_mismatch`. The full table
of all codes from `aegis-provision/src/error.rs`, the phrase from `text.rs` and
what the person should do is in the help.

## Settings, the "Server" section

The section is visible when the device is on its own server.

- "Update server" asks for SSH again and installs the new program without
  changing the CA.
- "Invite device" asks for SSH again and issues one invitation. SSH access is
  not stored between invitations. The core returns the invitation in the call
  result and erases the copy on the server. The screen shows this text or file to
  the person before the result is cleared. After build 58, the macOS window
  assembles an `.aegis-invite` from the result during installation, checks it as
  a chosen file and immediately starts joining this Mac; for "Invite device" it
  saves the file in "Downloads". Build 58 wiped the invitation.
- "Delete server" requires a separate confirmation and only then removes the
  units, the screen and the directories. The first tap deletes nothing. By then
  the password has already been wiped, so the SSH form stays on the screen, and
  the second tap ("Delete server now") sends the access typed again. Without a
  password or key the core returns `auth_missing` and does not touch the server.
  After build 58, the macOS window opens the SSH form with a "Delete server now"
  button on the first tap; the buttons of the "Server" section and the form are
  never on the screen together. Build 58 hid the fields in the "Server" phase.
- "Help" opens the user help in the app's language. The install, update, invite
  and delete buttons do not change.

A separate narrow right to invite/revoke through the CA remains an option for
the future; the current contract requires SSH typed again. This is not a
guarantee against reading memory or against compromise of the local app by
another process (B-09).

## What is installed on the VPS

The relay listens on the chosen port (443 by default) as the user
`aegis-own-relay`. The CA listens on the enrollment port (9445 by default) as
root: the CA key and the registry lock are read only by the owner, and
`secret_file` does not give them to the group. The relay has its own copy of the
server key; it does not have the CA key. Both keys are ECDSA P-256. The device
profile is `aegis_device_bundle_v4`: the same fields as v3, plus
`relay_endpoints` with one entry that matches `relay_server` and
`outer_server_name`. Four public files — `bundle.json`, `outer-ca.pem`,
`inner-ca.pem`, `device-ca.pem` — carry this profile and the same CA
certificate. The old v3 parsing in the Linux and Android clients has not been
removed: an already issued v3 is still accepted, and a new installation issues
v4. The default mode is `full-wide-tun`. TLS names: `relay.own.aegis.invalid`,
`inner.own.aegis.invalid`, `enroll.own.aegis.invalid`. The profile records the
IPv4 the phone will use to dial the server.

When UFW is enabled, UFW decides. The `inet aegis_own` table is not installed,
its own SSH is not opened, and other TCP is not closed: in UFW, both ACCEPT and
a DROP at the start of the chain are final and override the administrator's
permissions. Before writing, the installer checks that UFW already lets in the
SSH port of this session from the client's address. If not, it stops before any
write and says "run `ufw allow <port>/tcp`". It itself asks UFW to let through
only the relay and enrollment ports, with an `aegis-own` mark in `user.rules`
and `user6.rules`. Removal takes off only this block.

When UFW is disabled or not installed, the `nft` screen `inet aegis_own` lets
through only TCP to the port on which sshd accepted this session, and to the
relay and enrollment ports. If there is forwarding in front of the server, this
port may differ from the port in the form. UDP, including DHCP, is not closed.
The machine's local address can still reach its own service ports. After a
reboot, the same rules file is brought up by `aegis-own-firewall.service`. This
is a separate unit, not an include in `/etc/nftables.conf`: the distribution
file starts with `flush ruleset` and belongs to the nftables package. The unit
loads only the `aegis_own` table and does not close the SSH port recorded in it.
UFW files are not changed in this mode.

When UFW is disabled or not installed, the `nft` screen `inet aegis_own` lets
through only TCP to the port on which sshd accepted this session, and to the
relay and enrollment ports. If there is forwarding in front of the server, this
port may differ from the port in the form. UDP, including DHCP, is not closed.
The machine's local address can still reach its own service ports. After a
reboot, the same rules file is brought up by `aegis-own-firewall.service`. This
is a separate unit, not an include in `/etc/nftables.conf`: the distribution
file starts with `flush ruleset` and belongs to the nftables package. The unit
loads only the `aegis_own` table and does not close the SSH port recorded in it.
UFW files are not changed in this mode.

The built `aegis-server` of this build, stripped of debug symbols, takes
15 841 512 bytes on Linux x86_64 and 13 357 552 on Linux aarch64. Both require
no newer than GLIBC_2.34. The signed package (`AEGISOWN1`) is 15 898 861 and
13 414 902 bytes, both below the 80 MiB threshold. gzip -9 compresses them to
6 363 530 and 5 984 856 bytes. The signature is checked before the download. The
owner's private signing key is not in the repository. The lab key of this check
lives only on the build machine, mode 0600, and is not part of the release.

The package architecture is the VPS architecture, not the phone's. An arm64
phone installs the server on both a regular x86_64 and an aarch64 VPS, so the
app carries both signed packages. Android puts gzip -9 in `assets` under the
names `own/x86_64.aegispack` and `own/aarch64.aegispack`: the Android build
unpacks a file with the `.gz` suffix, so the compressed bytes have a different
suffix, and it is marked as already compressed so that the APK zip does not
compress it a second time. The build checks the sha256 of the raw package before
writing and after reading the gzip. The two packages must be exactly x86_64 and
aarch64 with one `installer_sha256`. The phone checks the signature of both
before the call. After login, the core of `install_set` reads `uname -m`
(`amd64` is x86_64, `arm64` is aarch64) and, before writing, checks the
signature and sha256 of only the selected package. If there is no package for
this architecture, the result is `arch_unsupported` and no file is written. The
old single-package call is unchanged: the package must match the server's
architecture. The bytes go from assets into memory, without a copy on the
phone's disk. A release accepts only packages signed with the owner's key: the
public verification key must be in the repository, and the private one stays
with the owner. The lab key is not part of the release, and the release does not
accept it. While there are no owner packages, the release build refuses. Debug
embeds a separate lab key. The resulting debug APK is 56 885 641 bytes; the two
stored gzip packages inside it take 12 348 386 bytes. iOS and macOS also carry
both packages and call `install_set`.

The sizes in the previous paragraph are a saved legacy example, not an inventory
of the current RC. The source API can accept two packages and choose the VPS
architecture; this does not confirm that every Android/iOS/macOS artifact
already contains both or has passed an installed cycle. Check the real
signatures, contents and legal/SBOM of the exact delivery
(B-05,
B-06,
B-10).
