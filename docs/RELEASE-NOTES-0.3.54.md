# Frivane 0.3.54

Frivane is a self-hosted tunnel: you install a server you control and connect your own devices. There is no central service and no account. Programs, packages and commands keep the name `aegis`.

0.3.54 brings Frivane to Windows 11 for the first time, reconnects faster after a network change on every platform, and keeps a server on your own IPv6 home network reachable while protection is on.

## Downloads

- **Windows 11 x64**, new: `Frivane-Windows-0.3.54-x64.zip`. The standard kit, with the Wintun network driver. Secure Boot stays on and Windows test mode is not needed. [Windows guide](platforms/windows/friends-guide-en.md)
- **Windows 11 x64, own Frivane driver (optional, test mode only)**: `Frivane-Windows-0.3.54-x64-own-driver-test-mode.zip` and the driver certificate `frivane-test-mode-driver.cer`. Only for people who want Frivane's own network driver and are ready to turn on Windows test mode themselves. If you are not sure, take the standard kit.
- **Linux** (Ubuntu 24.04, Ubuntu 26.04, Debian 13 and AlmaLinux 9.8; x86_64 and arm64): `.deb`, `.rpm` and `.tar.gz` packages, including the Linux desktop packages `aegis-desktop`.
- **macOS**: `Frivane-macOS-74.zip`. Signed with Developer ID and notarized by Apple.
- **Android 10+** (arm64): `Frivane-Android-0.3.54-r10.apk`. It installs over 0.3.53 as an update; the device keeps its enrolment and needs no new invitation.
- **OpenWrt 25.12 and 24.10** (x86_64 and aarch64_cortex-a53), **preliminary**: `aegis-0.3.54-r1.*.apk` and `aegis_0.3.54-r1_*.ipk`, with the optional LuCI page `luci-app-aegis`. These are test packages, not a release: they are not signed and have so far run only on virtual routers. Do not install them on your main router. [OpenWrt guide](platforms/openwrt/install.en.md)

## Verify

- Windows: `SHA256SUMS-windows` lists the Windows files. The release manifest `windows-release.manifest.json` lists both kits and the driver certificate with their SHA-256 and is signed (`.sig`) with the same Ed25519 release key as the Linux manifests.
  Each kit also has a SHA-256 line of its `manifest.json`, which the tray asks for on install and update:
  - standard kit: `bb6477db50868021b24fe6b402a31c9dd924f53703c31f345de9c835fc165a98`
  - own-driver kit: `5264228b95a8699ee632f47cd1800780906e715fa510ce5e0ccf8bdb0b51cb73`
- Driver certificate `frivane-test-mode-driver.cer` ("Frivane test-mode driver", valid until 15 December 2028):
  - **SHA-1 thumbprint: `a6c1ecaaa907ab5b4e4d307ff95afd3b80950fef`**
  - SHA-256: `47f5bc44b26df8f2017b05304023c38dc7b894af9a0225abfb69bb98e5e1ff59`

  Run `certutil -dump frivane-test-mode-driver.cer` and compare the line "Cert Hash(sha1)" with the thumbprint above. If it does not match, stop and do not trust the certificate.
- Linux: `SHA256SUMS-linux` lists every Linux file. The four release manifests `release.manifest.json`, `release.manifest-aarch64.json`, `client-release.manifest.json` and `client-release.manifest-aarch64.json` are signed (`.sig`) with the Ed25519 release key in `scripts/release-ed25519-public.pem`:
  `openssl pkeyutl -verify -pubin -inkey release-ed25519-public.pem -rawin -in release.manifest.json -sigfile release.manifest.json.sig`
  The same command checks `windows-release.manifest.json` with its `.sig`.
- The desktop manifest `desktop-release.manifest.json` and its signature are part of the release, so the one-line installer `get-frivane.sh` finds every file it downloads.
- macOS and Android: `SHA256SUMS-macos-android`.
- OpenWrt: `SHA256SUMS-openwrt`. A checksum alone does not prove who made a file, and these packages carry no signature.

## Security

Report vulnerabilities privately: **Security → Report a vulnerability** in this repository.

## What is new

### Windows 11 x64

- The client runs as the `aegis-client` Windows service, with the `aegis-tray` icon next to the clock in English, Russian and Spanish. Joining with an invitation, **Own Server…**, update, profile change and removal are all in the tray menu.
- The whole computer goes through the tunnel. The standard kit uses the Wintun network driver from the WireGuard project, shipped unchanged under its licence; the licence text is in the kit.
- While protection is on, traffic does not leave past the tunnel when the connection drops or the service stops or restarts: the network stays closed until the tunnel is back. **Disconnect** returns the normal network.
- After a network address change the tunnel comes back on its own, without restarting the service.
- Each kit carries a `manifest.json`. Its SHA-256 is checked on install and on every update.
- The Frivane programs for Windows are not code-signed yet. Windows SmartScreen may warn about an unknown publisher: if the SHA-256 line matched, click "More info" → "Run anyway".

### Own Frivane driver for Windows (optional, test mode)

A second Windows kit uses Frivane's own network driver instead of Wintun. Microsoft has not signed this driver, so Windows loads it only in test mode.

- You turn test mode on yourself (Secure Boot off, test signing on). The installer never changes how Windows boots. Without test mode it refuses with a clear message and changes nothing.
- The driver is signed with the "Frivane test-mode driver" certificate from this release page. Compare its SHA-1 thumbprint with the one under **Verify** before you trust it.
- Trust the certificate only while you install or update to a new driver, and remove it right after; the tray reminds you. The installed driver keeps working without it, also after a restart. Uninstalling from the tray can remove the certificate for you.
- What test mode costs you, the exact steps and how to undo everything: section "Own driver (test mode)" of the [Windows guide](platforms/windows/friends-guide-en.md).
- Frivane never switches between the two drivers by itself. Moving from the own driver to Wintun goes through removal and the standard kit.

### All platforms

- A network change closes the old relay connections at once, so the client reconnects on the new network without waiting for the old ones.
- The relay lets a device that moved to a new address replace the sessions it left behind on the old one.
- Trying other transports never holds up the traffic you are already sending, and a slow website keeps its connection.
- Large uploads no longer pause between writes.

### Linux

- With whole-device protection on, a Frivane server on the same IPv6 home network keeps reaching the client at its global address, so the connection no longer drops shortly after it starts.
- The optional classic boot protection on Ubuntu 24.04 (`initrd-policy apply --backend classic`) no longer stops with "removal runtime custody refused".

### Android and macOS

- Android: the update number is 10 (`0.1.0-r10`), so the phone accepts 0.3.54 as an update to 0.3.53.
- macOS: build 74.

## What the operator changes

Nothing needs to be configured on the server. Update your servers and clients to get the faster reconnection after a network change.

## Known limits

- **Windows: while protection is on, devices on your local network are blocked**: printers, shared folders, a TV, or a home server reached by its local address. Frivane neither sends that traffic through the tunnel nor lets it go around it. Your own Frivane server stays reachable. Choose **Disconnect** to reach the other devices.
- Windows 10 is not supported. Windows 11 on ARM64 is not part of this release.
- Windows: while protection is on, only your own Frivane server gets an IPv6 neighbour discovery answer at its global address; other devices on the same IPv6 network that ask from a global address get no answer.
- The OpenWrt packages are preliminary, unsigned and tested only on virtual routers.
- AlmaLinux 9.9 is served only by the SOCKS-only client. Whole-device protection and Linux Desktop on AlmaLinux need 9.8.
- The optional WebRTC carrier in the source tree is off by default and is not built into the packages of this release.
- Linux (Ubuntu 24.04, Ubuntu 26.04, Debian 13, AlmaLinux 9.8), macOS, Android and Windows 11 x64 are the clients this release is for; servers run on the listed Linux systems.
