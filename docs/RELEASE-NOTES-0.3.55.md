# Frivane 0.3.55

Frivane is a self-hosted tunnel: you install a server you control and connect your own devices. There is no central service and no account.

0.3.55 gives the Linux and OpenWrt packages the Frivane name, protects the inner device channel with a hybrid post-quantum key exchange, shows every protocol switch with its local time in the connection feed, and hardens the server against unauthenticated probes.

## Downloads

- **Linux** (Ubuntu 24.04, Ubuntu 26.04, Debian 13 and AlmaLinux 9.8; x86_64 and arm64): `.deb`, `.rpm` and `.tar.gz` packages, now named `frivane`, `frivane-client`, `frivane-server` and `frivane-desktop`. Coming from 0.3.54? Run the same installer command again (see **Upgrading from 0.3.54**).
- **macOS**: `Frivane-macOS-75.zip`. Signed with Developer ID and notarized by Apple.
- **Android 10+** (arm64): `Frivane-Android-0.3.55-r11.apk`. It installs over 0.3.54 as an update; the device keeps its enrolment and needs no new invitation.
- **Windows 11 x64**: `Frivane-Windows-0.3.55-x64.zip`, the standard kit with the Wintun network driver. Secure Boot stays on and Windows test mode is not needed. [Windows guide](platforms/windows/friends-guide-en.md)
- **Windows 11 x64, own Frivane driver (optional, test mode only)**: `Frivane-Windows-0.3.55-x64-own-driver-test-mode.zip` and the driver certificate `frivane-test-mode-driver.cer`. Only for people who want Frivane's own network driver and are ready to turn on Windows test mode themselves. If you are not sure, take the standard kit.
- **OpenWrt 25.12 and 24.10** (x86_64 and aarch64_cortex-a53), **preliminary**: `frivane-0.3.55-r1.*.apk` and `frivane_0.3.55-r1_*.ipk`, the optional LuCI page `luci-app-frivane`, and four transition packages `frivane-transition-0.3.55-r0.*.apk` and `frivane-transition_0.3.55-r0_*.ipk` for routers that run 0.3.54. These are test packages, not a release: they are not signed and have so far run only on virtual routers. Do not install them on your main router. [OpenWrt guide](platforms/openwrt/install.en.md)

## Verify

- Linux: `SHA256SUMS-linux` lists every Linux file. The four release manifests `release.manifest.json`, `release.manifest-aarch64.json`, `client-release.manifest.json` and `client-release.manifest-aarch64.json` are signed (`.sig`) with the Ed25519 release key in `scripts/release-ed25519-public.pem`:
  `openssl pkeyutl -verify -pubin -inkey release-ed25519-public.pem -rawin -in release.manifest.json -sigfile release.manifest.json.sig`
  The same command checks `desktop-release.manifest.json` and `windows-release.manifest.json` with their `.sig`.
- The desktop manifest `desktop-release.manifest.json` and its signature are part of the release, so the one-line installer `get-frivane.sh` finds every file it downloads.
- macOS and Android: `SHA256SUMS-macos-android`.
- Windows: `SHA256SUMS-windows` lists the Windows files. The release manifest `windows-release.manifest.json` lists both kits and the driver certificate with their SHA-256 and is signed (`.sig`) with the same Ed25519 release key.
  Each kit also has a SHA-256 line of its `manifest.json`, which the tray asks for on install and update:
  - standard kit: `46c353f0466457f107f84269c19a6b40e3f12a74f31fa5e2d88b62f738c5225f`
  - own-driver kit: `266d17ce0f867f509af505ec8c5ad40e61a5407104a1193d9be278b47ba77ec7`
- Driver certificate `frivane-test-mode-driver.cer` ("Frivane test-mode driver", valid until 15 December 2028), the same certificate as in 0.3.54:
  - **SHA-1 thumbprint: `a6c1ecaaa907ab5b4e4d307ff95afd3b80950fef`**
  - SHA-256: `47f5bc44b26df8f2017b05304023c38dc7b894af9a0225abfb69bb98e5e1ff59`

  Run `certutil -dump frivane-test-mode-driver.cer` and compare the line "Cert Hash(sha1)" with the thumbprint above. If it does not match, stop and do not trust the certificate.
- OpenWrt: `SHA256SUMS-openwrt` lists all ten OpenWrt files. A checksum alone does not prove who made a file, and these packages carry no signature.

## Security

Report vulnerabilities privately: **Security → Report a vulnerability** in this repository.

## What is new

### The Frivane name on Linux and OpenWrt

| 0.3.54 | 0.3.55 | Platform |
| --- | --- | --- |
| `aegis` | `frivane` | Combined DEB and OpenWrt |
| `aegis-client` | `frivane-client` | DEB and RPM |
| `aegis-server` | `frivane-server` | DEB and RPM |
| `aegis-desktop` | `frivane-desktop` | DEB and RPM |
| `luci-app-aegis` | `luci-app-frivane` | OpenWrt |

- The Linux desktop menu and window title show **Frivane**.
- On Linux, `frivane-client --version` and `frivane-server --version` work, and `frivane-desktop` opens Linux Desktop. Scripts that use the old `aegis` commands keep working.
- Configuration stays in `/etc/aegis` and `/var/lib/aegis`, and the systemd units keep their names, including `aegis-client.service` and `aegis-server.service`.

### Upgrading from 0.3.54

- Run the same installer command again:
  `curl -fsSL https://github.com/Frivane/frivane/releases/latest/download/get-frivane.sh | sudo bash`
  An enrolled device prints `Updated to 0.3.55` and needs no new invitation.
- Downloaded packages: put only the matching 0.3.55 client and desktop files for your distribution and architecture in a new directory and run `sudo apt install ./frivane-client*.deb ./frivane-desktop*.deb` on Ubuntu or Debian, or `sudo dnf install ./frivane-*.rpm` on AlmaLinux. Leave the old packages installed: the package manager replaces the old names in one transaction. Keep `/etc/aegis` and `/var/lib/aegis` in place.
- Servers: install the matching `frivane-server` file with the same package manager. Upgrade all installed roles together.
- OpenWrt: the 0.3.54 updater accepts only a package named `aegis`, so install the transition package first, then the renamed package and, if you use it, the LuCI page. The UCI configuration stays at `/etc/config/aegis`. Commands and the service restart: [OpenWrt guide, upgrade and removal](platforms/openwrt/install.en.md#upgrade-and-removal).

### Hybrid post-quantum inner channel

- The inner TLS 1.3 channel between a device and its server now carries application data only after a hybrid X25519MLKEM768 key exchange, which combines X25519 with ML-KEM-768. New sessions are protected against record-now-decrypt-later: traffic recorded today cannot be decrypted later by breaking X25519 alone.
- The same rule covers enrolment, certificate renewal, group connections between servers and the private signalling channel.
- The outer browser-like connection is unchanged, so the tunnel looks the same on the network as before.
- X.509 certificates and the TLS certificate signatures remain classical in this release. Frivane 0.3.55 is not fully post-quantum: the key exchange is hybrid, the identities are not yet.

### Connection feed with protocol switches

- The connection screen of Linux Desktop, the Android app, the macOS menu app and the Windows tray shows which protocol the client chose and every switch to another one, with the local time (HH:MM:SS) and, when known, the reason: timeout, blocked, cooldown, refused, reset or slow.
- The feed also stays visible with private logs on. It keeps the last 50 events in memory only and never writes them to logs, diagnostics or shared reports.

### Stronger server against unauthenticated probes

- Before a device or token is verified, the QUIC server allows only four streams of each type and 256 KiB in each direction, and an HTTP/3 header section is limited to 16 KiB. Full limits apply only after admission.
- On a group server, an unknown device key and a connection without a certificate get the same ordinary HTTP/3 page after the same minimum delay, and the failed attempt is counted. Only a key revoked in the signed device list gets an explicit refusal.
- A peer refused for its key exchange is handled the same way whether it stays silent or sends data, so probes see one behaviour.

### Safer server installation

- When `aegis-provision` runs the server program as root during installation (package preparation and the host firewall step), it first copies it into a new root-owned directory (mode 0700), checks the SHA-256 of that copy against the verified package manifest and only then runs the copy. The directory is removed afterwards, also after an error. A file replaced after the upload is refused with a clear message in English, Russian or Spanish.

### Also in 0.3.55

- Idle connections live longer: the server now keeps a silent TCP connection for 125 minutes by default, so an idle SSH or HTTPS session survives two hours of silence. An explicit `idle_timeout_ms` keeps its value.
- A SOCKS application gets its answer as soon as the carrier session is authenticated, and its first bytes travel together with the connection request.
- Enrolled QUIC connections share one authenticated carrier, and a later reconnect skips the address-validation round trip.
- A whole-device Linux install now completes on a server without IPv6: IPv6 stays blocked by the guard and the installer says so.
- `frivane diagnose` on Linux checks routes, leaks and the reachability of each configured transport, and the connection screens show the results in plain words.

## What the operator changes

Nothing needs to be configured. Update servers and clients to 0.3.55. Devices and servers on 0.3.54 already offer the hybrid key exchange; a peer that cannot negotiate it is refused, and the refusing side logs a hint to upgrade it, so update older installations too.

## Known limits

- The opt-in `relay-geneva` profile does not work on Ubuntu 24.04 or AlmaLinux 9: there `nft` 1.0.9 omits the device from its JSON output, so the profile's checks never match. Do not enable this profile there until a later release includes the fix. Other distributions and the default configuration are unaffected.
- Removing a tarball installation that used whole-device (full-wide) protection on a host with the classic boot policy is not supported in this release. Use the packaged installation on those hosts.
- X.509 certificates and their signatures are classical; only the key exchange of the inner channel is post-quantum.
- **Windows: while protection is on, devices on your local network are blocked**: printers, shared folders, a TV, or a home server reached by its local address. Your own Frivane server stays reachable. Choose **Disconnect** to reach the other devices.
- Windows 10 is not supported. Windows 11 on ARM64 is not part of this release.
- Windows: while protection is on, only your own Frivane server gets an IPv6 neighbour discovery answer at its global address; other devices on the same IPv6 network that ask from a global address get no answer.
- The OpenWrt packages are preliminary, unsigned and tested only on virtual routers.
- AlmaLinux 9.9 is served only by the SOCKS-only client. Whole-device protection and Linux Desktop on AlmaLinux need 9.8.
- The optional WebRTC carrier in the source tree is off by default and is not built into the packages of this release.
- Linux (Ubuntu 24.04, Ubuntu 26.04, Debian 13, AlmaLinux 9.8), macOS, Android and Windows 11 x64 are the clients this release is for; servers run on the listed Linux systems.
