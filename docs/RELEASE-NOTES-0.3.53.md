# Frivane 0.3.53

Frivane is a self-hosted tunnel: you install a server you control and connect your own devices. There is no central service and no account. Programs, packages and commands keep the name `aegis`.

0.3.53 lets one owner run a group of servers, keeps the server's certificate authority key intact after a power loss, makes the one-line install work on more fresh systems, and brings preliminary packages for OpenWrt routers.

## Downloads

- **Linux** (Ubuntu 24.04, Ubuntu 26.04, Debian 13 and AlmaLinux 9.8; x86_64 and arm64): `.deb`, `.rpm` and `.tar.gz` packages, including the Linux desktop packages `aegis-desktop`.
- **macOS**: `Frivane-macOS-73.zip`. Signed with Developer ID and notarized by Apple.
- **Android 10+** (arm64): `Frivane-Android-0.3.53-r9.apk`. It installs over 0.3.52 as an update; the device keeps its enrolment and needs no new invitation.
- **OpenWrt 25.12 and 24.10** (x86_64 and aarch64_cortex-a53), **preliminary**: `aegis-0.3.53-r1.*.apk` and `aegis_0.3.53-r1_*.ipk`, with the optional LuCI page `luci-app-aegis`. These are test packages, not a release: they are not signed and have so far run only on virtual routers. Do not install them on your main router. [OpenWrt guide](platforms/openwrt/install.en.md)

## Verify

- Linux: `SHA256SUMS-linux` lists every Linux file. The four release manifests `release.manifest.json`, `release.manifest-aarch64.json`, `client-release.manifest.json` and `client-release.manifest-aarch64.json` are signed (`.sig`) with the Ed25519 release key in `scripts/release-ed25519-public.pem`:
  `openssl pkeyutl -verify -pubin -inkey release-ed25519-public.pem -rawin -in release.manifest.json -sigfile release.manifest.json.sig`
- The desktop manifest `desktop-release.manifest.json` and its signature are part of the release, so the one-line installer `get-frivane.sh` finds every file it downloads.
- macOS and Android: `SHA256SUMS-macos-android`.
- OpenWrt: `SHA256SUMS-openwrt`. A checksum alone does not prove who made a file, and these packages carry no signature.

## Security

Report vulnerabilities privately: **Security → Report a vulnerability** in this repository.

Windows is not part of this release.

## What is new

### A group of your own servers

- The owner can add servers to a group that is already installed, update the group and remove it.
- A group installation that stops halfway is rolled back, and every host gets its own report.
- firewalld and nftables are changed only in the part that the group itself installed.
- The client remembers the chosen server separately for each verified group.

### Server

The certificate authority key of your own server survives a power loss. If the key is damaged, the server stops instead of restarting over and over. Updating and reinstalling leave a working installation as it is.

### One-line install

- The installer refreshes the apt package lists before it installs.
- The installer recognises later AlmaLinux 9.x releases. On AlmaLinux 9.9 it points to the documented SOCKS-only client; whole-device protection on AlmaLinux stays on 9.8.
- Debian 13 installs on the current cloud image, checked against signed snapshots of reviewed Debian 13 editions.
- Ubuntu cloud images follow one cloud-init path. Linux Desktop stops before any change, prints the commands that turn cloud-init off and continues after one reboot with `aegis-desktop --no-gui resume`. When boot preparation is refused, the installer prints clear next steps.

### TLS

On any processor, including one without AES instructions, the client presents itself like Chrome on a processor with hardware AES.

### OpenWrt routers (preliminary)

- The Frivane gateway client keeps the router's traffic from leaving until the tunnel is up.
- The client survives a change of the WAN address.
- Removing the package without the force flag is refused while protection is on. Tested recovery steps are described for a forced removal.
- Messages on the router are shown in English first, then in Russian.

### Android and macOS

- Android: the update number is 9 (`0.1.0-r9`), so the phone accepts 0.3.53 as an update to 0.3.52.
- macOS: build 73.

## What the operator changes

A single-server installation keeps working; nothing needs to be configured.

- Update your servers to get the power-loss protection of the certificate authority key.

## Known limits

- AlmaLinux 9.9 is served only by the SOCKS-only client. Whole-device protection and Linux Desktop on AlmaLinux need 9.8.
- The OpenWrt packages are preliminary, unsigned and tested only on virtual routers.
- The optional WebRTC carrier in the source tree is off by default and is not built into the packages of this release.
- Linux (Ubuntu 24.04, Ubuntu 26.04, Debian 13, AlmaLinux 9.8), macOS and Android remain the clients and servers this release is for.
- Windows is outside this release.
