<h1 align="center">Frivane</h1>

<p align="center"><b>Your own tunnel through networks that block, slow or reset connections.</b><br>
Self-hosted · per-device keys · no central service · Rust</p>

<p align="center">
<a href="https://github.com/Frivane/frivane/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/Frivane/frivane"></a>
<a href="LICENSE-MIT"><img alt="License" src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue"></a>
</p>

[English](README.md) · [Русский](README.ru.md) · [Español](README.es.md)

Linux and OpenWrt packages are named `frivane` since 0.3.55, and on Linux the `frivane-client`, `frivane-server` and `frivane-desktop` commands work. Services, configuration paths and the other programs keep the `aegis` name for now; the old commands keep working.

Frivane is a self-hosted tunnel for networks that use deep packet inspection (DPI) to slow, reset or block connections. You run a relay on a Linux server that you rent, invite your own devices, and send one application or a whole device through it. On each device a component called **Brain** watches how connections turn out and chooses which permitted path to try next.

It is meant for people who can administer a small server for themselves, their family or their team, and for developers and researchers who work on censorship-resistant transports. The client, relay and installer are written in Rust.

**Release 0.3.55.** The first public release was 0.3.50. There is no central Frivane service or account: everything runs on a server you control.

**Upgrading from 0.3.54.** Run the same Linux installer command again; an enrolled device prints `Updated to 0.3.55` and needs no new invitation. [Upgrade steps for downloaded packages](docs/users/linux/install.md#update-and-version-rollback) · [Release notes 0.3.55](docs/RELEASE-NOTES-0.3.55.md)

**Supported systems and processors**

- **Linux** (client, Linux Desktop and server): Ubuntu 24.04 / 26.04, Debian 13, AlmaLinux 9.8 on **x86_64** (Intel/AMD) and **arm64** (aarch64).
- **macOS** 14.4 or later on **Apple Silicon** (M1 and newer). Intel Macs are not supported.
- **Android** 10 or later on **arm64** phones and tablets.
- **OpenWrt** 25.12 and 24.10 routers: preliminary test packages only, not a release, tested so far on virtual routers. [OpenWrt guide](docs/platforms/openwrt/install.en.md)
- **Windows 11** on **x64**: the standard kit uses the Wintun network driver, with Secure Boot on. An optional kit with Frivane's own driver works only in Windows test mode. Windows 10 and Windows 11 on ARM64 are not supported. [Windows guide](docs/platforms/windows/friends-guide-en.md)

[Quick start](#quick-start) · [Download](#download) · [How it works](#how-it-works) · [Technology](#technology) · [Threat model](#threat-model) · [Run your own server](#run-your-own-server) · [Build from source](#build-from-source)

## Quick start

Three steps, on a server you control:

1. Check the [server requirements](#server-requirements), then [install your server](#install-your-server-step-by-step) from your computer over SSH. On a Mac, use **Own Server…**.
2. Accept your first invitation on the device you want to connect, then press **Connect** in the app or start the Linux client.
3. [Invite another person](#invite-another-person), with a separate invitation for each device.

### Everyday commands (Linux system client)

| Task | Command |
| --- | --- |
| Status | `sudo systemctl --no-pager status aegis-client.service` |
| Version | `sudo frivane-client --version` |
| Active profile | `sudo aegis-client profile show` |
| Stop / start | `sudo systemctl stop aegis-client.service` · `sudo systemctl start aegis-client.service` |
| Client log | `sudo tail -f /var/log/aegis-client/runtime-events.jsonl` |
| Check a config before use | `aegis-client --config client.toml --validate-config` |

Problems and recovery: [Linux recovery](docs/users/linux/recovery.md) · [Linux modes](docs/users/linux/modes.md) · [All user guides](docs/users/README.md)

## Download

| Platform | File in [Releases](https://github.com/Frivane/frivane/releases/latest) | Notes |
| --- | --- | --- |
| Linux: Ubuntu 24.04 / 26.04, Debian 13, AlmaLinux 9.8 (x86_64, arm64) | `frivane-client_*.deb`, `frivane-client-*.rpm`, `frivane-*-linux-*.tar.gz` | Server packages and the Linux Desktop packages (`frivane-desktop`) are in the same release. [Linux Desktop in one command](#linux-desktop-install-with-one-command) · [Install guide](docs/users/linux/install.md) |
| macOS 14.4+ (Apple Silicon) | `Frivane-macOS-75.zip` | Signed with Developer ID and notarized by Apple. Includes the **Own Server…** window |
| Android 10+ (arm64) | `Frivane-Android-0.3.55-r11.apk` | [User guide](docs/platforms/android/user-guide.md) |
| Windows 11 (x64) | `Frivane-Windows-0.3.55-x64.zip` | Standard kit with the Wintun driver; Secure Boot stays on. The programs are not code-signed yet, so SmartScreen may warn. [Windows guide](docs/platforms/windows/friends-guide-en.md) |
| Windows 11 (x64), own driver, optional | `Frivane-Windows-0.3.55-x64-own-driver-test-mode.zip`, `frivane-test-mode-driver.cer` | Only in Windows test mode, which you turn on yourself. Compare the certificate thumbprint with the one on the release page before you trust it. |
| OpenWrt 25.12 / 24.10 (x86_64, aarch64_cortex-a53), preliminary | `frivane-0.3.55-r1.*.apk`, `frivane_0.3.55-r1_*.ipk`, `luci-app-frivane*`; transition `frivane-transition-0.3.55-r0.*.apk`, `frivane-transition_0.3.55-r0_*.ipk` | Preliminary test packages, not a release and not signed; checksums in `SHA256SUMS-openwrt`. A router on 0.3.54 installs the transition package first. Do not install them on your main router. [OpenWrt guide](docs/platforms/openwrt/install.en.md) |

On Windows, devices on your local network (printers, shared folders, a home server reached by its local address) are blocked while protection is on. Choose **Disconnect** to reach them.

### Verify what you downloaded

Linux manifests carry detached Ed25519 signatures. Check them with the [release public key](scripts/release-ed25519-public.pem) from a trusted copy of this repository (OpenSSL 3+):

```sh
openssl pkeyutl -verify -pubin -inkey scripts/release-ed25519-public.pem -rawin \
  -in release.manifest.json -sigfile release.manifest.json.sig
```

Then compare each package's SHA-256 with the verified manifest. `SHA256SUMS-linux`, `SHA256SUMS-macos-android` and `SHA256SUMS-windows` are the checksum lists in this release, and `windows-release.manifest.json` is signed with the same key; a checksum alone does not prove who made the file. Keep the macOS and Android platform signature checks on.

### Linux Desktop: install with one command

Linux Desktop is the Linux app with a window. It joins your server with an invitation file and sends the whole device through the tunnel. Installing it does not yet mean that it can protect your computer: 0.3.55 refuses ordinary computers with Ubuntu 24.04 or Debian 13, see the known limits below. On Ubuntu 24.04 / 26.04, Debian 13 and AlmaLinux 9.8, one command checks the signed release manifest, picks the client and desktop packages for your system and installs them. On Ubuntu and Debian, refresh the package lists first, or the install can fail on outdated lists:

```sh
sudo apt-get update
curl -fsSL https://github.com/Frivane/frivane/releases/latest/download/get-frivane.sh | sudo bash
```

On AlmaLinux, skip the first line. The one-line install supports AlmaLinux 9.8. On AlmaLinux 9.9 it stops and points to the [SOCKS-only client](docs/users/linux/install.md#enrolled-socks-only-device), which works there. When the installer finishes, it opens the invitation window, or prints `frivane-desktop --no-gui join` to run in a terminal. Linux Desktop joins only a server installed in the default `full-wide-tun` mode. [Client guide](docs/users/client-guide.en.md)

**Known limits of Linux Desktop**

- In whole-device mode, Linux Desktop checks the running kernel and some core system packages against a list of reviewed versions. On a newer kernel that is not on the list, setup stops with `kernel_unreviewed` until you update Frivane to a release that includes it.
- **0.3.55 on Debian 13 with whole-device protection (x86_64 cloud kernel, servers and virtual machines): do not restart after a new kernel was installed.** In our tests the machine then stopped during boot, without network or SSH. Debian's automatic updates (`unattended-upgrades`) can install the new kernel on their own; the error is then only in `/var/log/unattended-upgrades`, so you may not see any warning. With `apt upgrade` the error is on the screen: `AEGIS: rollback/uninstall the Debian 13 boot policy before kernel/initramfs updates`. Before any restart, compare `uname -r` with the kernels in `/boot`; if there is a newer one, do not restart yet. Do not remove the new kernel by hand and do not run `update-grub`: in our test the machine did not boot after the kernel was removed either. If the machine already does not start, use the [recovery steps](docs/users/linux/debian-13-recovery.md#english). If it has not been restarted yet, first run the [steps before a restart](docs/users/linux/debian-13-recovery.md#before-restart-en).
- **Do not remove 0.3.55 from a device with whole-device protection yet.** Its own full removal (`aegis-ubuntu-uninstall.sh purge`) stops with `initrd ownership manifest differs from source`. After that refusal the client, the protection, your access and the connection through the VPN keep working. We confirmed this on Ubuntu 24.04 arm64; from the code, x86_64 is probably affected too. Do not remove the package with `apt` either: it can stay half-removed. We are fixing this in the next version; please wait for it.
- **New whole-device setup of 0.3.55 stops on Ubuntu 24.04 and 26.04 with current updates.** The packages install, but the setup then stops because this version does not know the newer system packages. The window or terminal may show only `action refused`. In our tests on x86_64 the VPN did not turn on and the ordinary internet kept working, also after a restart. Do not install older system packages; keep your updates.
- **Ordinary computers with Ubuntu 24.04 (`linux-image-generic`) or Debian 13 (`linux-image-amd64`): no whole-device protection yet, and the next version does not change that.** A server with one of these kernel packages gets the same refusal. We have tested it on these two systems only with the kernels for cloud servers. Do not remove system packages to get past the refusal. Ubuntu 26.04 has not been tested on an ordinary computer. For now use a Mac, an Android phone or a Windows PC; for that device make a new invitation on the server.
- **Debian 13 with 0.3.55: no internet, and `systemctl is-active aegis-client` says `failed`.** If the server refused this device for about two minutes, the client stops trying and the network stays closed. When the server works again, run `sudo systemctl start aegis-client`. If your own server was asleep or paused, first run on the server: `sudo systemctl start aegis-own-registry-refresh.service`.
- **Do not install a list of servers (`aegis-client fleet install`) on a computer that shares the VPN with a home network.** With 0.3.55 the home network then keeps working only until the next restart of that computer; after it, it has no internet, and the certificate of the gateway is no longer renewed. If you installed a list and **have not restarted the computer since**, set the list aside now: `sudo sh -c 'mkdir -p /root/frivane-list && mv /var/lib/aegis-identity/client/*fleet* /root/frivane-list/'`. Sharing keeps working, also after a restart, with the server of its invitation. If the computer was restarted **once** after the list was installed and the home network has no internet, do not restart it again. Set the list aside with the command above, then run these two: `sudo systemctl reset-failed 'aegis-auto-gateway-*'` and `sudo systemctl start aegis-auto-gateway-authority`. In our test, 3 times out of 3, the home network had internet again within ten seconds, and also after one more restart. If the last command refuses, or if the computer was restarted twice or more, there is no ready way out in 0.3.55 and we are working on a fix; please do not delete any files by hand.
- **A computer with 0.3.55 that shares the VPN with a home network: do not cut its power while it starts, until the home network has internet.** During the start the computer sets sharing up again. In our test we took the power away exactly inside that step, 6 times out of 6 the home network had no internet afterwards, and one more restart did not bring it back. On our test computer that step took less than a second, so a power cut rarely hits it; on a slower computer it may take longer. If it happened, we do not have a ready way out yet and are working on a fix; please do not delete any files by hand.
- **New whole-device setup of 0.3.51 to 0.3.55 stops on AlmaLinux 9.8** with `cloud_init_early_network_unverified`, even after cloud-init was removed: these versions look for a file that AlmaLinux does not have. They stop before any change, and the ordinary internet keeps working. The next version fixes this.
- On Ubuntu cloud images with cloud-init, setup stops before any change and prints the commands that turn cloud-init off; after one reboot, `frivane-desktop --no-gui resume` continues. On Debian 13, remove cloud-init first: [cloud images](docs/users/linux/install.md#cloud-images-with-cloud-init-full-wide-only).

## How it works

<p align="center"><img src="assets/diagrams/how-it-works.en.svg" width="100%" alt="How traffic passes the DPI barrier: packets from your device take a disguised route through the DPI barrier to your server; the adaptive brain observes, recognises failures, chooses a transport, disguises, connects and remembers."></p>

1. **Install.** `aegis-provision` or the Mac app connects to your server over SSH, checks the host key you confirmed and the operating system, then installs a signed server package. The server creates its own certificate authority and device registry.
2. **Invite.** Each device gets a one-time invitation and a profile. The device creates its private key locally and pins the SHA-256 digest of the profile. A profile that no longer matches the pin is refused.
3. **Connect.** The client opens an outer TLS or QUIC connection to the relay. Inside it, the device and the relay authenticate each other in a second TLS session. The relay checks the device's authorization and the destination before it forwards anything.
4. **Adapt.** Brain records the outcome of each attempt and orders the paths the profile allows.

### Brain: how a path is chosen

Brain is the decision component of the client. It runs on your device, the relay has no Brain, and nothing it learns goes to a project service. It never sees a blocker directly. It works from what the client can measure about its own connections.

**What it measures.** Whether an attempt connected, timed out, was refused or was reset; at which stage it failed; how many bytes moved in each direction; how long opening took. With failover and no traffic shaping, it also sees whether liveness checks on an open HTTP/2 connection stop coming back or become slow.

**What it decides.** The answer depends on how the client is set up:

| Setup | What Brain controls | When it is on |
| --- | --- | --- |
| Enrolled device with two or more carriers. A new own server offers QUIC and HTTP/2. | Which carrier each session tries first. A failing carrier rests for 5 seconds; each further failure doubles the rest, up to 5 minutes. On Linux, connections that fail together count once. When the rest ends, one session tests the carrier while the others stay on the working one. On Linux and macOS this memory is kept separately for each access network; by default a restart does not use it again. | By default |
| Shared-token relay profile with several transports | The order of the configured transports. The configured order stays until one of them has at least eight recorded outcomes, unless you load external calibration data or turn on `recent_routes`. | By default (`adaptive_transport`) |
| `direct` and `auto` modes | The order of the configured connection strategies, scored by success, delay and recent failures, with a bonus for strategies tried less often. By default, about one choice in ten is random. | Always in these modes |
| Geneva hybrid profile | Whether an IPv4 TCP connection goes direct or through the relay. A failure that looks like interference sends later connections to that destination to the relay for a growing period. | Only if you select the profile |

**What it does not decide.** Brain cannot add a server, a transport or a destination, and it cannot change keys, certificates or trust. In relay mode it cannot route traffic around the tunnel: when no carrier opens, the connection closes. In a carrier pool, a certificate, Encrypted ClientHello (ECH) or identity failure stops the attempt and is never a reason to try another carrier, and data already sent on an established session is never replayed on a new one.

**What it cannot know.** In relay mode the client sees that an attempt failed, when it failed and how much data moved. It does not identify who sent a reset. On Linux builds with packet capture, direct mode also estimates a reset's origin from its TTL. That is an estimate.

**Where it has nothing to do.** A profile with a single carrier leaves no choice to make. Setting `adaptive_transport = false` keeps the configured transport order, unless you load external calibration data or turn on `recent_routes`. Route history stays in memory unless you enable `persist_state` for `direct` or `auto`. Carrier memory on disk holds carrier numbers and a salted network key, without addresses. Two experimental estimators (`recent_routes` and `endpoint_bandit`) are off unless a profile turns them on.

Decision rules and code: [Brain](aegis-core/src/brain/README.md) · [Carrier pool](docs/transports/carrier-pool.md)

### Relay mode and direct mode

| | Relay mode | Direct mode |
| --- | --- | --- |
| Use | Every enrolled device | Explicitly selected; needs no relay |
| Connection | Device to relay, then relay to destination | Device to destination |
| Encryption added by Frivane | Between device and relay | None. Only the application's own encryption, such as HTTPS, protects the content. |
| Visible to the access network | Relay or CDN address, packet sizes, timing | Destination address, packet sizes, timing |
| How it deals with DPI | Changes the carrier of the encrypted connection | Changes how the first packets of a connection are sent |

`auto` starts with direct mode and can hand a connection that direct mode cannot run to a configured relay. If no relay is ready, that connection is blocked.

## Technology

| Layer | Implementation | Default or option |
| --- | --- | --- |
| Runtime | Rust, Tokio | Always |
| Device-to-relay session | TLS 1.3 with certificates on both sides (rustls), inside the outer connection. Key exchange is hybrid post-quantum X25519MLKEM768; certificates and their signatures are still classical. | Default for enrolled devices |
| Outer TLS | Chrome-class ClientHello on AWS-LC (BoringSSL family) | Default in Linux release builds and in the macOS tunnel. A plain source build uses rustls. |
| Encrypted ClientHello | RFC 9849 with a pinned configuration; a required ECH that is not accepted ends the connection | Option |
| Local entry | SOCKS5; Linux TUN with userspace TCP/IP (smoltcp) and an nftables guard; macOS packet tunnel (NetworkExtension) | SOCKS5 or system tunnel, set by the profile |
| Own-server packages | Ed25519-signed, for x86_64 and aarch64 | Always |

The Chrome-class setting covers the ClientHello. Frivane does not claim that a whole session looks like a browser.

| Transport | Carries | Default or option |
| --- | --- | --- |
| Enrolled QUIC (HTTP/3 CONNECT) | TCP and UDP of enrolled devices | Offered first by a new own server, with HTTP/2 as its fallback |
| gRPC over HTTP/2, `grpc_stream` | TCP | Default for enrolled devices; second in the shared-token default order |
| gRPC over HTTP/2, `grpc_datagram` | Application UDP without using UDP on the access network. Loss becomes delay because the stream is reliable. | Default for enrolled profiles with UDP |
| CDN-fronted gRPC | TCP, entering through a CDN edge you provision | Option |
| WebSocket over HTTP/2 (RFC 8441), `https_ws` | TCP | First in the shared-token default order; option for enrolled devices |
| MASQUE CONNECT-UDP, `masque_derived` | UDP and TCP of shared-token profiles | Last in the shared-token default order; refused by enrolled profiles |
| Own HTTPS bridge, own web-response | Enrolled sessions through a site you control | Option |
| WebRTC DataChannel | A byte stream; needs private signaling | Option, separate build feature |
| Geneva packet strategies | IPv4 TCP on Linux | Option |
| Traffic shaping and eleven research methods | Described per method in the research matrix | Option, off by default |

[Protocols and transports](docs/transports/README.md) · [Profile limits](docs/architecture/profile-limits.md) · [Research methods](docs/research/implementation-and-composition.md)

## Threat model

| Who | What they see in relay mode | What Frivane does | What Frivane does not do |
| --- | --- | --- | --- |
| Access network, DPI | Relay or CDN address, the outer server name unless ECH hides it, packet sizes and timing. Also any traffic that does not go through Frivane, including DNS of applications outside it | Encrypts content and destinations of the traffic it carries between device and relay; offers several carriers | Hide the relay's address, hide sizes and timing, guarantee that any carrier gets through, or guarantee protection against DNS leaks. |
| CDN edge, if you use one | Your address, the hostname, traffic volume; outer TLS ends there | Keeps an inner TLS session between an enrolled device and the relay that the edge cannot read | Protect older shared-token profiles in the same way |
| Your relay and its hosting provider | Destinations and timing, **and the content of any application that does not use its own end-to-end encryption** | Enforces device authorization and a target policy that by default refuses private, local and cloud-metadata destinations | Give you anonymity from the relay |
| Someone with a lost device | The keys on that device | Lets you revoke that device | Protect against malware or an administrator on the device itself |
| Network probes against the relay | An unauthenticated response | Answers with a decoy; enrolled sessions need a device certificate | Pass for an ordinary website. A server with a private certificate authority differs from a public site. |

Direct mode adds no encryption and shows the destination to the access network. Frivane is not an anonymity system. Full model: [threat model](docs/security/22-threat-model.md).

## Run your own server

Your server is your meeting point for the devices you invite. There is no project account to create and no central service to depend on.

### Server requirements

These requirements apply to the **Own Server** app and `aegis-provision` installer.

| Item | Requirement |
| --- | --- |
| Operating system | Ubuntu **22.04, 24.04 or 26.04**, or Debian **12 or 13**. Other versions are refused, including Ubuntu 20.04/25.10 and Debian 11, testing and sid. |
| Processor | 64-bit Intel/AMD (`x86_64`/`amd64`) or ARM (`aarch64`/`arm64`). |
| Memory | We recommend **1 GB RAM**. |
| Disk | At least **1 GiB free on the root filesystem `/`**, for the program, certificates, device list and logs. |
| Access | SSH as `root` or a user allowed to run `sudo`. With a key login, that user needs passwordless sudo. With a password login, sudo uses the same password; there is no separate sudo password. |
| Software already installed | `openssl`, `python3` and **systemd**. A container without systemd is refused. If the server already has a firewall, install `nftables` through the OS package manager before setup if it is missing. |
| Network | A reachable **IPv4 address**, or a name that resolves to one. IPv6-only servers are not supported by this installer. |
| Public ports | **TCP 443**, **UDP 443 when using QUIC**, and your SSH TCP port (22 by default). Open these in the hosting panel's firewall too. Ports 443 and 9445 must be free on a fresh server; SSH must use a different port. |
| Private port | **TCP 9445 on loopback only** for issuing certificates. Do not open it to the internet on a new installation. |

Servers installed with the older public enrollment port keep that layout until an explicit migration. Follow the [Own Server guide](docs/clients/own-server-user-guide.md#what-to-prepare) before changing their firewall.

### Install your server, step by step

**1. Prepare your VPS and SSH access.** Rent a VPS matching the table above. Have its address, SSH login and private SSH key (or login password) ready. Keep access to the hosting provider's browser console, usually called **Console**, **VNC console** or **Serial console** in the VPS control panel.

Use that console to read the server's SSH host-key fingerprint:

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Keep the `SHA256:…` value. If that key does not exist, check `ssh_host_ecdsa_key.pub` or `ssh_host_rsa_key.pub` in the same directory. Compare this value with the installer, character for character: it identifies your server. [Fingerprint guide](docs/clients/own-server-user-guide.md#the-server-key-fingerprint)

**2. Get the signed Own Server package.** Download `Frivane-macOS-75.zip` from [release v0.3.55](https://github.com/Frivane/frivane/releases/tag/v0.3.55). It contains both Linux server architectures and their public signing key in `Frivane.app/Contents/Resources/`. These are also the packages used by the Mac app. The separate `.deb` and `.rpm` server packages use a different installer; they are not inputs to `aegis-provision`.

For the command-line route on Linux or macOS, [build `aegis-provision`](#build-from-source) and put its directory on your `PATH`. Create a fresh private directory on your computer, then extract just the packages and public key from the downloaded archive. If `unzip` is missing, as on Ubuntu cloud images, install it first with `sudo apt-get install unzip`:

```sh
umask 077
PRIVATE="$HOME/frivane-server"
mkdir "$PRIVATE"
unzip -j Frivane-macOS-75.zip \
  'Frivane.app/Contents/Resources/own-server-*.aegis' \
  'Frivane.app/Contents/Resources/own-server.pub' -d "$PRIVATE/packages"
```

The public key is for checking signatures, not signing certificates. The provisioner checks the package signature against its built-in release-key policy before uploading it. [Package trust](aegis-own-server-policy/README.md)

**3. Install from your computer.** Replace the example address, login, key path and fingerprint. This example installs the default whole-device mode, `full-wide-tun`, which the Mac app, the Android app and Linux Desktop join. A new server offers QUIC first, with HTTP/2 over TCP as its fallback:

```sh
aegis-provision install --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:YOUR_VERIFIED_VPS_HOST_KEY' \
  --state-dir "$PRIVATE/ssh-state" \
  --package "$PRIVATE/packages/own-server-x86_64.aegis" \
  --pubkey "$PRIVATE/packages/own-server.pub" \
  --device-id laptop-a --out-dir "$PRIVATE/first-device"
```

**Proxy for one program only:** add `--product-mode socks-only` to the same command (and `--carriers tcp-only` if UDP 443 cannot reach the server). Such a server serves only the Linux command-line SOCKS5 client; Linux Desktop, the Mac app and phones do not connect to it.

| Parameter | Meaning |
| --- | --- |
| `--host` | Your server's IPv4 address or hostname, without a port. |
| `--user` | The SSH login with root or sudo access. |
| `--identity-file` | Absolute path to your private SSH key, not the `.pub` file. For a password login, replace it with `--password-file` pointing to a private password file; an encrypted key also needs `--passphrase-file`. |
| `--fingerprint` | The SSH host-key fingerprint you read through the hosting console. |
| `--state-dir` | Local directory where the provisioner saves the verified host fingerprint for later connections. |
| `--package` | Signed Own Server package: use `own-server-aarch64.aegis` instead for an ARM VPS. |
| `--pubkey` | The package's public signing key, `own-server.pub`. |
| `--device-id` | A unique identifier for this device; keep it for enrollment and revocation. |
| `--product-mode` | Omit it for the default `full-wide-tun`: a whole-device tunnel for the Mac app, the Android app, Linux Desktop and the Linux system client. `socks-only` is a proxy for selected programs through the Linux command-line client. A server keeps the mode it was installed with. |
| `--carriers` | `tcp-only` for HTTP/2 over TCP; `quic` offers QUIC first with HTTP/2 fallback and needs UDP 443. Omit it on a new server to offer QUIC by default. The Mac app 0.3.52 joins a server that offers QUIC. |
| `--out-dir` | Fresh local output directory for this device's `bundle/`, private `invitation` file, private `device.aegis-invite` file and `result.json`. |

SSH uses port 22 by default; add `--port` for a different SSH port. Stop if a command reports an error. On success, the server has its own certificate authority and device registry. Accept the first invitation on your device as in [step 3 below](#invite-another-person): the apps and Linux Desktop take `first-device/device.aegis-invite`; the Linux command-line client takes `bundle/` and `invitation`. For the Linux system client without a window, follow the [Linux installation guide](docs/users/linux/install.md).

> **Mac app 0.3.51 did not support QUIC.** It refused to join a server that offers it, with the code `enroll_profile_refused`. The Mac app 0.3.52 joins such a server: update the Mac app before you join. Choose **TCP only (no QUIC)** or `--carriers tcp-only` only when UDP 443 cannot reach your server. Updating an existing server does not change this setting.

**On a Mac, use the app instead.** Unzip `Frivane-macOS-75.zip`, move the app to Applications and open **Own Server…**. Enter the server address and SSH credentials, tick **TCP only (no QUIC)** only if UDP 443 cannot reach the server, press **Install server**, compare the fingerprint with the hosting console, then confirm **This is my server**. The app carries both signed server packages, selects the right architecture and joins this Mac after installation. Complete the macOS approval prompts, then choose **Connect**. [Own Server guide](docs/clients/own-server-user-guide.md)

### Invite another person

**1. Issue one invitation per device.** Keep the server's SSH credentials to yourself. From the command line, reuse your package, verified fingerprint and SSH access, choose a new device ID and output directory, and run:

```sh
aegis-provision invite --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:YOUR_VERIFIED_VPS_HOST_KEY' \
  --state-dir "$PRIVATE/ssh-state" \
  --package "$PRIVATE/packages/own-server-x86_64.aegis" \
  --pubkey "$PRIVATE/packages/own-server.pub" \
  --device-id phone-b --out-dir "$PRIVATE/phone-b"
```

The parameters have the same meaning as above. `invite` reuses the installed server. Keep its product mode and carrier settings; ordinary updates do not change the installed profile. The example fits a server in the default `full-wide-tun` mode. For a `socks-only` server, add `--product-mode socks-only` here too; only the Linux command-line client can use that invitation.

On a Mac, open **Own Server… → Invite a device**, enter SSH again and save the invitation. The app writes a private `.aegis-invite` file to Downloads and shows its location.

**2. Send it privately.** Hand over the invitation in person or through an authenticated, encrypted channel. For CLI enrollment, send that device's `bundle/` folder and `invitation` file, plus its device ID; for app enrollment, send the invitation file or link created for that app. Each invitation works **once, within 24 hours**. If it expires, issue another one. Keep server login details and authority keys on your side.

**3. The recipient accepts it on their device.**

| Device | Steps |
| --- | --- |
| Linux Desktop (Ubuntu 24.04 / 26.04, Debian 13, AlmaLinux 9.8) | Install it with the [one-line command](#linux-desktop-install-with-one-command). Choose **Join with Invitation** and select the `.aegis-invite` file, or run `frivane-desktop --no-gui join` in a terminal. Follow the setup steps and the requested reboot, then **Connect**. Needs a `full-wide-tun` server. [Client guide](docs/users/client-guide.en.md) |
| Linux, SOCKS5 (command line) | Only for a `socks-only` server. Install `frivane-client` from the release and build `aegis-provision` as above. Save the received bundle and invitation under a private directory. Run the commands below with the device ID supplied by the owner. |
| macOS | Install the release app in Applications. For a `.aegis-invite` file, choose **Join with Invitation…**, select the file and follow the setup prompts, then **Connect**. This creates the key on the recipient's Mac. |
| Windows 11, x64 | Unpack `Frivane-Windows-0.3.55-x64.zip` where it will stay and run `aegis-tray.exe`. Choose **Join with Invitation…**, pick the file, paste the SHA-256 line of the kit's `manifest.json` and install the service. [Windows guide](docs/platforms/windows/friends-guide-en.md) |
| Android 10+, arm64 | Install `Frivane-Android-0.3.55-r11.apk` from the release. Accept the invitation through **Open file**, **Paste link** or **Scan QR**, as offered by the app, then connect. [User guide](docs/platforms/android/user-guide.md) |

Linux SOCKS5 example for a `socks-only` server, on the **recipient's computer** (`PRIVATE` is their own private directory, and `phone-b/` contains the received files):

```sh
aegis-provision enroll-local --client-bin /trusted/aegis-client \
  --bundle-dir "$PRIVATE/phone-b/bundle" \
  --identity-dir "$PRIVATE/client-identity" --config-dir "$PRIVATE/client-config" \
  --invitation "$PRIVATE/phone-b/invitation" --device-id phone-b
aegis-client --config "$PRIVATE/client-config/client.toml"
```

Point the application you want to use at the SOCKS5 address in `client.toml`, with the username and password stored in `$PRIVATE/client-identity/socks-auth.json`. The proxy refuses connections without them. `aegis-client socks-credentials --config "$PRIVATE/client-config/client.toml"` shows the address and credentials locally; keep them out of logs and screenshots. [SOCKS5 setup](docs/users/socks-only.en.md) · [CLI enrollment guide](docs/users/self-hosted.md#2-enroll-and-connect-that-client)

**You do not need to generate device certificates by hand.** When the recipient accepts an invitation, their device creates a private key and the server signs its public identity. The private key stays on that device. The device certificate is its personal access pass. Device certificates last **30 days by default**, and cannot outlive the signing authority. An existing server can be configured for a shorter lifetime. Renewal becomes due after two thirds of its lifetime (20 days for a 30-day certificate). Compatible clients renew automatically while running or when connecting; the server must be reachable and the device still authorized. If a certificate has already expired, ask the owner for a new invitation. [Certificate rules](aegis-core/src/secure_channel/enrollment.rs) · [Renewal guide](docs/users/linux/install.md)

**4. Revoke a lost device or cancel an unused invitation.** List the devices and pending invitations first:

```sh
aegis-provision devices --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:YOUR_VERIFIED_VPS_HOST_KEY' \
  --state-dir "$PRIVATE/ssh-state"
```

Then revoke the chosen ID. The same command cancels an invitation nobody has used yet:

```sh
aegis-provision revoke-device --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:YOUR_VERIFIED_VPS_HOST_KEY' \
  --state-dir "$PRIVATE/ssh-state" --device-id phone-b
```

Revocation permanently blocks that device ID and prevents renewal. Use a new ID if you later invite the person again. `aegis-provision remove --confirm-remove` removes the whole server; use `revoke-device` to remove one device's access. [Owner commands](aegis-provision/src/lifecycle_cli.rs)

## Build from source

Install the [build prerequisites](docs/development/local-development.md) and the [pinned Rust toolchain](rust-toolchain.toml), then run these commands from the repository root:

```sh
cargo build --locked -p aegis-client -p aegis-server -p aegis-provision --bins
cargo test --locked -p aegis-core --lib brain
cargo run --locked -p aegis-provision -- --help
```

The binaries are in `target/debug/`; add that directory to your `PATH` for the command-line examples. A source build is a development build, not a signed server package, and it has no optional features unless you add them.

| Directory | What it contains |
| --- | --- |
| [aegis-client](aegis-client/README.md) | Client: SOCKS5 and system-tunnel entry, enrollment, relay sessions |
| [aegis-server](aegis-server/README.md) | Relay: listeners, device authorization, enrollment authority, forwarding |
| [aegis-core](aegis-core/README.md) | Shared protocol, TLS, Brain and research code |
| [aegis-provision](aegis-provision/README.md) | Own-server installer: command line, library and interface for the apps |
| [aegis-geneva](aegis-geneva/README.md), [aegis-webrtc](aegis-webrtc/README.md), [aegis-web-carrier](aegis-web-carrier/README.md) | Optional packet strategies and carriers |
| [tools/macos/aegis-network-extension](tools/macos/aegis-network-extension/README.md) | macOS app and packet tunnel |
| [packaging](packaging/README.md), [scripts](scripts/README.md) | Packages, services, build and test scripts |
| [docs](docs/README.md) | Guides and references |

The [source map](docs/PROJECT-MAP.md) lists every crate.

## What comes next

- The `Frivane` name in services, configuration paths and the remaining programs.
- Standalone Rust libraries: Chrome-like QUIC, browser profiles and fingerprints, and Geneva packet strategies.
- An independent security audit.

## Security, contributing and licenses

- Report a vulnerability privately: **Security → [Report a vulnerability](https://github.com/Frivane/frivane/security/advisories/new)**. [Security policy](SECURITY.md)
- [Privacy](PRIVACY.md) · [Governance](GOVERNANCE.md) · [Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md)

Project code is dual-licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE). The Rust port of [Geneva](https://github.com/Kkevsterrr/geneva) credits the University of Maryland College Park (2020) under [BSD-3-Clause](packaging/licenses/geneva/LICENSE). Third-party notices: [NOTICE](NOTICE), [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).
