<h1 align="center">Frivane</h1>

<p align="center"><b>Your own tunnel through networks that block, slow or reset connections.</b><br>
Self-hosted · per-device keys · no central service · Rust</p>

<p align="center">
<a href="https://github.com/Frivane/frivane/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/Frivane/frivane"></a>
<a href="LICENSE-MIT"><img alt="License" src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue"></a>
</p>

> Frivane is the new name of the project formerly called **AEGIS**. Programs, packages and commands are still named `aegis`; they will be renamed in a later release.

Frivane is a self-hosted tunnel for networks that use deep packet inspection (DPI) to slow, reset or block connections. You run a relay on a Linux server that you rent, invite your own devices, and send one application or a whole device through it. On each device a component called **Brain** watches how connections turn out and chooses which permitted path to try next.

It is meant for people who can administer a small server for themselves, their family or their team, and for developers and researchers who work on censorship-resistant transports. The client, relay and installer are written in Rust.

**First public release: 0.3.50.** Linux, macOS and Android. There is no central Frivane service or account: everything runs on a server you control.

[Quick start](#quick-start) · [Download](#download) · [How it works](#how-it-works) · [Technology](#technology) · [Threat model](#threat-model) · [Run your own server](#run-your-own-server) · [Build from source](#build-from-source)

## Quick start

Three steps: install the relay on your server, invite a device, connect it. You need a Linux VPS you control (see [Run your own server](#run-your-own-server)) and the files from the [latest release](https://github.com/Frivane/frivane/releases/latest).

**1. Install the relay on your VPS** (from your own computer, over SSH):

```sh
aegis-provision install --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:YOUR_VERIFIED_VPS_HOST_KEY' \
  --state-dir "$PRIVATE/ssh-state" \
  --package /trusted/own-server-x86_64.aegis --pubkey /trusted/own-server.pub \
  --device-id laptop-a --product-mode socks-only --carriers tcp-only \
  --out-dir "$PRIVATE/first-device"
```

It checks the host key you confirmed, installs the signed server package and writes the first device's bundle (four public files) and its one-time invitation to `first-device/`. On a Mac you can do the same in the app: **Own Server…**.

**2. Connect a device.** Copy that device's bundle and invitation to it through a channel you trust, then:

| Device | What to do |
| --- | --- |
| Linux, one application (SOCKS5) | `aegis-provision enroll-local --client-bin /trusted/aegis-client --bundle-dir "$PRIVATE/first-device/bundle" --identity-dir "$PRIVATE/client-identity" --config-dir "$PRIVATE/client-config" --invitation "$PRIVATE/first-device/invitation" --device-id laptop-a`, then `aegis-client --config "$PRIVATE/client-config/client.toml"` and point the application at the local SOCKS5 port |
| Linux, whole system | Install the client package from the release and run the system installer: [Linux install guide](docs/users/linux/install.md) |
| macOS | Unzip `AEGIS-macOS-67.zip`, move the app to Applications, then either set up your server with **Own Server…** or import a prepared invitation folder with **Choose Folder…**, and press **Connect**. [macOS guide](docs/platforms/macos/user-guide.md) |
| Android | Install `AEGIS-Android-0.3.50-r7.apk` from the release. The Android app lives on a separate branch; its step-by-step guide will be published with it. [Android notes](docs/platforms/android/README.md) |

The device creates its own private key; the invitation works once.

**3. Add more devices** — one invitation each:

```sh
aegis-provision invite --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:YOUR_VERIFIED_VPS_HOST_KEY' \
  --state-dir "$PRIVATE/ssh-state" \
  --package /trusted/own-server-x86_64.aegis --pubkey /trusted/own-server.pub \
  --device-id phone-b --product-mode socks-only --out-dir "$PRIVATE/phone-b"
```

### Everyday commands (Linux system client)

| Task | Command |
| --- | --- |
| Status | `sudo systemctl --no-pager status aegis-client.service` |
| Version | `sudo aegis-client --version` |
| Active profile | `sudo aegis-client profile show` |
| Stop / start | `sudo systemctl stop aegis-client.service` · `sudo systemctl start aegis-client.service` |
| Install log | `sudo tail -f /var/log/aegis-install.log` |
| Check a config before use | `aegis-client --config client.toml --validate-config` |

Problems and recovery: [Linux recovery](docs/users/linux/recovery.md) · [Linux modes](docs/users/linux/modes.md) · [All user guides](docs/users/README.md)

## Download

| Platform | File in [Releases](https://github.com/Frivane/frivane/releases/latest) | Notes |
| --- | --- | --- |
| Linux: Ubuntu 24.04 / 26.04, Debian 13, AlmaLinux 9.8 (x86_64, arm64) | `aegis-client_*.deb`, `aegis-client-*.rpm`, `aegis-*-linux-*.tar.gz` | Server packages are in the same release. [Install guide](docs/users/linux/install.md) |
| macOS | `AEGIS-macOS-67.zip` | Signed with Developer ID and notarized by Apple. Includes the **Own Server…** window |
| Android 10+ (arm64) | `AEGIS-Android-0.3.50-r7.apk` | |

Windows is not part of this release.

### Verify what you downloaded

Linux manifests carry detached Ed25519 signatures. Check them with the [release public key](scripts/release-ed25519-public.pem) from a trusted copy of this repository (OpenSSL 3+):

```sh
openssl pkeyutl -verify -pubin -inkey scripts/release-ed25519-public.pem -rawin \
  -in release.manifest.json -sigfile release.manifest.json.sig
```

Then compare each package's SHA-256 with the verified manifest. `SHA256SUMS-linux` and `SHA256SUMS-macos-android` list every file; a checksum alone does not prove who made the file. Keep the macOS and Android platform signature checks on.

## How it works

```mermaid
flowchart LR
    subgraph device["Your device"]
        apps["Application (SOCKS5)<br/>or system tunnel"] --> client["Frivane client"]
        client -->|"attempt outcomes"| brain["Brain"]
        brain -->|"order of paths to try"| client
    end
    client -->|"carrier 1: QUIC"| net["Access network<br/>(may use DPI)"]
    client -.->|"carrier 2: HTTP/2"| net
    net --> relay["Relay on your server"]
    relay -->|"target policy"| dest["Destination"]
```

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
| Device-to-relay session | TLS 1.3 with certificates on both sides (rustls), inside the outer connection | Default for enrolled devices |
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
| Access network, DPI | Relay or CDN address, the outer server name unless ECH hides it, packet sizes and timing. Also any traffic that does not go through Frivane, including DNS of applications outside it | Encrypts content and destinations of the traffic it carries between device and relay; offers several carriers | Hide the relay's address, hide sizes and timing, or guarantee that any carrier gets through. DNS leak protection has not been established. |
| CDN edge, if you use one | Your address, the hostname, traffic volume; outer TLS ends there | Keeps an inner TLS session between an enrolled device and the relay that the edge cannot read | Protect older shared-token profiles in the same way |
| Your relay and its hosting provider | Destinations and timing, **and the content of any application that does not use its own end-to-end encryption** | Enforces device authorization and a target policy that by default refuses private, local and cloud-metadata destinations | Give you anonymity from the relay |
| Someone with a lost device | The keys on that device | Lets you revoke that device | Protect against malware or an administrator on the device itself |
| Network probes against the relay | An unauthenticated response | Answers with a decoy; enrolled sessions need a device certificate | Pass for an ordinary website. A server with a private certificate authority differs from a public site, and no current probe measurement exists. |

Direct mode adds no encryption and shows the destination to the access network. Frivane is not an anonymity system. Full model: [threat model](docs/security/22-threat-model.md).

## Run your own server

You need a Linux VPS with an IPv4 address, SSH access and open TCP port 443 (QUIC also uses UDP 443). [What to prepare](docs/users/self-hosted.md#what-to-prepare) lists the supported systems.

- **Mac:** open **Own Server…** in the menu, enter the server address and SSH login, compare the host-key fingerprint with your hosting console, install, then choose **Connect**. [Own Server guide](docs/clients/own-server-user-guide.en.md)
- **Command line:** `aegis-provision` installs a signed server package over SSH, issues one-time invitations and enrolls devices. [Self-hosting guide](docs/users/self-hosted.md)

Every device gets its own one-time invitation and its own key. Lost a device? Revoke it on your server.

[Linux install](docs/users/linux/install.md) · [Linux modes](docs/users/linux/modes.md) · [macOS user guide](docs/platforms/macos/user-guide.md)

## Build from source

Install the [build prerequisites](docs/development/local-development.md) and the [pinned Rust toolchain](rust-toolchain.toml), then run these commands from the repository root:

```sh
cargo build --locked -p aegis-client -p aegis-server --bins
cargo test --locked -p aegis-core --lib brain
cargo run --locked -p aegis-provision -- --help
```

A source build is a development build, not a signed package, and it has no optional features unless you add them.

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

- Desktop app for Linux (Ubuntu, Debian, AlmaLinux) with a window instead of commands.
- The `Frivane` name in programs and packages.
- Standalone Rust libraries: Chrome-like QUIC, browser profiles and fingerprints, and Geneva packet strategies.
- An independent security audit.

## Security, contributing and licenses

- Report a vulnerability privately: **Security → [Report a vulnerability](https://github.com/Frivane/frivane/security/advisories/new)**. [Security policy](SECURITY.md)
- [Privacy](PRIVACY.md) · [Governance](GOVERNANCE.md) · [Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md)

Project code is dual-licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE). The Rust port of [Geneva](https://github.com/Kkevsterrr/geneva) credits the University of Maryland College Park (2020) under [BSD-3-Clause](packaging/licenses/geneva/LICENSE). Third-party notices: [NOTICE](NOTICE), [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).
