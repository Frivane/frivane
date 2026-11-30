# AEGIS

The project is being renamed to Frivane; binaries are currently named `aegis`.

AEGIS is a self-hosted tunnel for networks that use deep packet inspection (DPI) to slow, reset or block connections. You run a relay on a Linux server that you rent, invite your own devices, and send one application or a whole device through it. On each device a component called **Brain** watches how connections turn out and chooses which permitted path to try next.

It is meant for people who can administer a small server for themselves, their family or their team, and for developers and researchers who work on censorship-resistant transports. The client, relay and installer are written in Rust.

**Status: controlled beta.** There is no stable release. No central AEGIS service or account exists. Project relays are a temporary beta test stand, and nothing you install depends on them.

[How it works](#how-it-works) · [Technology](#technology) · [Status](#status) · [Threat model](#threat-model) · [Run your own server](#run-your-own-server) · [Build from source](#build-from-source)

## How it works

```mermaid
flowchart LR
    subgraph device["Your device"]
        apps["Application (SOCKS5)<br/>or system tunnel"] --> client["AEGIS client"]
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
| Encryption added by AEGIS | Between device and relay | None. Only the application's own encryption, such as HTTPS, protects the content. |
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

The Chrome-class setting covers the ClientHello. AEGIS does not claim that a whole session looks like a browser.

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

## Status

"Available today" means implemented in this source tree and covered by its tests, except where the cell says otherwise. It does not mean a signed release or a result on your network.

### Platforms

| Platform | Available today | In development | Planned |
| --- | --- | --- | --- |
| Linux client | SOCKS5 and system-tunnel modes; DEB and RPM packaging | Install, recovery and leak checks of exact packages on the release systems | First release: Ubuntu 24.04 and 26.04, Debian 13, AlmaLinux 9.8 |
| macOS client | Menu app, packet tunnel, **Own Server…** window | Acceptance of one exact notarized build, including long runs | First release |
| Android client | In real use on phones. Developed on a separate branch, so the app is not in this tree. | Formal acceptance of an exact build: device, wire and signing checks | First release |
| Own server on your VPS | Install, update, invite, revoke and remove over SSH ([accepted systems](docs/users/self-hosted.md#what-to-prepare)) | A release signing key and acceptance of exact server packages | First release |
| Windows client | Source for the tunnel, traffic filter and service; no signed driver | Deferred | After the first release |

### Capabilities

| Capability | Available today | In development | Planned |
| --- | --- | --- | --- |
| Enrollment | One-time invitations, per-device keys, renewal, revocation | Lifecycle checks on installed systems | — |
| Carrier choice | Failover between the carriers of a profile, tested over loopback | Switching on installed clients and on target networks | — |
| Browser-like TLS | Chrome-class ClientHello for TCP and QUIC, compared with captures of one Chrome version | Remaining HTTP/2, QUIC and session-shape differences | — |
| CDN and web carriers | CDN-fronted gRPC, HTTPS bridge, web-response | Acceptance through a real CDN and on installed clients | — |
| WebRTC | DataChannel behind a build feature | Media path through a selective forwarding unit (SFU) | — |
| LAN gateway | Source and virtual-machine tests | Recovery and expiry checks on the final build | — |
| Research methods | Eleven methods in Rust, off by default | Evidence on installed builds | — |
| Independent security audit | None | — | Before a stable release |

### Readiness

There is no stable release and no release date. Results are recorded for an exact commit and package; a passing CI run or an earlier measurement does not approve the current source. A stable release still needs exact installed clients, independent capture, acceptance on target networks and in day-long runs, independent review and release approval. [Profile limits](docs/architecture/profile-limits.md#readiness) · [Changelog](CHANGELOG.md)

## Threat model

| Who | What they see in relay mode | What AEGIS does | What AEGIS does not do |
| --- | --- | --- | --- |
| Access network, DPI | Relay or CDN address, the outer server name unless ECH hides it, packet sizes and timing. Also any traffic that does not go through AEGIS, including DNS of applications outside it | Encrypts content and destinations of the traffic it carries between device and relay; offers several carriers | Hide the relay's address, hide sizes and timing, or guarantee that any carrier gets through. DNS leak protection has not been established. |
| CDN edge, if you use one | Your address, the hostname, traffic volume; outer TLS ends there | Keeps an inner TLS session between an enrolled device and the relay that the edge cannot read | Protect older shared-token profiles in the same way |
| Your relay and its hosting provider | Destinations and timing, **and the content of any application that does not use its own end-to-end encryption** | Enforces device authorization and a target policy that by default refuses private, local and cloud-metadata destinations | Give you anonymity from the relay |
| Someone with a lost device | The keys on that device | Lets you revoke that device | Protect against malware or an administrator on the device itself |
| Network probes against the relay | An unauthenticated response | Answers with a decoy; enrolled sessions need a device certificate | Pass for an ordinary website. A server with a private certificate authority differs from a public site, and no current probe measurement exists. |

Direct mode adds no encryption and shows the destination to the access network. AEGIS is not an anonymity system. Full model: [threat model](docs/security/22-threat-model.md).

## Run your own server

You need a Linux VPS with an IPv4 address, SSH access, and an open TCP port 443. QUIC also uses UDP 443. [What to prepare](docs/users/self-hosted.md#what-to-prepare) lists the accepted systems and the remaining requirements.

**Before you start:** the installer accepts only server packages signed by a trusted release key. No release key has been published yet, so a regular build refuses every package. Until then the flow runs only in debug laboratory builds that accept your own key.

From the command line, with the paths and the fingerprint replaced by your own:

```sh
umask 077
PRIVATE="$HOME/aegis-laptop-a" && mkdir -m 700 "$PRIVATE"

# Install the relay and issue the first invitation
aegis-provision install --host vps.example.org --user owner \
  --identity-file /absolute/private/vps-login.key \
  --fingerprint 'SHA256:VERIFIED_HOST_KEY_FINGERPRINT' \
  --package /trusted/own-server-x86_64.aegis --pubkey /trusted/own-server.pub \
  --device-id laptop-a --product-mode socks-only --out-dir "$PRIVATE/first-device"

# On the device: redeem the invitation and write a client configuration
aegis-provision enroll-local --client-bin /trusted/aegis-client \
  --bundle-dir "$PRIVATE/first-device/bundle" --invitation "$PRIVATE/first-device/invitation" \
  --identity-dir "$PRIVATE/client-identity" --config-dir "$PRIVATE/client-config" \
  --device-id laptop-a

# Connect
/trusted/aegis-client --config "$PRIVATE/client-config/client.toml"
```

On a Mac, open **Own Server…** in the menu, enter the server address and SSH login, compare the host-key fingerprint with your hosting console, install, then choose **Connect**.

[Full self-hosting guide](docs/users/self-hosted.md) · [Own Server window](docs/clients/own-server-user-guide.en.md) · [Linux install](docs/users/linux/install.md) · [Linux modes](docs/users/linux/modes.md) · [Mac client](docs/platforms/macos/install-and-enable.md) · [Operator installation](INSTALL.md)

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

## Contributing, security and licenses

- [Contributing](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Outside contributions are not open yet.
- [Reporting a security problem](SECURITY.md). A public contact has not been appointed yet.
- [Privacy](PRIVACY.md) and [governance](GOVERNANCE.md).

AEGIS workspace code is dual-licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE). The Rust port of [Geneva](https://github.com/Kkevsterrr/geneva) credits the University of Maryland College Park (2020) under [BSD-3-Clause](packaging/licenses/geneva/LICENSE). See the [project notices](NOTICE) and [third-party notices](THIRD-PARTY-NOTICES).
