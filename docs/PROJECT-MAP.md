# Source map

The [workspace manifest](../Cargo.toml) lists the Rust packages built together. Use the crate guide to find its public interface, main consumers and tests. Platform apps can have their own manifests and release process.

## From installation to a connection

1. **Provision.** The installer authenticates the VPS over SSH, checks the operating system and installs an Ed25519-signed server package. The relay issues the first device invitation. [Provisioning](../aegis-provision/README.md)
2. **Enroll.** The client prepares its device identity, redeems the invitation with the authority on the VPS, saves its profile and pins the SHA-256 digest of that profile. The profile itself carries no signature. [Device enrollment](users/self-hosted.md)
3. **Carry traffic.** The client accepts application traffic through SOCKS5 or a platform tunnel. Its profile determines the carrier and the authentication required by the relay. [Protocol guide](transports/README.md)
4. **Forward.** The relay enforces its target policy before forwarding an authorized request. [Server](../aegis-server/README.md)

## Runtime workspace

| Crate | Responsibility |
| --- | --- |
| [aegis-desktop](../aegis-desktop/README.md) | Linux invitation UI, fixed polkit helper, four distribution plans and companion DEB/RPM builder |
| [aegis-client](../aegis-client/README.md) | SOCKS ingress, OS tunnel integration, client configuration and outbound relay sessions |
| [aegis-boot-policy/cloud_inert](../aegis-boot-policy/src/cloud_inert/README.md) | Cloud-init structural proof and classic amd64 whole-image/owner/boot join; installed qualification pending |
| [aegis-server](../aegis-server/README.md) | Relay listeners, session admission, enrollment authority and forwarding |
| [aegis-vm-detect](../aegis-vm-detect/README.md) | Linux guest facts for client, desktop and privsep; [client path limits](../aegis-client/src/vm_runtime/README.md) |
| [aegis-core](../aegis-core/README.md) | Shared protocol types, TLS, routing decisions and research algorithms |
| [aegis-provision](../aegis-provision/README.md) | SSH setup, server lifecycle and device enrollment interfaces used by clients |
| [aegis-own-server-policy](../aegis-own-server-policy/README.md) | Package trust roots, signed manifest and version policy shared by installer and server |
| [aegis-capture-privsep](../aegis-capture-privsep/README.md) | Privileged Linux TUN owner and descriptor handoff to an unprivileged worker |
| [aegis-android-jni](../aegis-android-jni/README.md) | Rust–Android integration boundary. The Android app is in real use on phones, is developed on a separate branch and is not in this tree. Formal acceptance of an exact build remains open. This crate proves that the symbols in this tree build and load. |
| [aegis-chrome-profile](../aegis-chrome-profile/README.md) | Versioned transport-profile data shared by TLS, QUIC and HTTP/2 |
| [aegis-quic-boring](../aegis-quic-boring/README.md) | QUIC crypto integration for Quinn and its native TLS backend |
| [aegis-web-carrier](../aegis-web-carrier/README.md) | Framing for the owned HTTPS request/reply carrier |
| [aegis-webrtc](../aegis-webrtc/README.md) | Optional WebRTC DataChannel carrier and signaling interfaces |
| [aegis-fingerprint](../aegis-fingerprint/README.md) | Parsing and comparison of observed handshake fingerprints |
| [aegis-knowledge](../aegis-knowledge/README.md) | Corpus manifests, integrity checks and prior observations |
| [aegis-geneva](../aegis-geneva/README.md) | Packet-strategy representation, offline evaluation and the optional Linux bridge |

Локальная подсказка о стране выхода выделена в
[модуль exit_timezone](../aegis-client/src/exit_timezone.rs) библиотеки клиента.
Он принимает готовые локальные данные; подключение флота и UI описано в
проекте TCP выхода.

## Tooling workspace

| Package directory | What it owns |
| --- | --- |
| [tools/measure](../tools/measure/README.md) | Measurement artifacts and summaries |
| [tools/transport-lab](../tools/transport-lab/README.md) | Controlled transport experiments and fixtures |
| [tools/witness](../tools/witness/README.md) | Independent classification of observations |
| [tools/panic-release-proof](../tools/panic-release-proof/README.md) | Release-profile test of panic unwinding and guard cleanup |
| [tools/macos-utun-lab](../tools/macos-utun-lab/README.md) | Controlled tests of the macOS tunnel descriptor and helper |
| [tools/windows/aegis-winctl](../tools/windows/aegis-winctl/README.md) | Windows tunnel, service and lifecycle controller |

The [macOS NetworkExtension](../tools/macos/aegis-network-extension/README.md) has a separate Cargo manifest. The [packaging directory](../packaging/README.md) contains the host service definitions and package templates. See the [development guide](development/local-development.md) for build and test commands and the [research matrix](research/implementation-and-composition.md) for individual models.

The split-DEB validator reconstructs its pinned removal-hook template in
[release_removal_template.rs](../tools/measure/src/release_removal_template.rs).
