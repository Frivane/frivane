# Frivane

Frivane is a self-hosted tunnel for connecting through networks that inspect or restrict traffic. You run a server you control and connect your own devices using one-time invitations. There is no central service or project account.

The project is being renamed to **Frivane**; programs and packages are still named `aegis`.

## What it does

- Encrypts traffic between your device and your server.
- Gives each device its own identity, with invitations, certificate renewal and revocation managed by the server owner.
- Supports a per-application SOCKS5 proxy and system-tunnel modes, depending on the platform and configuration.
- Can try another configured carrier when a connection fails, including QUIC and HTTP/2.

Your server forwards the connection to its destination. Keep using HTTPS and other application encryption: the tunnel protects the device-to-server connection, and the server remains a point of trust. Connection success depends on your network and server. See the [threat model](docs/security/22-threat-model.md).

## Platforms

- **Linux:** Ubuntu 24.04/26.04, Debian 13 and AlmaLinux 9.8; x86_64 and arm64.
- **macOS.**
- **Android 10+:** arm64. The Android app is maintained separately from this source tree.

Windows is not included in this release.

## Quick start

Get the software for your platform from [Releases](https://github.com/Frivane/frivane/releases) and verify it before installation.

1. **Install your server.** Prepare a Linux VPS with SSH access, then follow the [self-hosting guide](docs/users/self-hosted.md#what-to-prepare). The [Own Server guide](docs/clients/own-server-user-guide.en.md#how-to-install) describes the app's installation flow.
2. **Invite a device.** Create a one-time invitation on your server and transfer it privately with the device's access bundle. Follow [installation and the first invitation](docs/users/self-hosted.md#1-install-on-your-vps-and-issue-the-first-device-invitation).
3. **Connect.** Redeem the invitation on the device, then start the client. See [enroll and connect](docs/users/self-hosted.md#2-enroll-and-connect-that-client), [Linux installation](docs/users/linux/install.md) or the [macOS user guide](docs/platforms/macos/user-guide.md).

For more devices, issue a separate invitation for each. Keep invitations and device keys private.

## Verify downloads

Linux release manifests have detached Ed25519 signatures. Use the [release public key](scripts/release-ed25519-public.pem) from a trusted copy of this repository. With the manifest and its matching `.sig` file downloaded from the release, run from the repository root (OpenSSL 3 or newer):

```sh
openssl pkeyutl -verify -pubin \
  -inkey scripts/release-ed25519-public.pem -rawin \
  -in release.manifest.json -sigfile release.manifest.json.sig
```

Require a successful signature check, then compare the package's SHA-256 hash with its entry in the verified manifest. Repeat for the client manifest if you are installing a client package. The release also supplies `SHA256SUMS-linux` and `SHA256SUMS-macos-android` for checksum checks; a checksum alone does not authenticate a download. Keep macOS and Android's platform signature checks enabled.

## Documentation and source

Start with the [documentation index](docs/README.md). To build the Rust client and server, follow [local development](docs/development/local-development.md) with the [pinned toolchain](rust-toolchain.toml).

## Security

Report suspected vulnerabilities privately through **Security → Report a vulnerability** in [this repository](https://github.com/Frivane/frivane/security/advisories/new). See the [security policy](SECURITY.md) and [privacy information](PRIVACY.md).

## Licenses

Project code is dual-licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE). Third-party components have their own licenses; see [NOTICE](NOTICE) and [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES), including the Geneva component's [BSD-3-Clause license](packaging/licenses/geneva/LICENSE).
