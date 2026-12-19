# Install Frivane

Linux and OpenWrt packages are named `frivane` since 0.3.55; services, configuration paths and the other programs keep the `aegis` name for now. You need a server you control and a separate invitation for each device. There is no central account or shared project server to sign up for.

## Get and verify the software

**Upgrading from 0.3.54.** Run the same Linux installer command again (`curl -fsSL https://github.com/Frivane/frivane/releases/latest/download/get-frivane.sh | sudo bash`). An enrolled device prints `Updated to 0.3.55` and needs no new invitation. For downloaded packages, keep `/etc/aegis` and `/var/lib/aegis` in place and follow the [upgrade steps](docs/users/linux/install.md#update-and-version-rollback).

Choose your platform's files from [Releases](https://github.com/Frivane/frivane/releases). Linux packages target Ubuntu 24.04/26.04, Debian 13 and AlmaLinux 9.8 on x86_64 or arm64. Client releases also cover macOS, Android 10+ (arm64) and Windows 11 x64 ([Windows guide](docs/platforms/windows/friends-guide-en.md)).

Before executing an installer, follow [download verification](README.md#verify-what-you-downloaded). Check the signed Linux manifest and the package hashes it contains. Keep the platform's signature checks enabled on macOS and Android.

## Set up your server

Prepare a Linux VPS with SSH access and confirm its SSH host-key fingerprint through your hosting console. The Own Server installer supports Ubuntu 22.04/24.04/26.04 and Debian 12/13 on x86_64 or arm64; these server prerequisites differ from the Linux client platform list above.

- The [self-hosting guide](docs/users/self-hosted.md) covers the command-line route, signed server packages and the first invitation.
- The [Own Server guide](docs/clients/own-server-user-guide.md) explains the app's server form, fingerprint check, installation and device management.

Keep SSH credentials and server authority keys private. Transfer only the access bundle and invitation intended for the receiving device.

## Connect a device

Redeem the one-time invitation on the device. For the command-line route, follow [enroll and connect](docs/users/self-hosted.md#2-enroll-and-connect-that-client).

| Client | Guide |
| --- | --- |
| Linux | [Installation](docs/users/linux/install.md), [traffic modes](docs/users/linux/modes.md), [recovery](docs/users/linux/recovery.md) |
| macOS | [User guide](docs/platforms/macos/user-guide.md), [installation reference](docs/platforms/macos/install-and-enable.md) |
| Android | [User guide](docs/platforms/android/user-guide.md). The [Android source note](docs/platforms/android/README.md) explains which integration code is in this repository. |

A SOCKS proxy carries traffic from applications configured to use it. A system tunnel requires the platform's installation and permission steps. Choose the mode for your intended use and follow its prerequisites.

## Maintain your installation

Issue a new invitation for each additional device. Use the [server lifecycle guide](docs/clients/own-server-lifecycle.md) for updates and device revocation, and the platform guide for client updates or removal. Store invitations, device identities and diagnostic logs privately.

For source builds, see [local development](docs/development/local-development.md). For security reports, follow the [security policy](SECURITY.md).
