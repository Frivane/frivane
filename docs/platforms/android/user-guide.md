# Frivane for Android

This guide is for a person invited to use Frivane on an Android phone. The
file in the release is named `Frivane-Android-<version>-r<number>.apk`.
Releases up to 0.3.51 used the name `AEGIS-Android-…` for the same app.

[English](user-guide.md) · [Русский](user-guide.ru.md) · [Español](user-guide.es.md)

## What you need

- A phone with Android 10 or later and a 64-bit ARM processor (arm64).
- `Frivane-Android-….apk` and `SHA256SUMS-macos-android` from the same
  [release](https://github.com/Frivane/frivane/releases).
- One invitation from the owner of the server: a file, a link, or a QR
  code, sent to you in private.

## Check the APK

On the computer where you downloaded the release, compare the APK with
`SHA256SUMS-macos-android` from that same release. In the folder that
contains the APK:

```sh
shasum -a 256 Frivane-Android-*.apk
```

On Linux, the same check is:

```sh
sha256sum Frivane-Android-*.apk
```

Open `SHA256SUMS-macos-android` and find the line that names
`Frivane-Android-….apk`. Install the APK when the 64-character hash
on that line and the hash printed by the command are the same. When they
differ, download the APK again from the same release and repeat the check.

The hash identifies the file in the release list. Keep Android's signature
check on when the phone installs the app. The same rule is in
[Verify what you downloaded](../../../README.md#verify-what-you-downloaded).

Copy that APK to the phone.

## Install

Open the APK on the phone. Android asks you to allow the program that
opened the file — the browser or the Files app — to install an app from
that source. This is the permission often called unknown sources. It
applies to that program, so this release APK can be installed. Allow it,
return to the install screen, and confirm the installation.

## Accept the invitation

The invitation works once, and only within 24 hours of the moment the
owner created it. After it has been used, or after those 24 hours, ask
the owner for a new invitation.

In the app, use the action that matches what you received. The app offers
the actions available on this release:

- **Open file** — choose the invitation file.
- **Paste link** — paste the invitation link.
- **Scan QR** — scan the invitation QR code.

If another app or a website opened the link, Frivane first shows the
server's name and the fingerprint of its certificate. Accept only an
invitation you expected, and compare the fingerprint with the owner. The
VPN does not start by itself after that: press **Connect**. Open an
invitation file from inside Frivane.

The phone creates its own key while it accepts the invitation and stores
that key in the Android Keystore. The key stays on this phone. Keep the
invitation to yourself.

## Allow the VPN

Frivane uses Android's system VPN. When you connect, Android asks you to
allow a VPN connection for this app, if that permission is not already in
place. Allow it. The phone can then send its traffic through the tunnel.

## Connect and disconnect

Press **Connect** to start the tunnel. Press **Disconnect** to stop it.
After you disconnect, the phone uses its ordinary connection again.

If the server does not answer, the VPN stays up. The screen shows **No
connection**, traffic does not leave outside the VPN, and the app keeps
trying. To use the internet without the VPN, press **Disconnect**.

## Connected, but websites do not open

The phone's access is a certificate. By default it lasts 30 days. The
owner of an existing server can choose a shorter lifetime. A certificate
cannot last longer than the server's signing authority.

Renewal becomes due after two thirds of that lifetime: 20 days when the
certificate lasts 30 days. The app renews it on its own while it is
running, or when you connect. Renewal needs the server to be reachable,
and it needs the owner to still allow this device.

When the app is connected and websites still do not open, press
**Disconnect**, then **Connect**. A certificate that is still valid is
renewed on that connection.

A certificate that has already expired is replaced by a new invitation
from the owner of the server. Accept it with **Open file**, **Paste
link**, or **Scan QR**.

## Remove the app

Remove the app from the phone the way you remove any other app: from the
home screen, or from the phone's list of apps in Settings. The VPN
permission is removed with the app.

The server keeps the device on its list until the owner revokes it. When
this phone should lose access, ask the owner to revoke that device.

Parent: [Android](README.md).
