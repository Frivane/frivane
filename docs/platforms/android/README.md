# Android

Android is in real use on phones and is in the first-release plan. This Android branch contains the app and its Rust JNI integration. Formal acceptance of one exact signed release file remains open.

[Android JNI](../../../aegis-android-jni/README.md) is the integration boundary in this tree. This folder does not add an install procedure or a VpnService workflow.

## Batch synchronization, 23 November 2026

`degree/android-batch-sync-20261123` integrates batch `e7a04464` into Android
base `630332c3`; mobile changes are not merged back into the batch. Android
package installation now uses the compiled `aegis-own-server-policy::RELEASE_KEYS`
roster. It is empty pending the owner key ceremony, so release staging and
installation refuse laboratory and legacy adjacent keys. The former packaged
public-key file is removed. This does not undo the existing real-use record.

The Android Rust notice graph is regenerated for the merged lock and JNI
`aarch64-linux-android` / `chrome` scope. Native provenance is exposed through
`aegis_android_build_commit`; the actual stripped library must contain the
injected source commit. Signed server packages, a release APK, owner signing,
Android 10–16 repeat acceptance and the phone checks remain separate B-15 work.

## Batch synchronization, 24 November 2026

`degree/android-sync-20261124` integrates batch `cd6a4e82` (typed target refusal
and the items before it) on top of `458b1c20`. Only the change log and the six
R10 pin files conflicted. Mobile changes are still not merged into the batch.

## Known limit: invitation links on Android 10–12L

When an invitation link is opened on Android 10, 11, 12 or 12L (API 29–32), the
system `ActivityTaskManager` line in the device log contains the whole link,
including its one-use token. The app does not write it and cannot stop it. From
Android 13 the line ends after the scheme. Reading the device log needs a USB
debugging connection or a privileged app. On these versions prefer the QR code
or the invitation file; the token is single-use and expires.

## Local documents

- [User guide](user-guide.md) ([Russian](user-guide.ru.md), [Spanish](user-guide.es.md)): messenger voice on the phone
- Android r1 build and emulator record
- Offline build script
- [G1 owl icon assets and verification](owl-icon-g1.md)
- [0.1.0-r2 release: v3 key rotation and own-server owner key](r2-release.md)
- [Mobile data latency: causes, lab numbers, fixes (12 November)](mobile-latency-20261112.md)

Parent: [documentation](../../README.md). Source/design documents and procedures
do not establish installed-client, field or release acceptance.
