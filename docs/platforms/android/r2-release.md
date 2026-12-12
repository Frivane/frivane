# Android 0.1.0-r2 release: key rotation and own-server owner key

2026-11-12, mobile branch `degree/android-owl-20261112`. Not merged into
main, round12 or beta.

## Owner decisions

- **Signing.** Sign with the existing release key and rotate to it from the r1
  signer with APK Signature Scheme v3, so r2 installs over r1 without
  uninstalling.
- **Own-server key.** Create the permanent own-server package owner key.

## Signing

| Role | Certificate | SHA-256 |
| --- | --- | --- |
| r1 signer, old | mac-builder AGP debug key, `CN=Android Debug`, RSA 2048 | `074ca612701b1a6031f1eb07cc04ce193fae0e4272232a0c94f3f238d9f06233` |
| r2 signer, current | `~/aegis-agents/android-r1-release.keystore`, alias `aegis-release`, `CN=AEGIS Android release`, EC P-256 | `2358386dd802c2ec382019553d3908663b42442b5b8d72d1eec2ac85a29afd27` |

**Lineage.** `apksigner rotate` created it once on mac-builder, from the debug key to the release key.
- Location: `~/aegis-agents/android-r1-release.lineage`, mode 0600, SHA-256 `50df6389…`.
- Default capabilities: installed data, shared UID, permission and auth are true. Rollback is **false**, so an APK signed only with the old key cannot replace r2.
- No key was created or changed.

**Re-signing.** `android/scripts/sign-release-rotation.sh` re-signs the AGP release APK:
- v1 off, v2 on, v3 on;
- `--rotation-min-sdk-version 28`, so the rotated signer applies on every supported SDK (minSdk 29);
- apksigner reads the release password from the 0600 pass file and never prints it.

The script refuses to run without an existing lineage. `apksigner verify` with the APK's minSdk reports v3 = true. With `--min-sdk-version 24` it also reports a v2 block.

## Own-server package owner key

**What it signs.** `AEGISOWN1` packages: a Linux `aegis-server` ELF plus `install-own-server.py`, with an Ed25519 signature over the manifest. Release staging (`android/scripts/stage-own-server-assets.py`) embeds only `aegis-provision/keys/own-server-owner.pub` and refuses the lab key.

**Key.** Made on mac-builder with this tree's `aegis-provision keygen`.
- Directory `~/aegis-agents/own-server-owner/`, mode 0700.
- Private key in `secret/owner.key`, mode 0600, PKCS#8 Ed25519.
- Public hex `920c6720403cc77e7881a83d5de05d74670629f03e7f47378153143b35487a32`.
- SHA-256 of the raw 32-byte key: `de98d45aea03fa288f1a25768a4a97aeb511db2b76581c9ce721dbc964225eaa`.

**Packages.**
- Packed with this tree's `aegis-provision pack`. The installer SHA-256 is `42c4a624…`, the same as this tree's `INSTALLER_SOURCE`.
- The server ELFs are the ones in the Android lab packages, built on linux-builder from this tree with a maximum of GLIBC 2.34:
  - x86_64 `7f4f9df2…`;
  - aarch64 `2346fc8b…`.
  `aegis-server` has not changed on this branch since then.
- Resulting packages: x86_64 `e30b5ff6…`, aarch64 `d7eef888…`.

**Verification.**
- `verify` passes against the owner public key and fails against the lab key.
- Release staging exits 0 with the owner packages and 3 with the lab packages.
- Debug staging with the lab key exits 0.

**Not yet verified.** No install from the phone onto a VPS has been run with the owner-signed packages.

## Release build

The build ran on mac-builder, offline, from a `git archive` copy of `c75a593d`. It followed the release half of `build-rust-jni.sh`, and the release `.so` was built with the path-remap flags.

Release gates, all PASS:
- `reject_release_text` on the `.so` and on `classes.dex`;
- the nm checks;
- the release signer is not the debug certificate.

`assembleRelease` used R8 and resource shrinking. The resulting APK:
- not debuggable: no `android:debuggable` attribute;
- org.aegis.android 2 / 0.1.0-r2;
- arm64-v8a only;
- `assets/own/verify.pub` is the owner key.

After `sign-release-rotation.sh`: `AEGIS-Android-r2.apk`, 30341332 bytes, SHA-256
`708ff02f4ed3ddb7d58b5cc36ff453a99769bef05868e1920e6a49bc5b4cdf34`.

## Emulator checks

All sessions were read-only AVDs on free ports of mac-builder. Fixtures were disposable local copies of `local-relay-fixture.py`; the live relay was not used.

**API 36 (Android 16) and API 29 (Android 10): upgrade over r1.**
1. r1 `f1f05a7a` installed.
2. As root, a marker file was written into `files/`.
3. `adb install -r` of r2: Success, with no uninstall.
4. After the upgrade:
   - versionCode moved from 1 to 2;
   - the app UID and `firstInstallTime` are unchanged;
   - `dumpsys` shows past signatures `[c74452c0, 95661f6c]`;
   - the marker content and owner are unchanged;
   - on API 36, r1's enrollment files (`bundle/`, `identity/`) keep the same names, sizes and owner.

**Clean install.** r2 installed on clean sessions of API 36 and API 29: Success. Welcome shows the owl.

**API 29 enrollment.**
- The r2 release enrolled from an `aegis-invite:` link.
- The profile was v4 **without a top-level `dns_upstream`**, which is the format r1 accepts.
- Result: Protected, `Auto → Chrome TLS`, tun0 up.

**API 36: a completed r1 enrollment carried into r2.**
- r1 refuses a profile with a top-level `dns_upstream`.
- This branch's authority rejected r1's request ("enrollment challenge or key input invalid"), so the first fixture runs left r1 mid-enrollment and are kept as failed receipts.
- The successful run used a fixture with release builds of `aegis-server` and `aegis-client` of the main branch from the shared artifact directory on mac-builder of 10 November, 20:48: server `43fc602a…`, client `65040647…`. The exact commit of these builds is not recorded.
- r1 enrolled and reached Protected with its file key.
- `install -r` of r2 succeeded. `bundle/`, `config/` and `identity/`, including `device.pem` and `device.key`, kept the same names, sizes and owner.
- r2 opened on the home screen as Disconnected, labelled `relay.t91.invalid`, not on Welcome.
- One tap moved it to Protected, `Auto → Chrome TLS`, with VPN CONNECTED and validated, without a new invitation.

**Not verified:**
- Enrollment of r2 against the live relay.
- A physical phone.
- An own-server install from the phone with the owner-signed packages.
