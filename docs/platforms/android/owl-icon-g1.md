# G1 — Android owl icon

## Assets

The source is `assets/branding/aegis-owl-logo.png`, byte-identical to
`7e4971239cfe567d6700de6fc09659a96629d2ba:assets/branding/aegis-owl-logo.png`.
SHA-256: `97d2a0bed42cd99bd306b5c3548953a23a1e0d4b09eb47bf2eda51927d7613f6`.
The file already had these bytes in this working copy; no unrelated main changes
were imported.

`assets/make-android-icons.py` uses Python's standard library and macOS `sips`.
Pillow was not installed, and nothing was downloaded. It isolates the existing
owl from the opaque artwork's HUD and wordmark; it does not generate a new logo.
The flat background `#000A14` is sampled at `(256, 8)` in the macOS artwork.

| Density | Adaptive foreground, 108dp | Legacy square/round, 48dp |
| --- | --- | --- |
| mdpi | 108 × 108 | 48 × 48 |
| hdpi | 162 × 162 | 72 × 72 |
| xhdpi | 216 × 216 | 96 × 96 |
| xxhdpi | 324 × 324 | 144 × 144 |
| xxxhdpi | 432 × 432 | 192 × 192 |

All foreground ink fits within the central **66dp safe circle**, not merely its
bounding square. Both adaptive XMLs reference `@mipmap/ic_launcher_foreground`.
The old foreground shield vector is removed. Legacy resources are supplied even
though the current application has `minSdk = 29`; no SDK levels were changed.

The monochrome and notification vectors share a simplified spread-wing owl with
transparent eyes and beak, one white fill, and no background. The notification
viewport is 24dp. The monochrome version has a 108dp canvas and a safe-circle
transform. Existing notification and Quick Settings resource references remain
unchanged.

## Offline previews and repeatable checks

Run from the repository root:

```sh
python3 assets/make-android-icons.py
python3 assets/make-android-icons.py --check
python3 assets/test-android-icons.py
```

Native-resolution previews for **all five densities** are in
`assets/branding/android-preview/`. Each `<density>-sheet.png` has five columns:
transparent foreground, legacy square, legacy round, example themed icon, and
notification at 24dp. Individual PNGs are supplied as well. Themed previews show
an example launcher palette, not a new application color setting.

2026-11-12 checks in this working copy:

- Six structural tests PASS: source digest; raster dimensions and foreground
  safe circle; legacy alpha/background; manifest/adaptive references; single-color
  vector geometry; preview presence and notification dimensions.
- Regeneration `--check`: 49 generated files byte-identical, PASS.
- Local SDK build-tools 36.0.0 `aapt2 compile --dir android/app/src/main/res -o
  <temporary-path>/android-owl-resources.zip`: exit 0. This is resource-only
  validation, **not** an APK build or a packaged-resource reference check.
- Contact sheets for all five densities inspected visually.
- `git diff --check`: PASS.

## APK verification blocked — not release acceptance

Two SSH attempts to `mac-builder` (`its LAN address`) failed with
`No route to host`. No APK was built; **APK SHA-256 is unavailable**. No
`aapt2 dump badging`, `apkanalyzer`, installation, or launcher screenshot of the
new resources is claimed. The local SDK has no emulator executable; PNG previews
are provided instead. No Gradle/Cargo build was run on the owner's Mac.

The r1 procedure was located in `android/PROGRESS.md`,
`android/scripts/build-rust-jni.sh`, and its Android history (including
`493bca43`, `ffb948f2`, and `31d8abec`). It uses only mac-builder's existing offline
NDK/Compose/Kotlin/Gradle caches, `JAVA_HOME` from Android Studio,
`ANDROID_HOME=$HOME/Library/Android/sdk`, and:

```sh
./gradlew assembleDebug --offline --no-daemon --max-workers=4
./gradlew assembleRelease --offline --no-daemon --max-workers=4
```

Once mac-builder is available, reuse the documented r1 build prerequisites in an
isolated copy and existing signing files without creating/changing keys. The
full build script has an `ensure_release_keystore` creation path, so do not run
it blindly under this task's no-key-changes constraint. Release also requires
owner-signed own-server packages; do not bypass that gate or use the lab key.
For an icon-only rebuild with matching prebuilt JNI/shell artifacts, use the
above offline Gradle task and the existing `AEGIS_PROVISION_BIN` verifier.

After the APK exists on mac-builder, run its SDK tools:

```sh
"$ANDROID_HOME/build-tools/36.1.0/aapt2" dump badging "$APK"
"$ANDROID_HOME/build-tools/36.1.0/aapt2" dump resources "$APK"
"$ANDROID_HOME/build-tools/36.1.0/aapt2" dump xmltree "$APK" --file AndroidManifest.xml
shasum -a 256 "$APK"
```

Resolve both manifest icon IDs to the adaptive XMLs and five density-specific
PNGs, and check foreground/background/monochrome references in the packaged XML
paths from the resource dump. If an offline emulator is available, install that
APK, capture its launcher, and record which API/mask/theme was actually checked.
The old r1 APK digest in `android/PROGRESS.md` is **not** a digest for this change.

## 0.1.0-r2 build on mac-builder, 2026-11-12: debug APK only

The source was `531e5bc5`, which bumps versionCode to 2 and versionName to `0.1.0-r2`.
The `git archive` snapshot was handed to a separate Android build directory on mac-builder.
The build ran the debug half of `build-rust-jni.sh` offline:

- `cargo build -p aegis-android-jni --features chrome --target aarch64-linux-android`;
- the Kotlin shell jar;
- `aegis-provision`;
- `./gradlew assembleDebug --offline --no-daemon --max-workers=4`.

No Rust tests were run. Nothing was downloaded, and no key was created or changed.

**This build is not a release for friends.**
- The r1 friends' APK (`f1f05a7a…`) is signed with mac-builder's **AGP debug key**. The signer is
  `CN=Android Debug`, and the certificate SHA-256 is `074ca612…f06233`.
- From `f4cbb21c` onward, release signs with `android-r1-release.keystore`, a different key. `build-rust-jni.sh` refuses a release
  signed with the debug certificate.
- Release staging exited with **3**: `aegis-provision/keys/own-server-owner.pub` is
  not in the tree, and there are no owner-signed packages.
- A release that installs over r1 therefore needs owner decisions. No gate was bypassed.

`AEGIS-Android-r2-owl-debug.apk` is 107286459 bytes, SHA-256
`f5c31a3ee7c361e3c73f47543fc589e6fe6d870a450747727a11130a7cff1dc0`. It is debuggable,
embeds lab-key own-server packages, and is not minified.

Checks run with SDK build-tools 36.1.0:

- **Badging and manifest.** `aapt2 dump badging`: `org.aegis.android`, versionCode 2, `0.1.0-r2`, min/target SDK 29/36,
  `application-debuggable`, `native-code: 'arm64-v8a'`. The manifest has icon `0x7f080000` and roundIcon `0x7f080002`.
- **Icon resources.** Each icon has an anydpi-v26 adaptive XML plus mdpi–xxxhdpi PNGs. The adaptive layers are:
  background `color/aegis_icon_background #ff000a14`, foreground
  `mipmap/ic_launcher_foreground` (five PNGs), monochrome
  `drawable/ic_launcher_monochrome`. The QS tile icon is `drawable/ic_stat_aegis`. All 15 packaged
  launcher PNGs are byte-identical to the committed sources.
- **Signer.** `apksigner verify --print-certs` passes with the v2 scheme. The certificate SHA-256 is `074ca612…f06233`, the same as r1.
- **Native libraries.** Only `arm64-v8a`: `libaegis_android_jni.so` (64905744 bytes, debug build with
  `--strip-debug`) and `libandroidx.graphics.path.so`.
- **Emulator.** The test used a read-only `aegis_api36` session (Android 16, Pixel launcher, port 5610).
  - r1 `f1f05a7a…` installed, then `adb install -r` with r2 succeeded and moved versionCode from 1 to 2. That is an in-place update with no signature conflict.
  - MainActivity started cold, with no crash.
  - The app drawer shows the owl under a circular mask.
  - The emulator was stopped afterwards; the AVD was not changed.
  - The first two install scripts failed: zsh did not split the adb command, and `adb shell` consumed the heredoc. Their receipts are kept.

Evidence on the owner Mac: `~/.aegis-lab/evidence/android-owl-r2/`.

Not verified:
- the release build;
- a physical phone;
- the themed (monochrome) icon with themed icons enabled;
- the notification icon in a live VPN notification.

At the G1/r2 build, Compose `ShieldMark` (`Screens.kt:99`, `:596`) still drew
the old in-app shield. G1 did not change it; [G2 replaces it](owl-inapp-g2.md)
in the source and requires rebuilding the shell jar.
