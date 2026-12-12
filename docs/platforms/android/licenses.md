# Android: licenses and notices (mobile branch only)

[English](licenses.md) · [Русский](licenses.ru.md)

These changes are not carried into main/round12. Debug and release were built on
mac-builder from `6ae94656` and checked read-only (see the log
CHG-2026-11-16-ANDROID-LICENSES, addendum r2); the screen was not opened on a
device.

## Inputs

- `android/compose-dependencies.json`: 61 exact coordinates/version/file/size/
  SHA256 from the supplied MANIFEST and the actual local AAR/JAR files. No
  "nearest" versions from a cache, no POM resolution, no fallback or download.
- `android/rust-notice-graph.json`: 309 third-party normal/build packages of JNI
  `aarch64-linux-android`, feature `chrome`. The source is verified SHA receipts
  in `~/.aegis-lab/evidence/license-audit-20261116/android-graph/`; Cargo was
  not run here. The graph is bound to the Cargo.lock and Cargo.toml inputs; a
  change in dependencies requires a new metadata/tree receipt and a review of
  the graph. Re-generation takes the source files as parameters
  `--android-metadata` and `--android-tree`, checks their exact SHA and builds
  the list from the metadata JSON and the normal/build tree. Both files are
  required together; Cargo is not called.
- The shared `scripts/generate-third-party-notices.py` and the supplements were
  carried over minimally for Android from RC/license-fix `57f3635c`. Its Android
  mode uses the recorded graph; the other Linux/macOS modes are not run. The
  notices are kept in main assets/legal/RUST-THIRD-PARTY-NOTICES.txt.
- `android/gradle-runtime-dependencies.json`: everything that Gradle itself
  resolves into the runtime classpath of the variant (currently kotlin-stdlib
  2.3.20, forced, and its transitive org.jetbrains:annotations 13.0), with
  file/size/SHA256 in the same schema. Both jars are in the Gradle cache of
  mac-builder and are byte-equal to Maven Central. The local compile fallback 2.3.21
  does not replace the runtime: it is a different coordinate and a different
  file. A new transitive dependency in the classpath stops the build until it is
  pinned here: everything that goes into any APK variant ends up in the TPN.

## Packaging

Gradle `stageApkNoticesDebug`/`stageApkNoticesRelease` are prerequisites of
mergeDebugAssets/mergeReleaseAssets. They pass to Python every artifact that
Gradle resolved for the variant (`--runtime coordinate=path`, no filter);
`android_runtime_roster.py` refuses if one is unpinned or missing. The directory
is given to AGP as a File (`output.get().asFile`): AGP 9 forbids a Provider in
the SourceSet API. The APK assets get:

- `THIRD-PARTY-NOTICES.txt`: Rust JNI, 61 Android artifacts + 2 Gradle runtime,
  Material Icons/ic_settings and the full project MIT/Apache/NOTICE texts;
- `legal/LICENSE-APACHE.txt`, `legal/LICENSE-MIT.txt`, `legal/NOTICE.txt`;
- `legal/upstream/<sha256>.txt`: the LICENSE/NOTICE bytes from the specific
  AAR/JAR, including classes.jar and libs/*.jar inside an AAR. No upstream
  NOTICE is invented. The absence of an embedded NOTICE is stated honestly, and
  the Apache text is still included; archives with duplicates, unsafe paths or
  texts that are too large are rejected without extracting paths to disk.

`stage-compose-libs.py` is also checked in build-rust-jni.sh before the
dependencies are copied and right after. Generated output must not be mixed with
old legal assets: when the composition changes, pick a fresh output or the
standard Gradle clean.

In the settings: "About" → "Licenses and notices". Reading of the local file in
the IO dispatcher, lazy scroll, selection/copying, system and explicit Back,
dynamic text size and the existing light/dark palette. WebView and the network
are not used. A read error is visible and is not replaced by a claim of success.
The screen and the loader are moved to `LicensesScreen.kt` and `NoticeLoader.kt`;
only the connection point is left in the large Screens.kt. The Python receipt
loader is the separate `scripts/android_notice_graph.py`. The move was a
separate behavior-preserving commit under coding-rules.md, without changing the
notice text or the UI logic.

## Coordinator commands

Python checks:

```sh
umask 022
python3 -I -B android/scripts/test-android-licenses.py
python3 -I -B android/scripts/test-android-runtime-notices.py
python3 -I -B android/scripts/test-android-gradle-sourcesets.py
python3 -I -B android/scripts/test-android-notice-graph.py
python3 -I -B scripts/test-third-party-notice-source-custody.py
python3 -I -B android/scripts/stage-compose-libs.py --verify "$HOME/aegis-agents/android-r1-compose-libs"
graph="$HOME/.aegis-lab/evidence/license-audit-20261116/android-graph"
python3 -I -B scripts/generate-third-party-notices.py --android \
  --android-metadata "$graph/metadata-aarch64-linux-android-chrome.json" \
  --android-tree "$graph/tree-aarch64-linux-android-chrome-normal-build.txt" \
  --check --output android/app/src/main/assets/legal/RUST-THIRD-PARTY-NOTICES.txt
```

If the staging is missing: a separate call of stage-compose-libs.py with a new
`--out` and the existing `--cache`; if the exact inputs are missing, STOP, do not
download.

**Rebuilding shell.jar is mandatory:** Gradle does not compile Kotlin/Rust
itself. The full earlier build command on mac-builder (coordinator only):

```sh
bash android/scripts/build-rust-jni.sh
```

It includes the Kotlin wildcard compilation, the check of the 61 pins and both
offline Gradle builds with the new assets task. For a JNI/shell.jar that has
already been rebuilt on the host:

```sh
cd android
./gradlew :app:assembleDebug --offline --no-daemon --max-workers=4
./gradlew :app:assembleRelease --offline --no-daemon --max-workers=4
```

The offline runtime jars from gradle-runtime-dependencies.json must be in the
Gradle cache, along with the signer/own-server inputs and the NDK/SDK as in the
current build script. After the build, unpack the APK read-only, check
assets/THIRD-PARTY-NOTICES.txt, LICENSE-APACHE and the upstream notices, then
open the screen on a device (Back, rotation, large font, both themes). The
read-only check was done for r2; the device check was not.
The Gradle release is signed only with v2 of the current key; to update over
r1–r5, `sign-release-rotation.sh` is still needed.

## Open distribution conditions

**TODO AEGISOWN1:** wait for the decision of the line
`degree/round12-lane-license-fix-20261116` for the notices of the Linux server
package and the installation on the VPS. The JNI notices are not presented as
the full server scope. The format of the signed package and the installer were
not changed here. A release with an own server is not declared license-accepted
until this TODO is closed.

The previously distributed APK r1 was not updated by these source changes: the
coordinator needs to give friends the corrected build/notices file after
verification.
