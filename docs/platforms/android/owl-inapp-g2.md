# G2 — Android in-app owl

2026-11-12, mobile branch `degree/android-owl-20261112`, based on `3ed030bb`.
No merge into main/round12/beta, no push, downloads, SSH, or key changes.

## Change

- Replaced both `ShieldMark` calls in
  `android/shell/src/org/aegis/android/Screens.kt`: Welcome and ConnectButton.
  The Home header contains the text AEGIS, not a separate shield.
- `OwlMark` displays the original G1 cyan/white artwork without tint, with
  `contentDescription = "AEGIS"`. The enclosing connection button retains its
  localized connect/disconnect description, role, and action.
- Protected uses the original turquoise halo/ring on the theme's surface,
  rather than a solid turquoise disk behind the cyan owl. Connecting retains
  the amber arc (including reduced-motion behavior); disconnected/error retain
  their gray/red rings. Existing status labels and text colors are unchanged.
- RU/EN connection hints and Russian preview hints now refer to the owl.
- Added light/dark Preview annotations for Welcome and all four Home states.

## Resources

`assets/make-android-icons.py` now emits `drawable-{mdpi,hdpi,xhdpi,xxhdpi,xxxhdpi}/aegis_owl.png`:
96, 144, 192, 288, and 384 pixels respectively (96dp). It reuses G1's extraction
of `assets/branding/aegis-owl-logo.png`, centering the full owl in a transparent
352px square before resizing. It does not include the source HUD/wordmark or
adaptive-launcher padding. Welcome displays it at 84dp, ConnectButton at 96dp.
All existing G1 generated files remain byte-identical.

The shell is compiled separately before app R exists, so `OwlMark` resolves
`aegis_owl` using `LocalContext.resources.getIdentifier`, like `SettingsGear`.
Existing `res/raw/keep.xml` keeps `@drawable/*` for resource shrinking.

## Local offline verification

- `python3 assets/test-android-icons.py`: **9 tests PASS**. Includes the original
  six G1 tests plus drawable sizes/transparent clearance/colored ink, Compose
  branding/state/accessibility/resource-retention contracts, and RU/EN hints.
- `python3 assets/make-android-icons.py --check`: **54 assets byte-identical**.
  Source SHA-256 remains
  `97d2a0bed42cd99bd306b5c3548953a23a1e0d4b09eb47bf2eda51927d7613f6`.
- Local SDK build-tools **36.0.0** `aapt2 compile --dir
  android/app/src/main/res -o <temporary-path>/g2-android-owl-resources.zip`:
  **exit 0**. This checks resource compilation, not APK resource linking.
- **All 10 shell Kotlin source files compile, exit 0**, using local OpenJDK 17,
  Kotlin compiler + Compose plugin **2.4.21**, SDK `android-37.0/android.jar`,
  and dependencies selected from the local Gradle cache by the existing
  `android/scripts/stage-compose-libs.py`. Staging/extraction and compiler output
  were redirected to a fresh temporary directory, not `android/app/libs`.
  Compiler invocation follows `build-rust-jni.sh`'s `K2JVMCompiler` step:
  `-no-stdlib -no-reflect -jvm-target 17 -Xplugin=<compose-plugin>
  -classpath <android.jar:stdlib:cached-jars:extracted-aar-classes>
  -d <temporary-classes> android/shell/src/org/aegis/android/*.kt`.
  Only three pre-existing Java API deprecation warnings in QrScan/Theme remain.
- `git diff --check`: **PASS**. The generated xxxhdpi owl was inspected visually.

Evidence (compiler receipt, dependency manifest, check driver and compiled
resources): `~/.aegis-lab/evidence/android-owl-g2/`.

## Not verified / build handoff

The pinned Gradle **9.5.1** and AGP **9.2.0** are absent locally (the cache has
9.6.1/9.4.1). The wrapper was not launched: `--offline` does not prevent a
wrapper distribution download. Project Gradle versions were not changed.
Kotlin was therefore checked directly as above, **not via Gradle**.

No local emulator or Compose rendering setup is available. Preview annotations
compile, but **no Compose screenshot or APK build is claimed**. mac-builder was not
contacted. The G1/r2 APK predates this change and still contains the old shell.

On a configured offline build machine:

1. Recompile the shell jar from these sources using the existing Kotlin/Compose
   toolchain; merely rebuilding resources with the old jar will retain the shield.
2. With matching prebuilt JNI, runtime dependencies and existing verifier, run
   `./gradlew assembleDebug --offline --no-daemon --max-workers=4`.
   Do not run the full `build-rust-jni.sh` blindly: its release half can create
   signing keys. Do not bypass existing own-server/signing gates.
3. Inspect packaged `drawable/aegis_owl` across all five densities (including a
   shrunk release when authorized). Open the Welcome, Protected, Connecting,
   Disconnected and Error previews in both themes; capture actual Compose or
   emulator screenshots. Verify wing/foot clearance, owl contrast, all four
   state rings, and reduced-motion connecting behavior.
4. With TalkBack, verify Welcome announces AEGIS and the connection control keeps
   its localized connect/disconnect action together with the brand description.
   Check RU/EN hints and touch toggling remain correct.

## mac-builder debug APK and emulator check, 2026-11-12

**Build.** `f0a97094` was rebuilt by the r2 debug procedure from `owl-icon-g1.md`
in a separate Android directory on mac-builder. The build ran without network and without bypassing checks.

- Kotlin shell compile: K2JVMCompiler exited 0 with **no errors**. Six warnings, all also present in the
  `531e5bc5` build:
  - three about kotlin-home jars;
  - QrScan/Theme deprecations.
- `assembleDebug`: BUILD SUCCESSFUL. The JNI library is unchanged: `bde4f403…` matches the
  `531e5bc5` build. Release staging still exits 3.

**APK.** `AEGIS-Android-r2-owl-inapp-debug.apk`, 107555217 bytes, SHA-256
`ed255ce90b474589d7dc824b005b69d86b193e27d89a4375a7a64e2b61787031`.
- org.aegis.android 2 / 0.1.0-r2, debuggable, arm64-v8a only.
- Signer `074ca612…f06233`, the same as r1 `f1f05a7a`.
- `drawable/aegis_owl` is packaged in five densities, byte-identical to the sources.

**Emulator.** Read-only `aegis_api36` session (Android 16):
- r1 `f1f05a7a` installed, then `install -r` of this APK: Success, versionCode 1→2.
- Welcome shows the owl in light and dark themes.
- Enrollment ran through an `aegis-invite:` link against a disposable local fixture: a copy of
  `local-relay-fixture.py` with its own root and ports 28443/29445. The live relay was not used.
- The home screen showed the owl in the ConnectButton:
  - Protected, with a turquoise ring, `Auto → Chrome TLS`, 10 ms;
  - Disconnected, with a gray ring and "Tap the owl to connect";
  - Protected in the dark theme.
- No crash-buffer entries.
- Afterwards the emulator and fixture were stopped through their pidfiles.

Not captured or verified:
- Connecting: the session reached Protected within about 1 s.
- Error state.
- TalkBack.
- A physical phone.

The cyan/white owl is pale on the light surface; contrast was judged by eye only.

The first fixture setup failed because system LibreSSL has no ed25519. The retry used Homebrew OpenSSL. The failed directory was kept as `relay-attempt1-failed-libressl`.

Evidence: `~/.aegis-lab/evidence/android-owl-r2/inapp-f0a97094/` and `SHA256SUMS`.
