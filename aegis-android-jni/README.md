# Android JNI proof surface

A minimal Rust library exporting the JNI C ABI names expected by an Android bridge. It builds as cdylib and rlib; its pure Rust status helpers can be exercised on a host.

### Contracts and limits

On a host build the old proof symbols still return null, and `android_reach_status_json` still reports no production claim. That helper is the Phase D gate, not the product. An `aarch64-linux-android` build of this crate exports the real JNI symbols used by `android/`: invite import, tun start/stop, status, and the VpnService.protect upcall. Enrollment and the packet engine stay in `aegis-client`. Build that library only on mac-builder, offline, with `android/scripts/build-rust-jni.sh`.

### Entry points and maintenance

Start at src/lib.rs and its inline status tests. Consumers must not interpret rust_jni_core_compiles as successful Android networking.

### Local map

- [Cargo.toml](Cargo.toml)
- [src/](src/README.md)

### Workspace build

From the repository root, with the locked dependencies and the required target toolchain available:

```bash
cargo check --locked -p aegis-android-jni
cargo test --locked -p aegis-android-jni
```

A host build/test checks the Rust proof contract; it does not produce an accepted Android app or exercise VpnService. Android cross-compilation and the Java/Kotlin integration are separate work.

## Documentation responsibility

This README owns this module’s purpose and entrypoints. Shared procedures live
in the [focused guide](../docs/platforms/android/README.md); cross-component boundaries are in
[component ownership](../docs/architecture/OWNERSHIP.md). Link to those documents
when changing a shared contract; do not duplicate their instructions here.
