# aws-lc-sys 0.44.0, vendored for the Chrome 157 TCP ClientHello

Upstream crate checksum `f09fae7be8bb3174e05c6afdb34199e6dc0c7c04ba9fa237b1967adfbde27483`.
The crate root `LICENSE` and `aws-lc/LICENSE` are the upstream texts. This
crate publishes no separate NOTICE file. `aws-lc-sys` 0.45.0, pulled in by
`aws-lc-rs`, stays the registry crate.

## The delta

* `aws-lc/ssl/internal.h` adds `ssl_grease_signature_algorithm` and stores one
  outer ClientHello extension order on the handshake.
* `aws-lc/ssl/extensions.cc` prepends one GREASE signature scheme when GREASE
  is enabled and the connection is neither QUIC nor DTLS. The value is written
  only into the ClientHello extension. `verify_sigalgs` is unchanged, and
  `SSL_CTX_set_verify_algorithm_prefs` still rejects a GREASE code point.
  The same file places client custom extensions among the built-in
  extensions on the outer ClientHello. The built-ins keep the upstream
  `extension_permutation` order, and each custom extension is inserted at a
  uniformly random slot, so the whole order is a uniform permutation. Keeping
  the built-in relative order is required for real ECH: the inner
  ClientHello lists its compressed extensions (`ech_outer_extensions`) in
  `extension_permutation` order, and the server looks them up in that order
  in ClientHelloOuter. The order is drawn once, so a HelloRetryRequest
  repeats it. The inner ECH ClientHello is not changed and still does not
  carry custom extensions. Without `permute_extensions`, custom extensions
  trail the built-ins as upstream.
* `aws-lc/ssl/custom_extensions.cc` can emit one registered client custom
  extension by index. ServerHello behaviour is unchanged.
* `aws-lc/ssl/extensions.cc` also defines
  `AEGIS_aws_lc_sys_chrome157_patch()`, a link-time marker returning
  `aegis-aws-lc-sys-0.44.0-chrome157-r2`. Contract tests in `aegis-core` and
  `aegis-quic-boring` call it, so a binary linked against a stock or system
  AWS-LC does not link, and another patch revision fails the assertion.
* `builder/main.rs` never links a system AWS-LC: `AWS_LC_SYS_SYSTEM_DIR` or
  `AWS_LC_SYS_USE_SYSTEM=1` (also their `_<target>` forms) stop the build
  with an error, and the auto-detection through `OPENSSL_DIR`,
  `OPENSSL_INCLUDE_DIR`/`OPENSSL_LIB_DIR` and pkg-config is off. Stock 0.44
  links a detected system AWS-LC silently, which would drop this patch.

## Why

Stock AWS-LC 0.44 writes `signature_algorithms` from the verify-preference
list, which cannot contain GREASE, and it appends custom extensions after the
permuted built-ins. Chrome 157 TCP puts one `0x?a?a` scheme first and places
`0x12e0` and `0xca34` among the other extensions. Rewriting the ClientHello
after AWS-LC has hashed it would break the transcript. QUIC and DTLS captures
have no signature GREASE, so those paths are left alone.
The patch lives in this crate's own sources, so the build must compile them;
the builder and the marker make that a hard requirement.

## Custody

The four modified files carry prominent `Modified by AEGIS` headers describing
their respective deltas. The 16 November attribution update adds comments only;
it does not change the library/builder logic. Patch artifacts include those
headers and still reverse to the same authenticated 0.44.0 archive bytes.

The tree is the crates.io archive `aws-lc-sys-0.44.0.crate` (the checksum
above, the same one `Cargo.lock` pinned for the registry crate), unpacked
without `.cargo-ok`. Only the four files above differ from it. Each
`AEGIS-PATCH-N.diff` is the unified diff of one of them against the archive;
`scripts/audit-vendored-dependencies.sh` reverses every diff and requires the
recorded upstream SHA-256. To move to a newer `aws-lc-sys`, unpack its
archive, re-apply the four diffs by hand, rerun the Chrome 157 ClientHello
tests (`chrome_outer_tls_tests`, `chrome_family_tests`, the QUIC hello
tests and the real-ECH edge tests) and regenerate `UPSTREAM.json`.

## Public source export privacy patch

`AEGIS-PUBLIC-EXPORT.json` describes one exact example-path prefix replacement in the upstream build-log comment. The audit interprets this bounded declaration without executing vendor code, reverses it, and checks the complete reconstructed file against its original upstream SHA-256. The patched file and declaration have independent digest pins. No executable code changes.
