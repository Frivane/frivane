# Desktop delivery preparation

The DEB filenames distinguish distro-specific dependencies while retaining the
same package name/version. The shared Rust builder generates six DEBs (three
systems, two architectures) and two EL9 RPMs. The ordinary package builders
have an explicit `AEGIS_BUILD_DESKTOP=1` companion hook; existing split-role
completion markers continue to describe their original package pairs.

Collect the verified client packages and desktop companions in one private,
flat directory. Before handing it to the signing owner, run the build-only tool:

```sh
cargo run --locked -p aegis-desktop --bin aegis-desktop-package -- manifest \
  --packages /absolute/delivery --output /absolute/delivery/desktop-release.manifest.json \
  --tag v0.3.50 --sequence RELEASE_SEQUENCE --issued UNIX_TIME --expires UNIX_TIME
python3 -I -B scripts/render-get-frivane.py --check
```

The manifest builder refuses a missing package for any of the eight platform
pairs. Use a positive release sequence and validity of at most 30 days. The
output is **unsigned**. The signing owner must independently review all exact
packages/SBOMs, then supply `desktop-release.manifest.json.sig`. This task does
not read private keys, sign, upload or publish. The established public-client
publication allowlist does not yet accept administrative Desktop companions;
review of that delivery boundary remains required before publication.

Release attachments consumed by the one-line loader are `get-frivane.sh`, that
manifest/signature pair and the named client/desktop packages. The public key
embedded by the renderer must match `scripts/release-ed25519-public.pem` and
the already reviewed SPKI SHA-256
`79f6f90f1b5a712c155b725842db75f114a417940974727765750489a4196eb4`.
The OpenSSL verification block is generated from `bootstrap-install.sh`, with
no operator key override. Generated drift is a CI error.

```sh
curl -fsSL https://github.com/Frivane/frivane/releases/latest/download/get-frivane.sh | sudo bash
```

On a disconnected lab guest use the exact same loader with
`--source file:///absolute/local-release-mirror`; it still requires the real
production signature and package hashes. Do not insert a lab trust key or
unsigned mode into the loader. Missing curl/OpenSSL/jq/coreutils are installed
through apt/dnf repositories; use a prepared guest if those are also offline.
The loader opens `aegis-desktop --join` as the original desktop user, or prints
`aegis-desktop --no-gui join` for a terminal. The latter prompts for a file path;
invitation bytes stay out of arguments and loader logs.

A signature verifies release metadata; it does not demonstrate an installed
Desktop cycle. In particular the existing RPM read-only assessment refusal
remains a blocker before invitation redemption. Preserve it for policy review.
