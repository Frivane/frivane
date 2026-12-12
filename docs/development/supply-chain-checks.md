# Dependency policy and source SBOM checks

The [supply-chain workflow](../../.github/workflows/supply-chain.yml) checks the
locked Cargo graph and generates two CycloneDX 1.5 source inventories using
workspace default features for `x86_64-unknown-linux-gnu`. It does not compile or
execute AEGIS native or SDK targets. This is concrete grant preparation, with
acceptance still dependent on the exact commit's workflow result.

Install the reviewed tool versions in an isolated verification environment:

```sh
cargo install cargo-deny --version '=0.20.2' --locked
cargo install cargo-audit --version '=0.22.2' --locked
cargo install cargo-cyclonedx --version '=0.5.9' --locked
cargo fetch --locked
bash scripts/security/check-supply-chain.sh
mkdir -p target
bash scripts/security/generate-sbom.sh target/sbom-new-attempt x86_64-unknown-linux-gnu
```

`THIRD-PARTY-NOTICES` is checked against a private crate cache. The pinned
inventory keeps the separately audited Android graph, so `cargo fetch` alone never
brings every package, and a Cargo home filled under umask 0002 holds
group-writable packages, which the generator refuses. The same two steps work on
any Linux build host; every archive must match the SHA-256 pinned in the inventory:

```sh
python3 -I -B scripts/prepare-notice-crate-cache.py --fetch --output /new/notice-crates
CARGO_HOME=/new/notice-crates python3 -I -B scripts/generate-third-party-notices.py --check
```

The output directory must be new, its parent must exist, and symlink ancestry is
rejected. Offline generation requires the dependencies already cached. Each run
uses a unique temporary filename next to the workspace manifests and preserves
the generated files in its attempt directory. Interrupted runs may leave those
uniquely named files; retain them as failed evidence rather than overwriting them.

`deny.toml` rejects unrecognized license expressions and registry/Git origins.
The wrapper also rejects missing registry checksums or unknown local dependency
identities and verifies recorded vendored source/patch provenance without
executing those sources. Describing the tungstenite fork as uncommitted is
obsolete; source custody still does not prove final payload/SBOM/legal coverage
(B-10).
Private workspace crates are checked. The narrow, version-specific exceptions
are `option-ext` 0.2.0 (MPL-2.0) and `zlib-rs` 0.6.7 (Zlib); each requires retention
of its upstream notices. These exceptions are policy choices for dependency
assessment, not legal clearance of a binary release. Vulnerability checks retain
the existing [RustSec policy](../../scripts/security/cargo-audit.toml); no new
advisory ignore is introduced.

`scripts/security/generate-binary-sbom.py OUTPUT_DIR TARGET CLIENT_BIN SERVER_BIN NE_LIBRARY`
binds the shipped client, server, and NE library into CycloneDX 1.5. For
`x86_64-unknown-linux-gnu` the same command also takes `alma-carrier` and
`aegis_client.cil`: the carrier must be an ELF, the policy must not be an
ELF, and the committed `THIRD-PARTY-NOTICES` must contain `linux-x64-alma98`.
Any other target refuses those two arguments. It uses the same pinned
cargo-cyclonedx 0.5.9 model, replaces the tool's serial and timestamp with
values derived from the source commit, and stores each file's SHA-256 on the
root component. Two generations from the same commit and the same files
match byte for byte. A dirty manifest, a symlink binary, a renamed AlmaLinux
path, or a foreign ELF is refused. The client and server use workspace
default features for `TARGET`. `alma-carrier` is package `aegis-rpm-policy`
with no features. The NE library uses feature `apple` and target
`aarch64-apple-darwin`.
This binds the bytes that were passed in. It does not claim that a rebuild
reproduces those bytes. `scripts/security/test_generate_binary_sbom.py` is part
of `check-supply-chain.sh` and this workflow.

Three further files are outside that fixed list. Each command below takes one
ready file and a clean commit H, and writes CycloneDX 1.5, SPDX 2.3 and
`binding.json`. The binding records the file SHA-256, H and the SHA-256 of
`Cargo.lock` (the Mac host also records the extension lock). Two runs with the
same inputs match byte for byte. A symlink, a dirty tree, or a lock that
differs from H refuses before anything is written.

```sh
python3 -I -B scripts/security/generate-rpm-artifact-sbom.py \
  --rpm DIST/aegis-client-VERSION-RELEASE.ARCH.rpm \
  --source-root ROOT --source-commit H --output DIR
python3 -I -B scripts/security/generate-provision-cli-sbom.py \
  --binary DIR/aegis-provision --target TARGET \
  --source-root ROOT --source-commit H --output DIR
python3 -I -B scripts/security/generate-macos-gui-host-sbom.py \
  --binary DIR/aegis-ne-host --target aarch64-apple-darwin \
  --source-root ROOT --source-commit H --output DIR
```

The RPM command checks the payload against `scripts/build-rpm-packages.sh`.
An extra member or a header digest that does not match the member refuses.
It inventories the RPM itself; the ELF inside remains the subject of
`generate-binary-sbom.py`. The provision command accepts one ELF or Mach-O
named `aegis-provision`. The host command accepts one Mach-O executable named
`aegis-ne-host` for `aarch64-apple-darwin` or `x86_64-apple-darwin`, feature
`apple`. Those two call pinned cargo-cyclonedx 0.5.9 twice and publish only
when both CycloneDX results match. None of the three claims that a rebuild
reproduces the file, and none of them is release acceptance by itself.

The SBOM wrapper pins cargo-cyclonedx 0.5.9, records manifest and lock hashes,
sets `SOURCE_DATE_EPOCH` from the commit unless explicitly supplied, and compares
two complete JSON models after sorting object keys only. Missing workspace
outputs, changed inputs or any model difference fail the check. It never removes
identities or dependencies to make the outputs match. Raw attempts and hashes are
retained. This demonstrates repeatability of this metadata inventory, not
reproducible compiled binaries, and does not certify other targets or feature
sets. Generate and assess each release's actual target/feature graph separately.

Cargo metadata alone does not inventory external Wintun DLLs, dracut fixtures,
system libraries, native build inputs or every bundled license text. [NOTICE](../../NOTICE)
identifies these boundaries, including ring's actual 0.17.14 notices. Shipping
acceptance still requires a payload inventory, architecture-specific hashes,
complete upstream license texts, corresponding-source obligations where
applicable, independent license review, and a signed release/provenance receipt.
No current source SBOM is advertised as complete shipping-artifact coverage.

Primary tool documentation:

- [cargo-deny license policy](https://embarkstudios.github.io/cargo-deny/checks/licenses/cfg.html).
- [cargo-deny source policy](https://embarkstudios.github.io/cargo-deny/checks/sources/cfg.html).
- [cargo-cyclonedx 0.5.9 usage](https://docs.rs/crate/cargo-cyclonedx/0.5.9/source/README.md).
- [SOURCE_DATE_EPOCH support in 0.5.9](https://docs.rs/crate/cargo-cyclonedx/0.5.9/source/CHANGELOG.md).
