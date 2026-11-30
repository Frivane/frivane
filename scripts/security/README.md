# Dependency security checks

`cargo-audit.toml` owns the checked RustSec exception and deny-warning policy.
`audit-dependencies.sh` copies that policy into an isolated temporary audit
working directory and checks the workspace's exact `Cargo.lock`. It does not
use a developer's ignored `.cargo/` files or replace the vendored-source audit.

From the repository root:

```sh
bash scripts/test-cargo-audit-policy-contract.sh
bash scripts/security/audit-dependencies.sh
```

The policy contract rejects the exception if `proc-macro-error2` enters the
active all-feature/all-target dependency graph. Remove the exception when the
lockfile no longer retains that package.

RUSTSEC-2023-0071 (`rsa` Marvin timing) is admitted only while `russh` 0.65.1
pins `rsa` 0.10.0-rc.18 and the whole reverse exposure is exactly
`rsa` ← `ssh-key`/`russh` ← `aegis-provision` ← `aegis-winctl`; the Windows
Own Server UI calls the existing SSH provisioning implementation. AEGIS uses
RSA there for SSH signatures and host-key checks, with no application RSA
decryption path. The contract (with negative fixtures) fails when `rsa` or
`russh` changes, another package reaches either caller, or any other lockfile
contains that branch. Such a change requires removing the exception (upgrade
to fixed `rsa` 0.10.0) or another review. The workflow pins cargo-audit 0.22.2.

RUSTSEC-2026-0543 (`chrono` unmaintained; informational, no known
vulnerability, no patched version) is admitted only while `chrono` 0.4.45 is
retained in `Cargo.lock` solely as the `cfg(target_arch = "wasm32")`
dependency of `russh-util` 0.52.0 ← `russh` 0.65.1 ← `aegis-provision` ←
`aegis-winctl`. AEGIS builds no wasm32 target, so chrono is not compiled.
`check-chrono-advisory-exposure.py` (run by the contract, no Cargo, 31
negative fixtures) fails when `chrono`, `russh-util` or `russh` changes
version, source or checksum, `chrono` gains a dependent, `chrono` or
`russh-util` enters another tracked lockfile, a manifest names `chrono`
outside the hyphenated `[dev-dependencies]` of rtc-ice, rtc-dtls or
webrtc-util (the check also sees `dev_dependencies`, `build_dependencies`,
`[workspace.dependencies]` and `[patch]`), `[advisories]` is anything other
than the exact `ignore` list, or after the review date 2027-02-17.
The contract also requires `chrono` to be absent from eleven workspace
graphs (x86_64/aarch64 Linux gnu, x86_64/aarch64 macOS, aarch64/armv7/x86_64
Android, x86_64/aarch64 Windows MSVC, `x86_64-unknown-linux-musl` from
`scripts/build-musl-release.sh`, and `armv7-unknown-linux-gnueabihf` from
`scripts/build-package-root.sh` and `scripts/build-release-bundle.sh` on an
armv7l host) and from the macOS extension graphs `x86_64-apple-darwin` and
`aarch64-apple-darwin`. `aarch64-unknown-linux-musl` is not in the loop (no
build script), although the license audit takes into account the linux-client
profile on this triple. `aarch64-apple-ios` is not in the loop (no CI job
and no build script in this tree). Removal: roadmap item B-10-ADV-CHRONO (an
upstream russh-util without chrono, or russh without russh-util, then drop
the ignore).

Parent: [scripts](../README.md); [development guidance](../../docs/development/README.md).

## Tracked evidence containment

`check-tracked-evidence-secrets.py` scans tracked evidence text up to 2 MiB per
file, including BOM-marked Windows UTF-16 logs. Complete valid TOML and JSON
are parsed with Python 3.11+ so quoted/escaped keys and multiline credential
values receive the same check. Logs and invalid historical fragments use the
narrow lexical check. It rejects detected relay credential literals, private-key
headers and non-redacted private bundle URL files.
Diagnostics contain opaque file indices and finding classes only. Explicit
redaction markers and whole shell variable templates are admitted; embedded
literal prefixes are not. Run its synthetic diagnostic-boundary contracts with:

```sh
python3 -I scripts/security/test_tracked_evidence_secrets.py
python3 -I scripts/security/check-tracked-evidence-secrets.py
```

CI runs this narrow gate independently of the Rust build. It reports excluded
binary/large/other files; it does not inspect Git history or archives, recognize
every possible credential encoding, verify revocation or replace a full secret
audit. It inventories the retained evidence fixtures under
`scripts/tests/fixtures/evidence/`; other evidence stays outside Git (see the
[evidence archive](../../docs/operations/evidence-archive.md)). A fixture enters
the tree only after review and must contain no credentials or raw private
captures. See the [October security repair record](../../docs/operations/security-audit-2026-10-10.md).

## Separately staged public source verification

`check-public-source-tree.py` verifies an independently prepared candidate text
tree against a mandatory, nonempty JSON file allowlist and a mandatory private
JSON denylist. It does not assemble an export. Inputs must remain outside the
candidate tree; symlinks, unlisted or missing files, VCS metadata, unreadable
files, unsupported text/binary data and size-limit violations fail the gate.
It checks exact denied strings in paths and in every file's bytes (UTF-8, both
UTF-16 forms and gzip members) and adds narrow credential form checks, private
PGP key blocks, globally routable IPv4 literals and unapproved domain names in
host contexts (URL authorities, host-keyed values, host flags, user@host).
An optional owner-reviewed `--reviewed-exceptions-file` admits exact IPv4
forms, binary files and key/credential-URL fixtures by SHA-256, and vendored
roots whose `UPSTREAM.json` is pinned; files byte-identical to the recorded
upstream skip the heuristics, while patches and added files are scanned. Every
exception must be used. Diagnostics use opaque finding indices,
never paths, matched values or reversible unsalted path hashes. See
[input formats, limits and interpretation](../../docs/development/public-source-boundary.md#verification-gate).
Run only the inert temporary fixture contracts during private development:

```sh
python3 -I scripts/security/test_public_source_tree.py
```

A fixture-suite PASS establishes the gate's tested behavior. It does not attest
that the private repository, any export candidate or Git history is clean.

The standalone `public-source-boundary.yml` workflow runs these inert contracts
on pull requests and branch pushes. Its manual job verifies only separately
prepared candidate/control artifacts with explicit IDs; missing inputs fail.
The private denylist is still a mandatory owner-maintained input, never a
committed operational inventory. This job neither exports nor publishes code.
See the boundary guide for domain approvals and manual artifact preparation.

## Public candidate export

`export-public-source-tree.py` builds a history-free candidate tree from one
full 40-hex commit (Git objects only, never the working tree) into a new
directory outside the repository. Every tracked path is classified by the
ordered rules in `public-export-rules.json`: `a` exports verbatim, `b`
excludes, `c` exports after a private deterministic rewrite map, `o` publishes
the reviewed bytes of an excluded overlay source verbatim at an exact path
(the GitHub-hosted public workflows rendered by `render-public-workflows.py`,
the public routing contract and changelog under `public-overlay/`). An
included workflow that names an excluded tracked path refuses the export. The
first
matching rule wins; a path that matches no rule, a symlink, a gitlink or any
private denylist value left in an exported path or text refuses the export and
leaves no candidate. The denylist (the same JSON array the verifier above
reads) and the rewrite map are owner-held files outside Git; the exporter
refuses them inside the repository. Stdout carries counts only; the 0600
report redacts private values, previews the verifier's finding classes per
file, lists included files that mention excluded paths, and flags rewritten
files whose original digest is pinned elsewhere. On PASS it also writes the
verifier manifest. The export is not a publication and does not replace the
verifier, owner review or the remaining public-export acceptance items.

```sh
python3 -I -B scripts/security/test_export_public_source_tree.py
python3 -I scripts/security/export-public-source-tree.py --repo . --commit FULL_SHA \
  --rules scripts/security/public-export-rules.json \
  --denylist-file PRIVATE/denylist.json --rewrites-file PRIVATE/rewrites.json \
  --out NEW_CANDIDATE_DIR --report PRIVATE/report.json --manifest-out PRIVATE/manifest.json
```

## Offline grant-preparation verification

`check-grant-register.py` reads the grant register and verifies all 37 original
IDs exactly once in table first cells. It refuses omissions, duplicates and
malformed/unknown IDs while ignoring prose and fenced examples. It checks ID
coverage only, not full Markdown syntax or the truth of a row's claim.

`check-study-receipt.py` reads one bounded regular JSON file without collecting
data, running a study or making a network request. The strict
[schema](../../docs/grants/study-receipt.schema.json) and cross-field checks
distinguish no-run/refusal/failure/completion, run and capture readiness,
independent full capture duration and total traffic including cover/overhead.
Output contains fixed codes and aggregate state, without input IDs or paths.
A valid record never certifies consent, real measurements or privacy acceptance.

```sh
python3 -B -m unittest discover -s scripts/security -p 'test_grant_register.py' -v
python3 -B -m unittest discover -s scripts/security -p 'test_study_receipt.py' -v
python3 scripts/security/check-grant-register.py docs/operations/grant-readiness-2026-10-11.md
python3 scripts/security/check-study-receipt.py docs/grants/study-receipt-example.json
```

The [grant-preparation workflow](../../.github/workflows/grant-preparation.yml)
runs these synthetic checks and the not-run example. The
[field protocol](../../docs/grants/field-study-protocol.md) retains consent,
capture/rollback, retention and actual field-evidence gates separately.

## Nested ring notice policy

The [client notice collector](../../tools/measure/src/public_client_delivery.rs)
includes `third_party/fiat/LICENSE` and `src/polyfill/once_cell/LICENSE-MIT`
for reachable crates.io `ring` 0.17.14. Fixed package/version/source checks and
non-symlink package-relative components require nonempty UTF-8 regular text up
to 64 KiB per leaf. Each leaf is read into owned bytes once and rendered from
that snapshot; the existing top-level discovery and feature/reachability graph
are unchanged. Unknown versions or sources require another policy review.
The checksum-verified immutable Cargo cache and its ancestors outside the
package remain trusted inputs; these checks do not resist hostile concurrent
cache changes or authenticate an arbitrary local cache. The general collector
also rejects absolute/traversing `license_file` values and resolves each notice
candidate under its package directory, except for the three reviewed workspace
leaves. On Unix the collector opens each absolute anchor component from `/`
with no-follow flags, then opens each package-relative component from held
directory descriptors and reads the validated regular file descriptor. This
also covers the two nested `ring` notices, reviewed workspace leaves and member
manifest text used for inherited-license decisions. A concurrent symlink swap
in an ancestor or child path cannot redirect that read. Cargo metadata and the
contents of in-scope files still need trusted, stable provenance; a hostile
writer can replace a real directory or edit a permitted file. The non-Unix
fallback uses canonical path checks followed by pathname reads and requires
immutable build inputs.

Private production-module fixtures passed 14 tests; locked offline Cargo
metadata checks passed for x86_64/aarch64 Linux and Darwin, and x86_64 Windows.
The production Cargo target and strict Clippy checks are recorded separately
in the incident log. These checks exercise build-side collection, without target
compilation or installed-client acceptance. It does not accept actual release packaging, full dependency
notices, SBOM, legal completeness, native behavior or signing. See the
[incident record](../../CHANGELOG.md) for preserved
RED/INVALID evidence and the outstanding exact-commit CI gate.

## Source SBOM and shipping inventory scopes

`generate-sbom.sh NEW_OUTPUT_DIRECTORY TARGET_TRIPLE` uses pinned
cargo-cyclonedx 0.5.9 for two complete matching CycloneDX 1.5 workspace-default
Cargo metadata inventories. Inputs are locked and source-pinned; the outputs
remain private verification evidence. This standalone recipe does not bind
shipping features, delivered binary bytes, a complete native payload or an
independent reproducible build. `generate-binary-sbom.py` is the separate
binding for the shipped `aegis-client`, `aegis-server`, and
`aegis-network-extension` library bytes. On `x86_64-unknown-linux-gnu` it
also binds `alma-carrier` and records `aegis_client.cil` under the
`linux-x64-alma98` notice scope. `generate-rpm-artifact-sbom.py`,
`generate-provision-cli-sbom.py` and `generate-macos-gui-host-sbom.py` bind
one RPM, one `aegis-provision` executable, or one `aegis-ne-host` Mach-O.
Each writes CycloneDX, SPDX and a binding of the file SHA-256, the clean
commit and `Cargo.lock`. An extra RPM member, a substituted payload byte, or
a lock that is not that commit refuses. They do not by themselves accept a
release.

The separate [Rust shipping inventory producer](../../tools/measure/src/shipping_client_inventory.rs)
and [public delivery contract](../../docs/operations/public-client-delivery.md#shipping-client-cargo-inventory)
now bind the Linux client's explicit producer recipe, actual compiler-artifact
root features, target, revision, lock and staged binary hash to its selected
Cargo graph. The public v3 archive carries that JSON inventory, not the old
workspace-default CycloneDX files. Transitive features remain metadata union;
local identities hash manifests, not complete source code. Native/non-Cargo
components, delivered Windows DLL/license/source provenance, compiler linkage,
independent binary builds and final signed release acceptance remain separate
gates. The grant register's P1.9 stays Partial.

## Linux AUTO filesystem verification

`run-installer-auto-native-ci.py` owns the fixed source/selection bindings,
explicit native Linux build, compiled test-list admission and exactly 39
root filesystem component methods. The controller and selection remain
verification tools; the product transaction is Rust. The separately owned
[QA lane](../qa/auto-native/README.md) supplies bounded supervision and an
explicit failed-diagnostic allowlist in disposable GitHub Ubuntu runners.
No installed activation, native capture, signing or beta acceptance follows
from compilation or these filesystem tests.
