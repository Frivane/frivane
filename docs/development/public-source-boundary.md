# Public source preparation boundary

The working repository is private. The public release repository distributes
approved client packages, not a source mirror or server/admin archive. This
document prepares a future source export; it does not authorize or perform one.

## Candidate source allowlist

An export must be assembled from explicitly reviewed files in these groups:

- Workspace manifests and lockfile; authored `aegis-*` crates and supported tools.
- Necessary build, test, packaging and CI inputs after credential and host review.
- Upstream dependency source with its original licenses and patch provenance.
- Current product, architecture, platform, contributor and research guides.
- Project license texts and the complete notices required by the selected build.

Directory membership alone does not approve a file. Review literal defaults,
fixture hostnames, binary assets and executable examples against a private
denylist of operational identities and credential forms before exporting.

## Exclusions

Exclude `.git`, local configuration/key stores, `target`, VM disks, invitation
and enrollment material, server inventories, captured user traffic, live and
testing artifacts, private logs, deployment receipts, dated operational audits
and historical planning archives. Do not copy private journals or prompt logs
into a public tree merely to satisfy a documentation count.

Use a new repository with a clean first commit after review. Changing the
visibility of this repository would expose its existing history. Removing an
address from a current guide does not remove it from old commits or prove that a
credential was rotated.

## Acceptance

Before publication, the owner must approve a file-level manifest, a denylist scan
with no unresolved matches, third-party notice coverage, operational credential
rotation where required, and a public security contact. A scanner must report
finding classes and opaque indices without printing paths or matched values. Current private
source and history have not passed that public-export acceptance.

The [grant checklist](../operations/grant-readiness-2026-10-11.md) records the
remaining work. Source publication, a grant submission and a stable release are
separate decisions.

## Verification gate

`scripts/security/check-public-source-tree.py` performs verification only on a
separately staged candidate directory. It creates no export, changes no files
and performs no network or Git operations. Do not point it at this private
checkout. Review and assemble the candidate under the boundary above before
running the gate; keep the candidate unchanged during verification.

Provide two UTF-8 JSON arrays outside the candidate tree, including outside any
symlink alias. The manifest is a nonempty list of exact relative POSIX file
paths, with no directories, globs, duplicate entries, absolute paths or `.`/`..`
segments. Every file must be listed and present; parent directories are inferred
from listed files. The denylist is a nonempty list of exact, case-sensitive
strings forbidden as substrings in any candidate path or text. Populate it
privately with operational identities and sensitive values selected by the
owner. Do not commit or copy that populated denylist into the public candidate,
receipts or journals. The following values are deliberately invalid examples,
not an adequate denylist for this project:

```json
["README.md", "src/INVALID_EXAMPLE.rs"]
```

```json
["INVALID_PRIVATE_IDENTITY_EXAMPLE", "INVALID_PRIVATE_TOKEN_EXAMPLE"]
```

For an independently reviewed candidate and private control files:

```sh
python3 -I scripts/security/check-public-source-tree.py \
  --tree /private/tmp/INVALID_PUBLIC_CANDIDATE \
  --manifest-file /private/tmp/INVALID_REVIEWED_MANIFEST.json \
  --denylist-file /private/tmp/INVALID_PRIVATE_DENYLIST.json
```

The gate requires filesystem APIs that open components without following
symlinks and fails closed when those APIs are unavailable. It rejects symlinks
in input paths and throughout the candidate, VCS metadata, unexpected files or
directories, missing manifest files, non-regular or unreadable files, binary
data and unsupported encodings. Accepted source text is strict UTF-8 with no
control characters except tab and line endings. Reads are bounded to 1 MiB per
control input, 2 MiB per candidate file and 64 MiB of candidate text in total;
the manifest permits at most 10,000 files, the denylist 1,000 strings and tree
enumeration 20,000 entries. Larger or binary inputs require a separately
reviewed verification process. Private-key (including armored private PGP), token and credential-URL
form checks supplement the exact denylist. Globally routable IPv4 literals and
non-reserved domain-shaped strings are also rejected. Loopback, private and
RFC 5737 documentation IPv4 ranges, and reserved example/invalid/test domains
are not treated as operational identities. These lexical checks do not detect
encoded identities, IPv6, all tokens or every domain representation.

Legitimate public documentation domains require a separate optional external
`--approved-domains-file`: a nonempty UTF-8 JSON array of exact lowercase names,
reviewed by the owner. No wildcard or suffix approval is accepted. Domain-shaped
source identifiers can also trigger this conservative check and need explicit
review. Approval suppresses only the domain-form finding; it cannot override an
exact private denylist match, IP or credential finding. This control uses the
same bounded, no-symlink, external-file rules. Domain-like filenames are covered
by the mandatory path denylist, not inferred from file extensions.

JSON diagnostics contain finding classes and per-finding opaque indices only,
with no matched values, source excerpts, candidate paths or private control-file
paths. Indices are diagnostic positions, not stable identities or content hashes.
Output is capped at 100 findings and reports any omitted count;
omitted findings still fail verification. Exit status `0` means the supplied
tree passed these specific checks, `1` means candidate findings, and `2` means
input or verification failure. Preserve each result under a unique receipt
name and resolve every failure before repeating it.

The synthetic test suite uses only tiny inert temporary fixtures. Passing it
does not scan or approve this private source, prior commits, archives, compiled
assets, encoded/obfuscated values, credential revocation or license coverage.
The gate's PASS applies only to the supplied tree and denylist at verification
time. Owner approval, a history-safe release plan and the remaining acceptance
items above are still required before publication.


## CI tool checks and manual candidate verification

`.github/workflows/public-source-boundary.yml` runs inert fixture contracts on
pull requests and branch pushes. That job does not scan this private checkout
and does not count as grant or public-export acceptance.

The manually dispatched verification job requires three explicit positive
numeric IDs: the run containing the owner-reviewed artifacts, a candidate
artifact, and a distinct private controls artifact. The candidate artifact must
contain the separately prepared `candidate/` directory. The controls artifact
must contain `manifest.json` and `denylist.json`, optionally
`approved-domains.json`; all remain outside the candidate. Prepare these inputs
only after owner review, under the private repository's artifact access and
retention policy. Do not upload credentials or private key material merely to
build a denylist: use operational identity values and credential-form checks;
any necessary sensitive private scanner input needs separate handling.

Missing artifacts, missing/nonempty controls, unlisted files or findings fail
the job. It performs no export, Git-history copy, publication or credential
rotation. A manual dispatch and artifact names cannot prove owner approval;
that review and the acceptance items above remain required external evidence.
No reviewed candidate/denylist has been supplied or accepted by this change.

### CHG-2026-11-14-289 — Isolated combined candidate, local acceptance only

Exact isolated source/control commit d9ebc2d57d4728c6233f4d12120961b86f3ce072 exported a new 5,371-file candidate after independent single-field fixture digest audit 18b50618…. Full verifier checked 3,037 files with zero findings; independent terminal /private/tmp/b09-combined-r3-independent-final-local-acceptance-r1.json SHA-256 8e85c5d4843fc2694ba7ffcb16e5f92e98966f544048863b795bb6db043c9371 recomputed manifest/tree/control and a broad denylist scan with zero hits. Prior failed r1/r2 receipts are retained. This is local acceptance for that exact source, not a scan of current main or a published release; owner manifest review, exact hosted CI and publication remain open.

### Main-source integration gate (CHG-2026-11-14-294)

The separately accepted B-09 local candidate is not the current product source. An isolated branch from 05354931 imports 82 exact non-overlapping stage-2 source files and regenerates one public CI overlay for the current private workflow, including the audited D-09/R10 helpers, all-member gzip verifier, public exporter/controls and first-PR hosted Windows workflow. The current server TLS file stays byte-for-byte at the main version with NoKeyLog. All 79 verifier, 28 exporter and four D-09 tests pass. The public CI overlay was stale against current main and its contract failed; bounded regeneration now passes the hosted-only contract for nine workflows. R10 source custody still refuses six stale derived pin files and the server closure; these have not been renewed. The integration remains SOURCE ONLY/COMMAND NO-GO until independent exact-source audit and pin renewal, then a fresh final export and full scan.

CHG-2026-11-14-294 pin step: independent exact-439 audit /private/tmp/b09-main439-independent-pin-audit-r2.json SHA-256 52082bcf… authorized one write of six projected files. The guarded write changed exactly those files; R10 --check and static validator now pass with dispatch closed and all selectors unchanged. Independent postwrite acceptance, a fresh final-source export and CI remain open.

CHG-2026-11-14-297 trial integration: B-09 source is combined locally with current Chrome be6a55b3, retaining H3/D6 and the NoKeyLog TLS source. Independent b5958580… audit authorized two exact fixture digest renewals; verifier/exporter/D-09 tests, R10 --check and hosted workflow contracts passed locally. A new exact-commit public export, full scan, independent acceptance, owner manifest review and hosted CI are still required; no publication or dispatch occurred.

CHG-2026-11-14-299: exact trial bf89b304 exported 5,441 files; independent terminal 389f0340… reconstructed every file/mode from Git, reproduced exporter tree digest 8bb9d915…, reran the full verifier 3,107/0 and the 34-entry denylist across raw/UTF-16/gzip with zero hits. This grants LOCAL_ACCEPTANCE_GO only to bf89b304. It was merged locally as 1a765003, whose tree differs from bf89 only in four documentation files; final merged identity still requires a fresh export and scan. Owner manifest, hosted CI, publication decision and all 92 dispositions remain open.
