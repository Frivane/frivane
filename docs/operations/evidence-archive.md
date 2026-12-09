# Evidence archive

On 6 November 2026 the repository dropped everything that was evidence rather
than product: the dated evidence tree, per-attempt QA operators, contract
scripts that nothing ran, the audit and archive documents, the change and
incident log and the beta-exit register. Git history is not rewritten, so every
removed file is still available with `git show 1e3ce961:<path>`.

## Archive

Created from commit `1e3ce961bbd66796ba9e9439db897f6bd76d824d`
(`degree/release-20261106`) with `git archive`, on the owner's Mac under
`~/.aegis-archive/`:

| File | SHA-256 |
| --- | --- |
| `repo-removed-20261106.tar` | `d3225490ec9da65e0978234a0f732f75880007d4c523bf7cef937dedbb19734b` |
| `repo-removed-20261106.tar.zst` | `096435f607ad0a7704d93eae229c9e89c426f7d83e9fb584a950815b3972a2ed` |
| `repo-removed-20261106.manifest.tsv` | `8d90e0b64ee6e290e0d7b10cc2192a1759afa8fa726dab0b6bbf1c14d05b07d9` |

The tar has 7,361 files under the prefix `aegis-1e3ce961/`. Every member was
checked against its Git blob id. Seven archived files were kept in the tree
after a documentation check (the full-wide TUN live proof scripts named by the
operator guides and their explicit-endpoint input contract); their archive
copies are identical. The manifest lists path, mode, Git blob,
size, SHA-256 and removal category for each file. A copy off this Mac is an
owner decision.

## Reading old references

Comments and documents that cite historical evidence write it as
`evidence-archive/<path>`, for example `evidence-archive/live/2026-08-11/...`.
That path is `<path>` below the old top-level evidence directory, which is
`aegis-1e3ce961/artifacts/<path>` inside the tar.

Scripts that used to write or read dated evidence inside the checkout now use
`AEGIS_EVIDENCE_DIR` (default `~/aegis-evidence`). To rerun a historical
builder against the old evidence, extract the archive and point
`AEGIS_EVIDENCE_DIR` at its `aegis-1e3ce961/artifacts` directory.

## What stayed in the tree

Only inputs that a CI job or a CI-run contract reads, with identical bytes:

- `scripts/security/strict-p3-harness/`: the strict P3 evidence monitor and
  its test, run by CI.
- `aegis-client/tests/fixtures/full-wide-activation/activation_boundary.py`:
  the harness of the ignored full-wide activation test.
- `scripts/tests/fixtures/evidence/<path>`: 48 result, README, pcap and raw
  ClientHello files read by 20 evidence contracts (active-probing decoy,
  adverse Cloudflare reference profiles, canonical Chrome JA4 parity,
  Chrome-like TLS seam and local ClientHello comparison, Linux IPv6 and
  NFQUEUE, operator modes, TUN/smoltcp IPv6, release operator-mode packaging,
  runtime privacy redaction, mimicry comparison and witness score).

The tracked-evidence secret and URL-credential scanners inventory
`scripts/tests/fixtures/evidence/`. New evidence belongs in the archive, not in
Git; a fixture enters the tree only when a CI check reads it.

## Changes

Product-level changes are listed in [CHANGELOG.md](../../CHANGELOG.md); the
plan is docs/ROADMAP.md. Lightweight current governance
resumed on 11 November in the beta-exit register and
change and incident log; the archived historical
versions remain immutable.
