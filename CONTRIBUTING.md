# Contributing to AEGIS

Start with the [source map](docs/PROJECT-MAP.md) and the README for the component
you are changing. [Local development](docs/development/local-development.md) covers builds,
configuration validation and platform-specific checks.

Participation follows the [Code of Conduct](CODE_OF_CONDUCT.md). Read the
[AI contribution policy](docs/development/ai-contributions.md) and
[privacy policy](PRIVACY.md) before submitting diagnostics or generated work.

## External contributions during the beta

Outside contributions are not open yet. To work on AEGIS you need access from the
owner and an agreed task. Access does not authorize you to publish a fork, the
history, operational configuration, package credentials or issue attachments.
The issue and pull-request templates are prepared for later use; they do not
promise public support. Any published source tree goes through the reviewed
export process.

## Change workflow

1. Read the README and runbook of the component you change. Identify the
   runtime owner, trust boundary and evidence scope of the change.
2. Use a separate branch named after its purpose, for example
   `feature/<purpose>`, or a clean worktree. Preserve other
   people's changes and keep build output outside source files.
3. Make the smallest coherent change. Production algorithms, transport and
   routing remain Rust; use orchestration languages for their documented roles.
4. Add a regression for a behavioral defect or security boundary. Documentation
   changes need link, command-surface and claim checks, not invented runtime tests.
5. Run relevant checks, then the platform lane required by CI. Record the exact
   commit, command, environment, result and limitations in the PR.
6. Update local README/runbook links and add one product-level entry per
   batch to [CHANGELOG.md](CHANGELOG.md). Keep receipts and failed attempts
   under unique names in the evidence archive outside Git
   (evidence archive); do not
   overwrite evidence.
7. Submit a focused PR. Required CI must complete for the final exact source;
   review or a PASS on a previous commit does not approve a later change.

### Installer author checks

A change to `install.sh` or its libraries is submitted only after the **complete
general contract sweep**, not just the named installer tests:

```sh
bash -n install.sh
bash scripts/run-unwired-contracts.sh
```

Keep the exact head, command, environment, full summary and every failed contract.
On a constrained platform, enumerate each contract that could not execute and
why; missing root/Linux/compiler/prebuilt inputs are not PASS or an acceptable
silent SKIP. The remaining complete run must execute on the capable CI lane
before merge acceptance. Do not remove a contract, change an exclusion, or
relax a policy assertion to obtain GREEN. The CI form
`--release-delivery-batch-follows` is permitted only when the mandatory delivery
batch really follows in that same job; it is not a way to omit those contracts.
Repeat the relevant behavioral tests and source-pin checks too. Changes to
embedded invocation flags, function wrappers or quoting require checking all
source-extracting consumers and negative mutations, even when the Python body
and product semantics did not change.

## Runtime design rules

- Preserve fail-closed decisions and target policy. Do not add native network
  fallback when a required carried leg fails.
- Validate mutually incompatible profiles before opening sockets or sending
  credentials. Pair client and relay configuration explicitly.
- Bound queues, work, retries and shutdown. Cancel and join owned tasks, and
  preserve independent rollback for authorized routing changes.
- Keep protocol framing, mathematical model assumptions and real-world evidence
  separate. Do not change test laws or thresholds merely to make a job pass.
- Log owned phases and aggregate counters; never include secret tokens, private
  key material, payloads or externally supplied error text in public diagnostics.

## Source size and runtime language

Owner rules of 2026-11-16, enforced in CI as ratchets that only tighten:

- Source size: new functionality goes into its own module; a new file stays
  within about 800 lines. Do not inflate a large file: add a module next to it
  and keep only the hook there. Move code in a separate commit without logic
  changes. The private size ratchet lets a file that had more
  than 800 lines at the baseline grow by at most max(2 %, 50 lines) and keeps
  every other source file at or below 800 lines.
- Runtime language: new logic that runs for users (packages, services,
  installers, helpers, the own-server package) is Rust only; Python stays for
  tests, QA, builds and unshipped tools. The private runtime ratchet
  refuses new shipped `.py`, Python systemd units and new Python calls from
  non-test Rust or shipped shell such as `install.sh`.

Baselines only shrink, through the owner's `--write-baseline` after an agreed
split or port. Document any justified temporary exception with an owner, reason and expiry date.

## Review and publication

Follow the contribution policy above before preparing a change. Keep enrollment secrets and operator archives out of source changes and release packages.

A PR description should explain the problem, resulting behavior, validation
and remaining scope. Cite saved evidence by path/hash where applicable. Keep
local tests, controlled CI, installed-host checks, independent capture and
field/day-long acceptance distinct.

Dependency changes must update `Cargo.lock`, retain upstream licenses and check
the vendored h2 patch. New modules need a local README and an entry in the
[directory index](docs/PROJECT-MAP.md). See
[documentation maintenance](docs/development/documentation-maintenance.md).

Installed-system/root, signed-package, native-generation seal and release acceptance remain in private CI; optional native portability and packaging workflows here run only by manual dispatch.
