# Project governance

The repository owner is the GitHub account [example-org](https://github.com/example-org).
This identifies repository ownership, not a verified legal entity or an
independent security reviewer. Legal ownership and grant applicant identity must
be supplied by the owner before an application is submitted.

## Decisions and review

The owner approves scope and publication. Contributors submit changes through
pull requests with reproducible checks and documentation of their limitations.
AI assistants can propose and implement changes; they cannot provide independent
human review or approve their own security conclusions. See
[CONTRIBUTING](CONTRIBUTING.md) and [AI contribution policy](docs/development/ai-contributions.md).

[CODEOWNERS](.github/CODEOWNERS) currently identifies the repository owner. A
second consenting human maintainer is not appointed by this document. Independent
review, separation of signing credentials and actual protected environment
settings remain release prerequisites. Release automation must stay disabled
until those requirements are demonstrably satisfied.

## Evidence and disclosure

The [Code of Conduct](CODE_OF_CONDUCT.md) sets contributor expectations. Its
enforcement contact and an independent escalation reviewer still require owner
appointment. Repository ownership alone does not establish a functioning
community moderation or appeal process.

Changes to license scope, release approval, publication boundaries, privacy
retention, security response targets and grant commitments require an explicit
owner decision recorded with its date and scope. A policy draft or merged text
does not prove external review, reviewer consent or deployed enforcement.

Source checks, internal agent review, native lifecycle tests, field measurements
and an external audit are separate kinds of evidence. Acceptance belongs to an
exact source commit and delivered package. Historical records and failed attempts
are retained; their results cannot be upgraded by editing a status document.

Private operations, enrollment material and deployment archives are excluded
from any future public source distribution. The existing private repository is
not made safe for public access by cleaning its latest tree. See
[publication boundary](docs/development/public-source-boundary.md).
