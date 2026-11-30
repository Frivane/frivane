# Security reporting

AEGIS is a controlled beta. It does not currently have a stable release or an
external audit certifying the latest source. Platform and transport boundaries
are listed in [profile limits](docs/architecture/profile-limits.md). The
[threat model](docs/security/22-threat-model.md) describes what AEGIS does and does
not protect.

## Report privately

Report suspected vulnerabilities using **GitHub Private Vulnerability Reporting** in [Frivane/frivane](https://github.com/Frivane/frivane/security/advisories/new): open **Security → Report a vulnerability**. Reports are private to the reporter and repository maintainers. Do not open a public issue for a suspected vulnerability.

Include the exact source/package, platform, feature profile and a minimal
reproduction. A tester with an approved package may also tell the operator who
supplied it. Do not send relay tokens,
device keys, invitation URLs or unrelated user traffic. Do not post a working
exploit or operational credentials in a public issue.

There is no separate security mailbox, encryption key or response-time commitment.
Auditors should agree a private reporting channel with the owner before an
engagement.

## Handling

Preserve the original report and failing result. Track implementation,
verification and deployment separately. Published changes appear in the
[changelog](CHANGELOG.md).
Coordinate disclosure timing with the reporter and affected operators. Only
publish an aggregate, redacted account after the owner and reporter have agreed
the disclosure scope. A local regression passing does not establish installed
or field acceptance.

## Proposed response process

The following is a proposed process, not an adopted response commitment:
acknowledge a report within three business days, give an initial assessment
within ten business days, and agree subsequent updates and disclosure timing
with the reporter. The owner has not accepted these targets. Do not assume a fixed disclosure
deadline, payment or bounty. Emergency response depends on the responsible
operator and the affected deployment.

Only an exact reviewed release and configuration can support a release-specific
claim. Older packages and experimental profiles may be investigated, but no
supported-version matrix or stable-release maintenance commitment is currently
established. See [privacy policy](PRIVACY.md) for diagnostic handling limits.
