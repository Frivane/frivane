# Repository automation

[workflows](workflows/README.md) defines CI, corpus checks, release scanning, private candidate construction and staged release delivery. These YAML files describe automation; their presence does not establish that a run occurred or completed for a particular commit.

Change a workflow together with its related source contracts and inspect trigger conditions, permissions, artifact boundaries and timeouts. Pull-request runs, main-branch runs and manually selected candidate lanes do not have identical scope. A skipped/manual-only step must not be reported as a pass.

Release signing and provider access are separately provisioned operational boundaries. Documentation work does not authorize a dispatch, artifact publication, credential lookup or change to a protected environment. Use [release operations](../docs/operator-guides/release-runbook.md) and [signing/freshness](../docs/operations/release-signing-and-freshness.md) when working on delivery. Report evidence for the exact final source, preserving failed and cancelled attempts instead of replacing them with later success claims.
