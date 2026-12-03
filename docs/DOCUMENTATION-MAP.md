# AEGIS documentation map

This map prevents an old plan or dated proof from being mistaken for current
product behavior.

## Authority order

| Priority | Source | Meaning |
|---:|---|---|
| 1 | Current code and tests | Implemented source behavior and tested contract scope; native deployment remains separate |
| 2 | `evidence-archive/live/<date>/` | Immutable proof for one exact measured scope |
| 3 | [`README.md`](../README.md) | Public scope summary; it cannot close or override the current [B-13 acceptance register](operations/beta-exit-roadmap.md#b-13) |
| 4 | Current source/security registers and operator guides | Finding dispositions, constraints and procedures; never acceptance proof by themselves |
| 5 | Roadmaps and design docs | Intended or explicitly scoped source work; never a blanket capability claim |
| 6 | Dated checkpoints, archived guides and historical audits, including `STATE.md` (archived: `docs/archive/checkpoints/STATE.md`) | History for the stated source, candidate and date |

When two documents disagree, prefer the higher source in this table and then
verify the claim in code and on the wire.

The table ranks **source descriptions**, not authority to release. Current
acceptance is governed by the [B-01…B-14 register, B-13](operations/beta-exit-roadmap.md#b-13):
code, a local PASS, an old artifact or an explanatory README cannot waive an
open row. Business/owner decisions are also required
([B-12](operations/beta-exit-roadmap.md#b-12)).

The current security authority is [security/22-threat-model.md](security/22-threat-model.md).
The retained [RKN/ТСПУ matrix](threat-model-rkn-tspu.md) is a subordinate,
scoped compatibility document; the archived model (archived: `docs/archive/design-baselines/threat-model.md`)
is historical. Source behavior and local checks do not establish native beta
acceptance or close any of the 92 security findings. The eleven research
models also retain their separate assumptions and acceptance boundaries.

## Source navigation and maintenance

For the current source layout use [PROJECT-MAP.md](PROJECT-MAP.md), the complete
[PROJECT-MAP.md](PROJECT-MAP.md) and [local development](development/local-development.md).
[Documentation maintenance](development/documentation-maintenance.md) defines local README
coverage and evidence/vendor exclusions. The table below preserves dated entrypoints;
labels apply only within the referenced document's stated scope, not to every
later source commit or release. A new candidate must supply its own exact-source
CI and native acceptance; historical RC18 and private RC31 evidence cannot do so.

## Current navigation and dated evidence entry points

| Need | Start here | Classification |
|---|---|---|
| Product status, capability/platform table and install choice | [`README.md`](../README.md) | CURRENT |
| Install/manage your own VPS server | [Server guide RU](users/server-guide.ru.md) · [EN](users/server-guide.en.md) | CURRENT USER ENTRY POINT; SOURCE/HELP CHECKS ARE SEPARATE FROM LIVE ACCEPTANCE |
| Install/enroll/connect Linux, macOS or Android | [Client guide RU](users/client-guide.ru.md) · [EN](users/client-guide.en.md) | CURRENT USER ENTRY POINT; EXACT SIGNED-BUILD LIMITS APPLY |
| September 11 release/evidence checkpoint | `STATE.md` (archived: `docs/archive/checkpoints/STATE.md`) | HISTORICAL SEPTEMBER 11 LEDGER; ITS OPEN GATES ARE DATED |
| Current implementation changes and preserved failures | [`CHANGELOG.md`](../CHANGELOG.md) | SOURCE CHANGES AND SCOPED OBSERVATIONS; NOT BLANKET RUNTIME ACCEPTANCE |
| Current 92-finding security disposition | [`operations/security-audit-2026-10-10-findings.md`](operations/security-audit-2026-10-10-findings.md) | EVERY FINDING REGISTERED; NONE FULLY CLOSED; EXACT SOURCE AND ACCEPTANCE LIMITS EXPLICIT |
| Source security repairs and retained failures | [`operations/security-audit-2026-10-10.md`](operations/security-audit-2026-10-10.md) | SOURCE REPAIRS AND CONTAINMENT; NOT DEPLOYED OR RELEASE ACCEPTANCE |
| Security work ownership | [`operations/security-audit-2026-10-10-work-packages.md`](operations/security-audit-2026-10-10-work-packages.md) | WORK PACKAGES; QUEUED WORK DOES NOT IMPLY COMPLETION |
| Historical September source security audit | `audit/comprehensive-security-audit-2026-09-10.md` (archived: `docs/audit/comprehensive-security-audit-2026-09-10.md`) | SOURCE `2c80bf45`; HISTORICAL 19-ITEM REVIEW, NOT THE CURRENT 92-FINDING REGISTER |
| Historical September source remediation | `audit/security-remediation-2026-09-11.md` (archived: `docs/audit/security-remediation-2026-09-11.md`) | SEPTEMBER 11 SOURCE REMEDIATION AND ACCEPTANCE-OPEN LEDGER; NOT CURRENT RELEASE ACCEPTANCE |
| Historical public signed Linux delivery (RC18) | `audit/linux-rc18-stream-acceptance-2026-09-09.md` (archived: `docs/audit/linux-rc18-stream-acceptance-2026-09-09.md`) | SEPTEMBER 9 RC18 EXACT-MAIN CI, NINE-FILE DELIVERY AND BOTH SIGNATURES PASS; 18/18 SCOPED TRANSFERS |
| Historical private candidate (RC31) | [`CHANGELOG.md`](../CHANGELOG.md) | RC31 WAS BOUND TO SOURCE `a8ae1365`; CURRENT SOURCE/INSTALLED ACCEPTANCE REMAIN SEPARATE |
| Previous candidate integrity failure | `audit/linux-rc17-public-client-acceptance-2026-09-09.md` (archived: `docs/audit/linux-rc17-public-client-acceptance-2026-09-09.md`) | HISTORICAL RC17 HOLD; NOT RECLASSIFIED AS PASS |
| Historical adaptive installer acceptance | `audit/linux-rc18-stream-acceptance-2026-09-09.md` (archived: `docs/audit/linux-rc18-stream-acceptance-2026-09-09.md`) | SEPTEMBER 9 RC18 UBUNTU/ALMALINUX/DEBIAN SCOPED LIFECYCLES PASS; REMAINING GATES APPLY TO THAT CHECKPOINT |
| User information and encryption | `audit/user-data-protection-2026-09-09.md` (archived: `docs/audit/user-data-protection-2026-09-09.md`) | SOURCE TRUST-BOUNDARY REVIEW AND ELEVEN SIGNED DEBIAN PRIVACY CHECKS; NOT AN INDEPENDENT CRYPTOGRAPHIC AUDIT |
| Frozen RC18 baseline before encryption design | `audit/rc18-state-checkpoint-2026-09-09.md` (archived: `docs/audit/rc18-state-checkpoint-2026-09-09.md`) | HISTORICAL SEPTEMBER 9 PUBLIC RUNTIME `d20e6259`; NOT THE CURRENT SOURCE |
| Historical encryption and adaptive transport proposal | `SECURE-TRANSPORT-DESIGN-2026-09-09.md` (archived: `docs/archive/checkpoints/SECURE-TRANSPORT-DESIGN-2026-09-09.md`) | SEPTEMBER 9 DESIGN AND INITIAL TCP SCOPE; CURRENT TCP/UDP SOURCE GUIDE BELOW |
| First inner TLS implementation and limits | [`operations/inner-tls-v1.md`](operations/inner-tls-v1.md) | SOURCE GUIDE: TCP/UDP INNER MTLS, DEVICE ENROLLMENT AND REVOCATION; READ ITS STATED VERSION AND CURRENT SOURCE; NO INSTALLED/FIELD ACCEPTANCE |
| Historical source CI and release-readiness observation | `audit/RELEASE-READINESS-2026-09-06.md` (archived: `docs/audit/RELEASE-READINESS-2026-09-06.md`) | DATED MAIN-CI / RELEASE-SETTINGS EVIDENCE; NO CANDIDATE OR FLEET PASS |
| Runtime reliability source corrections | `audit/RUNTIME-RELIABILITY-2026-09-06.md` (archived: `docs/audit/RUNTIME-RELIABILITY-2026-09-06.md`) | DATED SOURCE / LOCAL-TEST SCOPE; REMAINING RUNTIME GATES |
| Source component and startup snapshot | `ARCHITECTURE-AS-IS-2026-09-05.md` (archived: `docs/ARCHITECTURE-AS-IS-2026-09-05.md`) and `audit/ARCHITECTURE-REVIEW-AND-GATES-2026-09-05.md` (archived: `docs/audit/ARCHITECTURE-REVIEW-AND-GATES-2026-09-05.md`) | HISTORICAL SOURCE SNAPSHOT AT `949c7854…`; READ WITH THE SEPTEMBER 6 UPDATES |
| Minimal public client and reachable/offline delivery | [`operations/public-client-delivery.md`](operations/public-client-delivery.md) | CURRENT V2 SOURCE INVENTORY AND OFFLINE PROCEDURE; HISTORICAL RC18 NINE-FILE PUBLICATION/18-FILE ARCHIVE ACCEPTANCE IS SEPARATE |
| Full install and lifecycle reference | [`INSTALL.md`](../INSTALL.md) | OPERATOR GUIDE |
| 0.3.50 release history through the post-RC21 correction | [`RELEASE-NOTES-0.3.50.md`](RELEASE-NOTES-0.3.50.md) | HISTORICAL SERIES NOTES; CURRENT SOURCE STATUS IS IN README AND THE CHANGE LOG |
| `full-wide-tun` | [`operator-guides/full-wide-tun.md`](operator-guides/full-wide-tun.md) | OPERATOR GUIDE |
| Cloudflare fronting | [`cloudflare-fronted-operator-guide.md`](cloudflare-fronted-operator-guide.md) | OPERATOR GUIDE |
| Release publication | [`operator-guides/release-runbook.md`](operator-guides/release-runbook.md) | OPERATOR GUIDE |
| Geneva source and acceptance boundaries | [`GENEVA-ROADMAP.md`](GENEVA-ROADMAP.md) | SCOPED SOURCE/ROADMAP GUIDE; READ CURRENT LIMITS, NOT A BLANKET ACCEPTANCE CLAIM |
| RC9 Linux session-saturation audit | `audit/linux-rc9-masque-session-saturation-2026-08-28.md` (archived: `docs/audit/linux-rc9-masque-session-saturation-2026-08-28.md`) | HISTORICAL RC9 PROMOTION-BLOCKER AND FAILURE-INJECTION PROOF |
| Signed RC9 lifecycle | `audit/linux-rc9-release-lifecycle-2026-08-27.md` (archived: `docs/audit/linux-rc9-release-lifecycle-2026-08-27.md`) | HISTORICAL RC9 CLIENT LIFECYCLE; DOES NOT WAIVE THE LATER SERVER BLOCKER |
| Full-wide UDP/DNS correction | `audit/linux-full-wide-udp-dns-fix-2026-08-27.md` (archived: `docs/audit/linux-full-wide-udp-dns-fix-2026-08-27.md`) | SUPERSEDED SOURCE-CANDIDATE ADDENDUM; SIGNED RESULT IS IN RC9 PROOF |
| Client staged-bundle preservation | `audit/linux-client-reinstall-staged-bundle-2026-08-27.md` (archived: `docs/audit/linux-client-reinstall-staged-bundle-2026-08-27.md`) | SUPERSEDED CONTRACT ADDENDUM; SIGNED RESULT IS IN RC9 PROOF |
| Client reinstall transaction | `audit/linux-client-reinstall-preflight-2026-08-27.md` (archived: `docs/audit/linux-client-reinstall-preflight-2026-08-27.md`) | SUPERSEDED; SIGNED RC8 REINSTALL FAILED; SEE THE RC9 LIFECYCLE PROOF ABOVE |
| RC7 fleet rollout | `audit/linux-rc7-fleet-canary-2026-08-27.md` (archived: `docs/audit/linux-rc7-fleet-canary-2026-08-27.md`) | HISTORICAL RC7 FOUR-ROLE ROLLOUT; ITS ZERO-WARNING COUNTS WERE REFUTED BY THE RC9 SESSION-SATURATION AUDIT; EXCLUDES THE CO-LOCATED ALMALINUX SERVER |
| Signed RC7 base audit | `audit/linux-rc7-rt-audit-2026-08-26.md` (archived: `docs/audit/linux-rc7-rt-audit-2026-08-26.md`) | HISTORICAL RC7 BASE AUDIT |
| Canonical security model | [`22-threat-model.md`](security/22-threat-model.md) | CURRENT ADVERSARIAL SCOPE AND EVIDENCE REQUIREMENTS |
| Runtime event ownership | [`runtime-events-ownership.md`](architecture/runtime-events-ownership.md) | CURRENT CONTRACT DOC |
| Isolated emitted device-guard batches | [`operations/device-egress-guard-native-smoke.md`](operations/device-egress-guard-native-smoke.md) | SCOPED NATIVE FIXTURE GUIDE; RETAINED CI FAILURE, NOT INSTALLED GUARD OR BETA ACCEPTANCE |
| Repository architecture | [`PROJECT-MAP.md`](PROJECT-MAP.md) | CURRENT MAP |

Documents not listed here retain their own declared scope; a path or date alone
does not make a document current. [Historical document classifications](operations/evidence-archive.md)
identify retained design/status material. This map and README link current entry
points without promoting old acceptance to newer source.

## README policy

The repository root has one product README: `README.md`.

Nested README files are retained only when their scope is local and obvious:

- `evidence-archive/live/**/README.md` describes immutable dated evidence;
- `third_party/**/README.md` belongs to a vendored dependency;
- component/tool/test README files describe only that directory.

No nested README may claim the repository-wide release verdict or override the
root README. Historical release-bundle READMEs remain evidence, not current
installation instructions.

## Evidence vocabulary

| Label | Meaning |
|---|---|
| `PASS` | The exact stated scope has direct evidence |
| `SCOPED_PASS` | PASS with an explicit platform/network/protocol boundary |
| `CONTRACT_ONLY` | A deterministic test passes; no live-host claim |
| `EXPERIMENTAL` | Implemented but not promoted to the controlled product path |
| `NOT_MEASURED` | No evidence; never infer PASS |
| `NO-GO` | At least one declared promotion gate remains open |

Compilation, unit tests, deployment, service activity, protocol traffic, and
censorship bypass are separate claims. The strongest one does not follow from
the weaker ones.
