# Developer ID NetworkExtension setup

The direct-distribution target is a containing macOS application and Packet Tunnel system extension. These are prerequisites, not final acceptance: historical signed/notarized diagnostic builds exist, but do not certify the eventual exact app or installed lifecycle ([B-05](../../operations/beta-exit-roadmap.md#b-05), [B-06](../../operations/beta-exit-roadmap.md#b-06)). Existing SOCKS and utun procedures remain separate contours.

## Registered targets and provisioning

| Target | Bundle identifier | Capability and signed entitlement |
| --- | --- | --- |
| Host application | `dev.aegis.macos` | Network Extensions: `com.apple.developer.networking.networkextension` with `packet-tunnel-provider-systemextension`; System Extension installation: `com.apple.developer.system-extension.install = true` |
| Packet Tunnel provider | `dev.aegis.macos.PacketTunnel` | Network Extensions: the same `packet-tunnel-provider-systemextension` value |

Each target needs its own Developer ID provisioning profile for its explicit identifier and actual signing team. On 13 October the Team registered `group.ABCDE12345.dev.aegis.macos`, enabled it on both explicit App IDs, and regenerated both Developer ID profiles. Local CMS verification and decoded-field checks matched the exact Team, App IDs, group, Packet Tunnel entitlement and selected Developer ID certificate; neither new profile contains `get-task-allow = true`. The host profile UUID is `d740e12c-936c-462e-9599-784a63c5696b` (SHA-256 `7e1f30a9d021f674ba36ea4d662cb0103ec58571fc9c45b2783ca210d1045196`); the provider UUID is `33697e87-f6bd-4310-a806-f83f4c1f79e5` (SHA-256 `77e45ce3ff21c2881ed531b0827c89d0a30e4de23bfa8614ade1ded6d739ab86`). The profiles are kept outside Git. CMS signer certificate chains were not independently validated by this check.

The superseded 12 October profiles lacked App Groups and became invalid after the App ID change. The current native provider's `CurrentCodeAppGroupClaim::capture` requires the exact registered group. The assembler uses it in both entitlement review inputs and the provider Mach service, with Apple's `group.` prefix.

For Developer ID delivery, use the suffixed entitlement on both targets. Development/App Store signing uses the corresponding standard value. Apple documents the distinction and the potential Xcode export mismatch in [Exporting a Developer ID Network Extension](https://developer.apple.com/forums/thread/737894). An entitlement checkbox alone does not prove that an exported executable/profile pair matches.

## Signing identity and packaging

A local native CSR was used to issue Developer ID Application. The certificate and matching private key now form one locally valid code-signing identity after the official Developer ID G2 intermediate was installed. No custom trust override or private-key export was used. Keep private keys, provisioning profiles and account identifiers outside Git and public diagnostics.

Developer ID Application signs the app, extension and distributed code. Developer ID Installer signs an actual installer `.pkg`; defer that certificate until a concrete installer package is selected. It is not a prerequisite for a ZIP containing a signed app. See [Apple certificate types](https://developer.apple.com/help/account/certificates/create-developer-id-certificates/).

Package the provider as a `.systemextension` under the host's `Contents/Library/SystemExtensions/`. Embed the matching profile in each bundle's `Contents/embedded.provisionprofile`. Sign nested code and the extension first, then the containing application. A local arm64 preflight bundle using the renewed profiles passed escalated `codesign --verify --deep --strict` for the app and nested extension with Developer ID, hardened runtime and secure timestamp. Gatekeeper rejected it as `Unnotarized Developer ID`; this bundle has no admitted provider factory and is not installed release acceptance. Inspect actual signatures, entitlement values, profile identifiers, certificate authorization and expiration after each final export; use Apple's documented manual re-sign procedure if the export path produces incompatible entitlements.

Keep the provider sandboxed. Grant only networking permissions actually required by its transport. The now implemented App Group capture needs the exact group in both target profiles; any additional keychain groups or IPC permissions must follow the implemented credential/control handoff. [Network Extensions entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension), [provider deployment options](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment).

The old signed preflight provider lacked explicit Team and application identifier
entitlements required by the current `SecTask` admission check. A reviewed
source repair (`evidence-archive/testing/2026-10-13/B06-explicit-entitlements-r1/receipt.md`)
adds both exact claims to the host and provider entitlement inputs. Unsigned
assembly and profile-field comparisons passed. A distinct
disposable signed preflight (`evidence-archive/testing/2026-10-13/B06-explicit-sign-r1/receipt.md`)
using historical arm64 binaries passed exact signed-claim/profile comparison and
trust-aware deep/strict signature verification; Gatekeeper refused it as
`Unnotarized Developer ID`. The assembly metadata records its pre-sign state.
No current-source provider was signed, notarized, installed or admitted through
`SecTask`; signature checks do not establish runtime admission.

The reviewed relay pin library extraction (`evidence-archive/testing/2026-10-13/B06-relay-pins-library-r1/receipt.md`)
shares the existing Mac worker's strict H2 physical endpoint admission with
the client library. Exact isolated binary 2/2, client library 97/97 and NE
library 31/31 tests plus strict Clippy passed before canonical source adoption.
The helper is not a credential, authenticated ACK or relay-session owner and
does not register the PacketTunnel factory.

The factory dependency gate R2 (`evidence-archive/testing/2026-10-13/B06-factory-gate-r2/receipt.md`)
inspected pinned `d1fdd18e2` source after this extraction. The provider's
unregistered synchronous factory returns only policy, generation and packet
mechanics. Protected identity/renewal, actual H2 and inner-TLS ACK, relay
transport services and worker grant control still live in binary-private
modules. The captured App Group paths cover synchronous validation only;
async startup requires a new admitted generation with custody and issuance
rechecked after awaits. The independently checked map found no smaller
authenticated seam. R2 changed no source and ran no new native tests or
Clippy; factory registration, installed runtime and notarization remain open.

The reviewed R3 targetless ACK exchange (`evidence-archive/testing/2026-10-13/B06-authenticated-ack-exchange-r3/receipt.md`)
is now in client-library source. The existing binary invokes it only after
real H2, inner device TLS and shaping, within the same timeout; the library
performs fresh-nonce write/read, optional Liu half-close and post-read
issuance/deadline verification on that caller-owned stream. Isolated focused
**2/2**, all-feature library **99/99**, real loopback renewal/ACK/TCP/UDP
**1/1**, strict Clippy and formatting passed; independent review found no
P1/P2. The first focused test assertion and sandbox loopback attempt failed
before corrected retries. This generic exchange does not authenticate an
arbitrary caller stream or issue a capture permit. NE still lacks protected
identity, concrete relay session, successor App Group generation and a
composite owner; factory, installed capture and notarization remain open.

The independently reviewed R4 online renewal monitor (`evidence-archive/testing/2026-10-13/B06-online-renewal-monitor-r4/receipt.md`)
now gives the client library ownership of the real five-second protected-store
check task, its failure receiver and a bounded abort/join operation. The binary
still performs protected identity recovery and the live targetless ACK before
starting that task, and still supplies the same protected check and issuance
inputs. The Mac worker observes monitor termination after packet-engine finish
before reporting success. Isolated macOS arm64 focused methods passed **2/2**,
all-feature library **101/101**, real loopback due/pending monitor **1/1**,
strict all-target Clippy and formatting; a sandbox loopback attempt failed
`EPERM` before the authorized retry. Independent review found no P1/P2 in this
source-only lifetime extraction. Canonical `1898978c8` plus the reviewed patch
passed focused **2/2**, all-feature library **101/101**, authorized loopback
worker **1/1**, strict all-target Clippy and formatting in a separate target.
The canonical integration receipt (`evidence-archive/testing/2026-10-13/B06-online-renewal-monitor-r4/canonical-integrated-r1.md`)
pins the resulting source hashes and retained sandbox failure. A two-second
join timeout reports an unconfirmed stop; a subsequent Drop can abort without
proving termination.
Other client exits still only abort on Drop. The protected identity/store,
authenticated relay session, App Group successor custody and factory remain
outside this library owner. No signed current-source provider, installation or
notarization was tested.

## Distribution and runtime acceptance

The B-06 owner-gate source repair (private receipt
`evidence-archive/testing/2026-10-13/B06-provider-owner-gate-r1/receipt.md`)
removed public provider-factory registration while the real composite owner
is absent. The signed preflight bundle therefore cannot start a tunnel by
registering a bare packet worker. Native Clippy and 18/18 library methods
passed on the isolated change, but no signed installed activation, live
relay or permission ACK was observed.

A later provider-intent source gate (`evidence-archive/testing/2026-10-13/B06-provider-intent-r1/receipt.md`)
pins the exact PacketTunnel App ID, full-wide route exception flags and
factory-returned relay before any future admitted owner can apply tunnel
settings. A mismatch retains the worker for cancellation and observed join.
Canonical native library tests passed 19/19, strict all-target Clippy and
formatting passed. The private factory remains unregistered, so this is a
source prerequisite only; installed Network Extension acceptance is open.

The composite-owner first source slice (`evidence-archive/testing/2026-10-13/B06-composite-owner-extraction-r1/receipt.md`)
shares exact comparison of the validated certificate digest, expiry, issued
generation and snapshot digest between binary renewal and Mac worker. It
passed isolated all-feature library 92/92, binary issuance 8/8 on the
authorized loopback retry, strict Clippy and formatting; the earlier sandbox
loopback failure remains retained. Independent review found no P1/P2 within
this comparator-only scope. The extraction plan (`evidence-archive/testing/2026-10-13/B06-composite-owner-extraction-r1/extraction-plan.md`)
keeps identity, authenticated ACK, relay and packet lifetime in one future
owner. This comparison is not a permission token or a provider factory.

The second protected-renewal slice (`evidence-archive/testing/2026-10-13/B06-protected-renewal-boundary-r1/receipt.md`)
shares the existing renewal choice only after protected store status has
been read. The disabled mode still refuses pending or due renewal before
response recovery or a network request. Isolated all-feature library
**94/94**, real worker negative and positive methods **1/1** each, strict
Clippy and formatting passed. This is a decision helper, not an opaque
identity owner, authenticated provider ACK or registered factory.

The third policy ACK slice (`evidence-archive/testing/2026-10-13/B06-policy-ack-binding-r1/receipt.md`)
shares validation of the nonce, local issuance, certificate expiry and
elapsed deadline after the existing device-authenticated relay channel
receives its ACK. Isolated library **96/96**, real worker positive **1/1**
and TLS failure **2/2**, strict Clippy and formatting passed. The helper
does not create transport trust or a capture permit; binary-private relay
and identity custody still prevent provider factory registration.

The leased packet bridge source slice (`evidence-archive/testing/2026-10-13/B06-leased-bridge-r1/receipt.md`)
applied from patch SHA-256
`9f8dd7552f9569ac42e7c02c94638b2661b019637c2353f63bde136b6af9c55e`
on baseline `ce23006579fcab3873754304fc93b3bb3b6542ff` checks one
monotonic deadline on OS input, engine input/output and native output. The
native `writePackets` call holds the lease until it returns. Owner stop seals
and clears both queues, then revokes the deadline. Isolated macOS arm64
checks passed: Apple-feature library **24/24**, all-feature library **24/24**,
client-engine library **18/18**, no-feature library **8/8**, client lease
methods **3/3**, formatting and strict all-feature/all-target Clippy. The
first all-feature attempt failed **22/23** because an already sealed bridge
returned the clock error; the corrected rerun passed. These are source and
local test results. Direct deadline replacement does not immediately clear
dormant queues; the future composite owner must call the bridge's `stop` on
revocation, expiry, failed ACK and cancellation. Protected identity, renewal,
authenticated ACK and relay services still need one production session owner
before a factory can be registered. No installed Packet Tunnel activation or
release acceptance follows from this slice.

The later lease watchdog source slice (`evidence-archive/testing/2026-10-13/B06-lease-watchdog-r1/receipt.md`)
checks the bridge even when packet callbacks are idle. It seals queued
packets on missing, expired or revoked permission and on clock failure;
construction errors seal an admitted bridge before returning. A successful
`try_join` now observes both packet worker and watchdog termination, and
rejects an excessive timeout before cancellation. Independent review found
no P1/P2 in this source-only scope; canonical macOS arm64 all-feature
library tests passed **30/30**, strict all-target Clippy and formatting passed.
The 10 ms poll is not a hard scheduling bound. `Drop` may detach an unfinished
watchdog, while a native write already in progress can delay stop. The future
composite owner must call and observe `try_join` on every terminal path.
Protected identity, authenticated ACK, relay service ownership, factory,
notarization and installed Packet Tunnel acceptance remain open.

For direct distribution, sign all executable code with the appropriate Developer ID identity, enable hardened runtime, include a secure timestamp and avoid `get-task-allow = true`. Notarize the exact finished artifact and retain its result; do not treat certificate/profile setup as notarization. [Apple notarization requirements](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution).

Install using normal macOS approval for system-extension activation and the VPN configuration. Signing does not bypass user consent, make the virtual interface invisible or guarantee capture of every system service.

The [current proof wrapper](../../../scripts/macos/run-networkextension-system-wide-proof.sh) deliberately reports `BLOCKED` because its Packet Tunnel runtime harness is not implemented. Its entitlement-key inspection is not full signature/profile validation. Acceptance still needs a real host/provider build, `packetFlow` forwarding through Aegis, relay loop avoidance, DNS/IPv6 policy, start/stop/restart/recovery and independent captures of the exact installed release. Full-wide, signed delivery and beta exit remain unaccepted until their separate criteria are demonstrated.

The [native Rust source package](../../../tools/macos/aegis-network-extension/README.md) has separate local source/build checks and an opt-in adapter to the shared packet engine. Its existence does not change the blocked runtime proof: singular relay/credential/renewal ownership and an admitted provider session remain prerequisites.

## Exact 79b5 diagnostic notarization status

The current-source signed preflight (private evidence path `evidence-archive/testing/2026-10-13/B06-79b5-current-source-sign-r1/receipt.md`) built arm64 host/provider Mach-O binaries from commit `79b5d1b8613ccb6b3140b9cd28f323811a3a562a`, embedded the existing renewed profiles and signed with the existing Developer ID Application identity. Hardened-runtime timestamps, strict deep signature verification and actual entitlement/profile claim checks passed. Gatekeeper still returned `Unnotarized Developer ID`. An authorized diagnostic ZIP was prepared, SHA-256 `207e37d2a495ed2801e4138fe99e0815fac9978210c0c9b4345d7e5697011b43`, but unauthenticated `notarytool submit` exited 64 before upload because no usable local credential was available. App Store Connect presented a personal Terms acceptance step; it was not accepted by automation. There is no Apple submission ID, Accepted verdict or staple. The current provider still lacks a registered production factory, so this signed candidate is not an installed Network Extension acceptance artifact.

## Exact 41b diagnostic signing, 13 October

The clean diagnostic ZIP from exact commit `41b200f18a7266d03b0fe6f6742ffac6c2372363` is `evidence-archive/testing/2026-10-13/B06-41b-diagnostic-r1/AEGIS-41b200f-diagnostic.zip`, SHA-256 `73291858fcc575d1e8986f72d7792d04b19cf058ee5cec0833fea5356cef804a`; this restricted archive is a byte-identical copy of the original temporary diagnostic ZIP, which remains in place. Its arm64 host and PacketTunnel binaries passed strict/deep Developer ID signature verification and entitlement/profile claim checks. Gatekeeper returned `Unnotarized Developer ID` (exit 3). A read-only audit found no usable `aegis-notary` route in checked Keychain, Xcode metadata or GitHub Actions configuration, and there was no upload, submission ID, Apple verdict or staple. The production provider factory remains unregistered and no installed Network Extension acceptance was run. Frozen private receipt: `evidence-archive/testing/2026-10-13/B06-41b-diagnostic-r1/receipt.md`, SHA-256 `2726a2a5f464769132de4abf3208692488765f71d050d0d2c90d26ca07e524e9`. This is signed diagnostic evidence only; B-06 remains **NO-GO**.

## Notary profile attempt 01, 13 October

The account holder tried to store `aegis-notary` for Team `ABCDE12345`; `notarytool` returned HTTP **401 Invalid credentials** before saving a usable profile. Read-only Apple Account/Developer views showed the new app-specific password label `Aegis` and the intended account/team context, which does not prove credential validity. The local Mac login name does not identify the Apple Account. Sanitized private receipt: `evidence-archive/testing/2026-10-13/B06-notary-auth-r1/receipt.md`, SHA-256 `faffb109c750dd4b14eef3297826c5ce9820185c48fedd4e39ce19cae4103d49`. No diagnostic ZIP upload, submission ID, service verdict or staple occurred. Retry with a fresh app-specific password; first validate `xcrun notarytool history --keychain-profile aegis-notary` without exposing the password, then submit the exact signed ZIP only after authentication succeeds. Notarization, registered factory and installed NE acceptance remain open.

## Exact 41b diagnostic Apple notarization, 13 October

Apple **Accepted** the exact signed diagnostic ZIP SHA-256 `73291858fcc575d1e8986f72d7792d04b19cf058ee5cec0833fea5356cef804a` as submission `8e1d9ec7-1429-4cc6-86e8-2e6188ba794e`; the private Apple service log `evidence-archive/testing/2026-10-13/B06-41b-notarization-r1/apple-notary-log.json` has SHA-256 `29c5b50275941187ce65c3a9b5babe0035861080e1a204ab43be85382f30affa`. Frozen private notarization receipt: `evidence-archive/testing/2026-10-13/B06-41b-notarization-r1/receipt.md`, SHA-256 `e7c3a313ffcde6cc7c68444e5ed5445a5c0e6984093ceaa3a6cdaf18ff2d3f6f`. The separate stapled diagnostic archive is `evidence-archive/testing/2026-10-13/B06-41b-notarization-r1/AEGIS-41b200f-diagnostic-stapled.zip`, SHA-256 `f025b305f66aa4004f88a9789119ebdb10adfaa37f6fd3aa1c1420381ae96c04`. The app at `/private/tmp/aegis-b06-41b200f-diagnostic-r1/bundle/AEGIS.app` was stapled, `stapler validate` passed, Gatekeeper accepted `Notarized Developer ID`, and `codesign --verify --deep --strict` passed outside the sandbox. The sandbox-default `codesign` check falsely reported an invalid signature; that failed observation is retained and did not override the trust-aware verification. The earlier HTTP 401/no-profile and unnotarized assessments remain historical attempts. This notarizes a diagnostic artifact only: the production PacketTunnel factory remains unregistered and no installed NE, relay or full-wide acceptance has passed. B-06 remains **NO-GO**.

## Production owner continuation, 15 October

The reviewed protected-observation owner patch is in the successor working tree, with the same protected Store callback checked before readiness and on monitoring or ACK replacement. Isolated source tests passed 3/3, binary renewal tests 5/5, and strict client/Network Extension Clippy passed; combined client strict Clippy and targeted tests later passed in a clean Cargo target. Exact successor CI remains pending. Its private receipt (`evidence-archive/testing/2026-10-15/successor-preparation-r1/b06-owner-receipt.md`) has SHA-256 `7006bfad7f9b780b66967665a01ea564947972103e9f2b58ef57c5914f1917a2`. The callback, ACK and deadline are still caller-provided data, not an authenticated capture permit.

An exact-source factory audit found `FACTORY` unset: `startTunnel` refuses before applying network settings. The protected Store/profile/issuance path, authenticated relay ACK transport and traffic services remain in the binary client rather than the Network Extension library. Sharing one opaque owner across those boundaries, converting its authenticated deadline to the native bridge clock, and retaining renewal/revocation/termination handles are required before factory registration. The current system-wide proof wrapper still reports `BLOCKED`. The accepted 41b diagnostic notarization is not a production PacketTunnel package or installed acceptance; B-06 remains **NO-GO**.

## Shared protected-input source slice, 15 October

The independently reviewed successor patch moves the existing private-file reader and four-member public-profile digest into the shared client library, with binary Store/bundle users calling the same implementations. Isolated checks passed new library 3/3, binary bundle 16/16, Store 32 passed with one pre-existing ignored, strict client Clippy and formatting. An initial proposal failed Clippy because moved imports were unused on Linux; the corrected attempt 02 is recorded in private receipt (`evidence-archive/testing/2026-10-15/successor-preparation-r1/b06-shared-input-receipt.md`), SHA-256 `e04b5dfaefdae89bf2a887f5302296972b3668325b8cb17eb69cc4ffc7ee2242`.

The combined canonical source test first failed before product logic because the large shared Cargo target mixed Homebrew and rustup Rust 1.97.1 compiler artifacts. A fresh isolated rustup target then passed identity/profile/observation library **2/2, 1/1, 3/3**, bundle **41/41**, Store **8/8**, online Store **24 passed and one existing ignored**, renewal boundary **5/5**, and strict client all-target Clippy with `rustls 0.23.46`. This library move retains input validation behavior but has no protected online Store authorization, authenticated relay ACK, composite session owner or registered factory. The previously notarized 41b diagnostic app remains a separate artifact; installed PacketTunnel acceptance is **NO-GO**.

## App Group lock custody, 15 October

The reviewed attempt-02 patch SHA-256 `14492b174b9cc4b4f295c5a76522e5016824d8341754b2d824db1efe3491ba75` adds `identity/.lock` to the held private App Group inputs. A focused fixture accepts the unchanged inode and refuses same-content inode replacement and a symlink. Isolated all-feature library **32/32**, focused lock **1/1**, strict all-target Clippy and formatting passed. After adoption, canonical all-feature Network Extension library **32/32** and strict all-target Clippy passed. Attempt 01 had no focused lock test and remains a separate preparation receipt. The saved `aegis-notary` profile returned the prior Accepted 41b diagnostic submission in a trust-aware read-only history check. A current-source signed/notarized bundle, registered factory and installed PacketTunnel are still absent; B-06 remains **NO-GO**.

## Exact eae701d diagnostic build checkpoint, 15 October

The Linux/macOS source batch is committed as `eae701d1b7d8a437b23a645a665a8c577468bc25`; the B-06 protected observation/input and App Group lock custody slices are source changes in that commit. A reviewed diagnostic runner SHA-256 `ef0f620c2a76babeae91bdc4f4e2f97983debf24f03369adfe3a259da80022c2` first passed preflight but its sandbox-default build misread the Keychain signing identity and failed before product compilation; `/private/tmp/aegis-b06-eae701d1-diagnostic-r1/failed-build.json` preserves that attempt. A fresh trust-aware preflight and build from clean archived exact commit succeeded in `/private/tmp/aegis-b06-eae701d1-diagnostic-r2`, producing arm64 host and provider binaries. Developer ID signing of both exact binaries, profile/entitlement checks and strict signature verification then passed. Apple **Accepted** the signed ZIP SHA-256 `de6ef21e36d3c2d5cfb71973fda772ab990bafd4a99969a85acea5f4e779e68d` as submission `6d5133f4-dddb-4cc2-83bd-4ae3d0778e26`. Staple validation and Gatekeeper `Notarized Developer ID` acceptance passed; the stapled diagnostic ZIP SHA-256 is `be2d0acd6ae7af3ded2a4ad2145beb6653cfbb6e7a253297ddd202eccdbef568`. Private receipt (`evidence-archive/testing/2026-10-15/B06-eae701d-notarization-r1/receipt.md`) SHA-256 `bffe8b44df11574f67e77c6e1bb5b287f113a9c9adfe5727181d4187884e6de9` binds each stage. The accepted/stapled `41b` diagnostic is separate. The production `FACTORY` remains unset; no installed PacketTunnel or authenticated full-wide flow was accepted. B-06 is **NO-GO**.

## Shared online expectation and ACK observation, 15 October

The independently reviewed attempt-04 B-06 source slice now shares online expectation and ACK observation helpers with the client library and is applied locally after exact `eae701d`, but is not in that notarized commit. Canonical focused tests passed **4/4 plus 1/1** and strict all-target client Clippy passed; the isolated full suite passed **114/114** and renewal **6/6**. The slice does not overlap AUTO R10 pins, register the production PacketTunnel factory, construct the authenticated extension relay session or prove an installed NE. The exact `eae701d` Apple Accepted/stapled diagnostic still describes its own earlier source bytes; B-06 remains **NO-GO**.

## Rejected shared Store owner attempt 01, 15 October

The isolated proposed shared Store owner passed one synthetic owner test and strict client Clippy but failed **6/8 actual binary Store tests** because its directory generation check included APFS directory `nlink`, which changes during legitimate persistence. The failed receipt (`evidence-archive/testing/2026-10-15/B06-store-owner-failed-r1/receipt-attempt-01.md`) SHA-256 `a7189c41190143ecbc96830e896274ee19b008ce226f1e60933e5e2bb6d67609` preserves the exact source and rerun. This attempt was **not adopted** and does not extend the exact `eae701d` notarized diagnostic, register a factory or prove installed traffic. B-06 remains **NO-GO**.

## Shared Store owner attempt 02, 15 October

Reviewed patch SHA-256 `3ef01e66bd42d5a4634e56b65e14472abbe26c243d0a2dc1ba82564b104cec63` is applied locally after rejected attempt 01. It uses stable directory device/inode/owner/mode for shared Store custody while preserving strict lock-file link-count and replacement checks. The private receipt attempt-02 receipt (`evidence-archive/testing/2026-10-15/B06-store-owner-r2/receipt-attempt-02.md`) SHA-256 `4070b8c1c10c8ddf6162a532ffd1c6f626edeab786210a0f096a3dc52ead1374` binds isolated macOS Store **8/8**, client library **115/115**, Network Extension client-engine **24/24**, strict client Clippy and formatting PASS. Full client binary test was **1010 PASS, 1 FAIL, 22 ignored**; `persistent_full_wide_udp_flow_falls_back_to_grpc_datagram` missed an expected event (failed log SHA-256 `bcbde8310f4b37f96e15c5a44c5cfd3f73beefd62bb15fc8ba9f91ef1f4f996c`). A separate selected rerun passed **1/1**, but the full binary suite remains failed. This patch changes no AUTO R10 pins. Protected Store ownership alone does not move the binary-private authenticated relay, ACK or supervisor into the extension, register the production factory or prove installed traffic. B-06 remains **NO-GO**.

## Exact eb9e8ab diagnostic notarization, 15 October

The receipt (`evidence-archive/testing/2026-10-15/B06-eb9e8ab-notarization-r1/receipt.md`) SHA-256 `3058cd01bdd9a5f7c27ebf2546bd55a9e1aceb43bb7448dadb7da8217baa2a80` binds exact commit `eb9e8ab0a1d3b81d5d5b1cf169441cd568144e6d`, clean archived source and arm64 host/provider binaries. Attempt 01 stopped at a sandboxed Keychain preflight that returned zero identities; attempt 02 used trust-aware execution, Developer ID signed the host and provider with exact profiles and entitlements, and passed strict signatures. Signed diagnostic ZIP SHA-256 `c522b0d166280a1e7e441e0177c5398c1cb4a865c693f1398d76bdeb01699425` was submitted as `cf838021-2324-48c8-8d53-4d837d3431cf` and Apple reported **Accepted** with no issues. Stapling and Gatekeeper `Notarized Developer ID` passed; stapled ZIP SHA-256 `037eeb6dd4b62e087a9cf5a8df2ba91ebac1316a4e85d5651ff611cd462ff43d`. This is a diagnostic bundle; the production `FACTORY` is still unset and no installed Network Extension activation or authenticated traffic was accepted. B-06 remains **NO-GO**.

## Exact eb9e8ab manual Mach timing refusal, 15 October

Manual [job 116379869420](https://github.com/example-org/aegis/actions/runs/38722388844/job/116379869420) ended **FAILURE** in `Exact measure operator with Mach diagnostic dependency`. The raw hosted log (`evidence-archive/testing/2026-10-15/CI-eb9e8ab-exact-r1/darwin-mach-116379869420.log`) SHA-256 `11d22cfa38f2cd0d198e974941c91680b23b467e84b0faf395b5414c745845db` and retained diagnostic `measure.out` identify `service_completed_after_original_cutoff` at event 164: completion lateness 18,441,575 ns against the original 10,000,000 ns allowance, then receiver EOF. Cause analysis is open; the 10 ms gate has not been relaxed. The Apple Accepted/stapled diagnostic signature above is a distinct result and does not establish Mach timing, registered factory or installed authenticated traffic. B-06 **NO-GO**.

## Exact eb9e8ab cross-platform Clippy source correction, 15 October

Both exact `eb9e8ab` general and manual Rust jobs failed strict Clippy on a Linux binary `OnlineExpectation` re-export that is used by macOS production and by cross-platform tests. The independently reviewed narrow patch (`evidence-archive/testing/2026-10-15/CI-eb9e8ab-clippy-r1/proposal.patch`) SHA-256 `3e449d792ce3812a698495dcadbfafbbc96032328ddf2fb76e5941002f5c10ec` guards only that re-export with `cfg(any(test, target_os = "macos"))`; the online module and functions remain compiled on all platforms. Review (`evidence-archive/testing/2026-10-15/CI-eb9e8ab-clippy-r1/independent-review.md`) SHA-256 `e3a0ac3bcae082c16bd7e1527c6627ee450915237a0bf86f88fec53858c7ecf2` found no P1/P2 and no AUTO pin overlap. The patch is applied locally; formatting and static checks passed, but full strict Clippy and successor CI are pending. This source result is separate from diagnostic notarization and installed NE acceptance. B-06 **NO-GO**.

## Held-Store online expectation R3, 15 October

The R3 source receipt (`evidence-archive/testing/2026-10-15/B06-protected-online-store-r3/receipt.md`) SHA-256 `bc62a1a5c81dcbbe9671ed721a374fba24963146448f6bc55ab3101823c31292` and independent review (`evidence-archive/testing/2026-10-15/B06-protected-online-store-r3/independent-review.md`) SHA-256 `8ca0e22995e8eabdbf2eda2098aa93ba276b207751d3c4b5b43d81cc2b1c1059` bind locally applied patch SHA-256 `436749947109751f1112aaee32592609cc9ab6da59a74a3271c35f2e1ebb4c8c`. It shares the held Store owner's `.lock` for pending/response/migration checks, retains the 256 KiB online journal bound and keeps present invitation bytes in `Zeroizing<Vec<u8>>`; any present or unreadable state refuses. R2 was rejected because its JSON value copied invitation content outside zeroizing custody. R3 isolated real Store **11/11**, bundle-ready **6/6**, strict offline client lib/bin Clippy and rustfmt passed; canonical formatting and R10 static custody passed after application. R2 real issuance-removal and ACK checks were not rerun on R3. The production factory remains unset and no signed installed NE traffic ran. B-06 **NO-GO**.

## Local identity prerequisite R4, 15 October

Independently reviewed patch (`evidence-archive/testing/2026-10-15/B06-factory-prereq-r4/local-identity-r4.patch`) SHA-256 `ba5e1911dcf8d431cb0370236658c10f08d10004f390140924768b569459fbf1` is applied locally; the evidence addendum (`evidence-archive/testing/2026-10-15/B06-factory-prereq-r4/evidence-addendum.md`) has SHA-256 `c1983b47e79b792a2d0b6018d04558d9685c7088f2fa752de6620169e4dafad6`. `capture()` retains App Group generation and one protected Store `.lock` owner; `revalidate()` checks generation, all four public-profile digest members, pinned certificate and held Store issuance/completed-receipt expectations before a local identity tuple can be reused. Isolated NE library **33/33**, strict Clippy and formatting passed; R10 static validator passed 29 modules, 36 pins and 39 selectors with dispatch closed. The source does not bind `runtime.json`, online profile policy or authenticated relay/ACK and renewal. It cannot defeat an unobserved same-UID transient public-file swap by atomic snapshot, and an offline identity floor is not traffic permission. `FACTORY` remains unset; no installed provider or packet flow was accepted. B-06 **NO-GO**.

## Exact eb9e8ab Mach diagnostic attempt 2, 15 October

The attempt-2 receipt (`evidence-archive/testing/2026-10-15/CI-eb9e8ab-mach-attempt2-r1/receipt.md`) SHA-256 `f4db7dcc44052936f02cba6152a17b5a76216bedf757bc21237ef1b4b6201581` records one targeted same-source [job 116391455956](https://github.com/example-org/aegis/actions/runs/38722388844/job/116391455956) **SUCCESS**. The actual paired CLI timing positive delivered 1,497 accepted records; maximum parent send bracket 0.292 ms, maximum tick lateness 5.316 ms, and Mach set/get/readback matched. The 10 ms service cutoff was unchanged. Attempt-1 job 116379869420 remains **FAILURE** at its 18.44 ms late event; this retry does not establish deterministic scheduling. Overall manual attempt 2 remained **FAILURE** from Rust/security, and diagnostic notarization remains distinct from installed provider admission. B-06 **NO-GO**.

## Exact 0c625e3 diagnostic notarization, 15 October

The receipt (`evidence-archive/testing/2026-10-15/B06-0c625e3-notarization-r1/receipt.md`) SHA-256 `55b08078969f9c91b76d4bb3da7f0c09dd22ca967cbbc78772b2db72df5ba3ae` binds a clean archived replay of commit `0c625e334dfff2162ce5de5407c6b0eb9d2a9db9` and one successful preflight→build→sign→submit→staple sequence. Arm64 host and PacketTunnel provider were signed with exact Developer ID profiles/entitlements; strict signatures passed. Signed diagnostic ZIP SHA-256 `43ea1b6878639d37f6bca7cabc7ccc2ce0dd83a115c7f22fff96d52d581863d9` was submitted as `fb3f96ac-b882-40b3-a520-92a91998ad4f`; Apple info and log returned **Accepted** with no issues. Staple validation, post-staple signatures and Gatekeeper `Notarized Developer ID` passed; stapled ZIP SHA-256 `22cb965e21c29abf8d37fe4b5d6a871a1b84d07c1148fd0460e88633d17a2279`. The accepted `eae701d` and `eb9e8ab` bundles are separate diagnostic source identities. Production `FACTORY` is unregistered; no installed NE, user consent or authenticated traffic ran. B-06 **NO-GO**.

## Exact 0c625e3 hosted Mach scoped CI outcome, 15 October

Manual [run 38726844305](https://github.com/example-org/aegis/actions/runs/38726844305) Mach job `116394712729` reached terminal **SUCCESS**, reporting 1,490/1,490 accepted/delivered under the existing timing gate. The full manual workflow ended **FAILURE** at Rust release contracts; general run `38726784367` also ended **FAILURE** at Rust release contracts and required Windows tests. This scoped Mach job does not establish overall CI, registered factory or installed PacketTunnel traffic. The exact `0c625e3` diagnostic notarization above is a separate result. B-06 **NO-GO**.

## Profile/runtime and relay-policy source slices R5–R9, 15 October

The reviewed R5–R8 exact-source receipt (`evidence-archive/testing/2026-10-15/B06-profile-extract-r8-0c625e-r1/receipt.md`), SHA-256 `6751bebeb6beba106f8544437ced7afac166cebe2e12274b0ce1aa58b1273b35`, binds stacked patch SHA-256 `f0aa3947c160c214c6ee026ce4d47078b92d97ba84a2c7143e89a7b5348c77d6`. It moves shared profile validation into the library and adds atomic App Group `runtime.json` publication with held Store/generation and explicit repair. The exact `0c625e3` isolated copy passed 41/41 bundle and 40/40 NE library tests, strict macOS client/NE Clippy and format, and Windows ARM64 strict cross-Clippy. The R9 relay-policy receipt (`evidence-archive/testing/2026-10-15/B06-relay-policy-r9-0c625e-r1/receipt.md`), SHA-256 `dde10511da2723ef6cbe5aa0e6f238cebbadc9ca450f65839df4776d124a1afe`, records shared endpoint-pool/MASQUE/TLS authority/IPv6 formatting extraction, 4/4 new library and 52/52 serial loopback relay tests; failed early build, parallel race and sandbox bind attempts remain preserved. Independent reviews found no P1/P2. Both slices are **included in this source batch only**; exact successor CI is pending. Authenticated H2/PolicyAck, TCP/UDP RelayServices, renewal owner, production `FACTORY`, installed NE and packet witness remain absent. The earlier exact `0c625e3` notarized ZIP is a diagnostic of that committed source, not the new source bytes in this batch. B-06 **NO-GO**.

## B-06 R10 PolicyAck owner feasibility, 15 October

The R10 feasibility receipt (`evidence-archive/testing/2026-10-15/B06-policy-ack-owner-feasibility-r10/receipt.md`), SHA-256 `deed5e6c85cf310fbb61ecff006fa7b9ed7d4b5eed5367f5f46ec872824fea7c`, retains a zero-selector first attempt and a real binary loopback HTTPS bridge/TCP/UDP/PolicyAck/revocation check **1/1 PASS**. The check found no safe H2-only extraction: roots, ECH and credential custody, the H2 driver, inner TLS, ACK, held Store and renewal require one private session owner. R10 changed no production source or provider factory and ran no installed Network Extension or packet witness. B-06 remains **NO-GO**.

## Exact `dcb3923` diagnostic notarization, 15 October

The receipt (`evidence-archive/testing/2026-10-15/B06-dcb3923-notarization-r1/receipt.md`), SHA-256 `1c7d321a206c95a7d410388494b63d4c603dc8975ff37d91ca9177f21df16b33`, binds clean archived source `dcb3923e3905a5b2607d3e09d013687811659757` (tar SHA-256 `36fe021ecb75c9a89606e0deeb932ceb76332246117f13a86b7d7d75a3a41ab0`) and one successful preflight, arm64 host/provider build, Developer ID sign, submit and staple sequence. Exact host/provider profiles and entitlement/signature checks passed. Signed diagnostic ZIP SHA-256 `456994792b9ad3659f8244992664d9049c54720266ccde22d577b9dd1c371a29` went to Apple as `05d45d2b-9c53-43a8-8a89-3738ca8acb63` and returned **Accepted** with no issues; stapled ZIP SHA-256 `4d9fd2b6a143c63ffaab634096706ee9f4075fad8169e3ec9bbbc64250f93898` passed stapler validation, post-staple strict signatures and Gatekeeper `Notarized Developer ID`. Earlier `0c625e3`, `eb9e8ab` and `eae701d` diagnostics remain separate source identities. Production `FACTORY` is unregistered; no installed NE, consent, authenticated relay or packet capture ran. Exact GitHub CI is separate and has no overall PASS from this receipt. B-06 **NO-GO**.

## Isolated Store/H2 owner R12–R14 and required R15 architecture, 15 October

The archive (`evidence-archive/testing/2026-10-15/B06-owner-r12-r14-review-r1/archive-receipt.md`), SHA-256 `8cba05df89aa939510999aab73d4f1223b4eef5fda215def1183612ab289d572`, retains source proposals and independent negative reviews. R12's binary-private held-Store/TLS/H2/PolicyAck loopback passed locally but did not own App Group inputs, renewal or packet lease inside Network Extension. R13 failed review on unbound independent relay settings and Store release before H2 terminal on a post-ACK error. R14 fixes part of the explicit error path, yet still omits shaping/Geneva/bandit/timeout fields from policy verification; it reloads credentials and public files through mutable paths across an await and leaves implicit cleanup dependent on a cancellable Tokio task. R14 was not compiled or tested. The R15 design (`evidence-archive/testing/2026-10-15/B06-owner-r12-r14-review-r1/r15-architecture-plan.md`) calls for one descriptor-held immutable snapshot and complete policy with a retained terminal supervisor before factory registration. These are isolated diagnostics and design only; no production provider factory, installed NE or beta acceptance follows. B-06 **NO-GO**.

## R15 held-public descriptor prerequisite, 15 October

The canonical addendum (`evidence-archive/testing/2026-10-15/B06-owner-r15-held-public-r1/canonical-addendum.md`), SHA-256 `a846465a6efb54f8a24bb3d1f935207d078e3a9ce6a6693856af62322f4abc42`, records reviewed patch SHA-256 `795dd3ac8f1dc1ecee985e1867c4530fc1a3bbb99f25698f6ef31a48788e63d1` applied to the current source. It digests the four public members through retained App Group descriptors, checks generation before and after, and compares their digest with the portable-path digest at capture and revalidation. A native mutation/replacement test is included; the combined working tree passed Apple-feature Network Extension library **41/41** and strict Clippy. It does not capture the private HTTPS bridge sidecar or credentials, bind complete relay policy, or own ACK/H2/renewal/packet termination. No installed signed NE or authenticated traffic ran; factory remains absent and B-06 **NO-GO**. Fresh notarization must bind the eventual committed SHA, not the earlier accepted `dcb3923` diagnostic.

## R19 private bridge and policy prerequisite, 15 October

The canonical R19 addendum (`evidence-archive/testing/2026-10-15/B06-owner-r19-private-policy-r1/canonical-addendum.md`), SHA-256 `35fc1a03e22bba7e8257ade514682511cbbb581a70a42260c287295b7f822f58`, binds the independently reviewed source patch applied after R15. Optional HTTPS bridge sidecar and direct-child credential are held by descriptors; bounded secret reads are zeroizing before the first byte, with full capacity reserved so no secret-bearing allocation is abandoned on growth. Protected leaf names are checked without ASCII case sensitivity. Relay settings are derived from the captured four public files and bridge data, with positive nondefault shaping/bandit tests. The combined canonical tree passed **45/45** Apple-feature NE library tests and strict Clippy. R16–R18 were rejected at independent review for distinct secret-copy or name-alias P2 gaps; their patches and raw logs remain under `evidence-archive/testing/2026-10-15/B06-owner-r16-r17-review-r1/` and `B06-owner-r18-private-policy-r1/`. Existing out-of-directory bridge credentials require a host-side migration before this stricter capture can be admitted; the README documents the plan but no migration ran. Prepared TLS/H2 objects, terminal Store/ACK/renewal/packet ownership, factory registration, installed NE and authenticated traffic remain absent. Exact successor notarization must use the eventual committed SHA. B-06 **NO-GO**.

## R20 prepared credential source prerequisite, 15 October

The canonical addendum (`evidence-archive/testing/2026-10-15/B06-R20-canonical-adoption-r1/canonical-addendum.md`) binds patch SHA-256 `ffa8898c7cb2c2045e2db811a936f9518fa5a0c934b11793147a452268d3ae0a`, its retained failed attempts and independent review (`evidence-archive/testing/2026-10-15/B06-R20-independent-review-r1/receipt.md`), SHA-256 `60722ed5b1a3b47709864f7ecef5d7881b35dd1b31f0f021c13ec852c5649708`. The reviewed source captures CA, device certificate/key and optional bridge credential through held descriptors, enforces 1 MiB byte-input bounds and prepares existing HTTPS/inner-TLS clients from held bytes while retaining the local identity owner. Isolated NE **47/47**, core **3/3** including real inner TLS after path mutation, strict Clippy, canonical format and R10 static checks passed. The factory is still unregistered; outer TLS/ECH/H2, authenticated ACK, terminal owner, installed NE and packet witness are absent. This source enters the successor candidate and has not been notarized as a successor to `9b400512`; B-06 **NO-GO**.

## Exact `9b40051` diagnostic notarization, 15 October

The receipt (`evidence-archive/testing/2026-10-15/B06-9b40051-notarization-r1/receipt.md`), SHA-256 `1b0d5c5c97fc262eb57219c473a0839367d4ee178752f0f32ffa48c14c6691bb`, binds clean `git archive` source SHA-256 `690747b3ffebc9ef98dd6c6e41fc7e1ff9133193165f7086cffd59a174445a31` to pushed commit `9b4005121e2a4fb2e1b8aac46a9897ecf525700e`. Host/provider arm64 builds, pinned Developer ID profiles, entitlements and strict signatures passed. Apple submission `268aea32-8c38-4d3b-bb91-cb07beef34fc` accepted the signed ZIP SHA-256 `2294884cae889af33f0010d0c0952e6ae30b28172d24cd5cb35762cdb5659eda` with no issues. The stapled ZIP SHA-256 `58aeb54a67ff31a9e6b57d0e0bc1f8dead9f98a183e5a007b12d65e0427f29b4` passed stapler and Gatekeeper `Notarized Developer ID`. The independent review (`evidence-archive/testing/2026-10-15/B06-9b40051-notarization-r1/independent-review-r1.md`), SHA-256 `8eb56b408793078d76016b7b9a53b64231f87043d4cec05567e39b961e314705`, confirmed both ZIPs and fresh extraction; it retains sandboxed trust failures, including Apple Calculator, and a separate unsandboxed all-pass retry. The artifact remains diagnostic: `installed=false`, provider `FACTORY` unregistered, no Network Extension consent, authenticated relay or packet capture. CI and B-06 installed acceptance remain separate; B-06 **NO-GO**.

## Exact `fcfec6e` diagnostic notarization, 15 October

The receipt (`evidence-archive/testing/2026-10-15/B06-fcfec6e-notarization-r1/receipt.md`), SHA-256 `f06defc74632fb1213456972c57efa8ad2df1659eb3319265604d0ec84392a27`, binds the clean exact `fcfec6e8642cbf24e3f316d519ea50a0ef144f5d` archive, signed diagnostic host/provider and Apple submission `164bc165-0e9d-4341-9953-0ebe0b62f7f1` **Accepted**. The signed ZIP SHA-256 `1aa237d6aa7e1edc5f997918cdb7ccd96aafd698b2e3b74b45547afa6aa77c5f` and stapled ZIP SHA-256 `7e573c5478f430a683a28c44d82f6046db7967a692f504907f821f2aae4b227b` passed independent fresh-extraction codesign, stapler and Gatekeeper checks. An initial sandbox-only submitted-ZIP codesign false failure and its unsandboxed successful retry are retained. This is a diagnostic package only: no installed Network Extension, consent, authenticated H2/inner TLS provider or packet witness; B-06 **NO-GO**. A later test-only source change requires its own exact source identity for any final release.

## Isolated R21/R22 continuation, 15 October

The R21 record (`evidence-archive/testing/2026-10-15/B06-R21-prepared-outer-TLS-9b-source-only-r1/STATUS.md`) retains a reviewed held-byte outer TLS/ECH connector and immutable paths; isolated loopback 2/2, existing TLS 10/10, NE Apple-feature 47/47, strict Clippy and format passed. The R22 record (`evidence-archive/testing/2026-10-15/B06-R22-terminal-join-9b-source-only-r1/STATUS.md`) retains a reviewed source-only H2 child-join reaper with three new loopback controls, existing H2/TLS positive and NE 48/48. Both patches were built on exact `9b400512` plus R20, are **not adopted**, and do not register a production factory. R21's ECH/ALPN guard is test-only until a live stream invokes it. R22's caller timeout does not bound an uncooperative child; Tokio runtime teardown ordering and actual Store-owner handoff remain unproved. No installed PacketTunnel, active relay or beta acceptance follows.

The R23 expected-failure record (`evidence-archive/testing/2026-10-15/B06-R23-runtime-teardown-blocker-r1/STATUS.md`) independently reproduced a narrower counterexample twice on Tokio 1.53.2: `shutdown_background()` released R22's synthetic owner before the child task terminated. The regression intentionally exited 101 and is preserved as a failure, not converted into a positive. It does not establish the behavior of every `Runtime::drop` path or a real H2/Store session. A future composite owner must retain the prepared Store, child/reaper and live runtime through cancellation and terminal join; timeout must retain that ownership. R22/R23 remain outside production, B-06 **NO-GO**.

The R24 dependency map (`evidence-archive/testing/2026-10-15/B06-R24-composite-owner-dependency-map-r1/dependency-map.md`) checked the actual source seams rather than introducing a synthetic wrapper. The NE `PreparedLocalSession` is not returned by `FactoryResult`, the H2 driver is binary-private and still path-backed, and `run_ready_with_services` creates and drops its Tokio runtime internally before returning to the NE packet owner. A composite owner needs those production APIs to change before it can enforce R23's terminal ordering. R24 made no product patch or installed claim; B-06 **NO-GO**.

The isolated R25 source proposal (`evidence-archive/testing/2026-10-15/B06-R25-runtime-owner-prerequisite-9b-source-only-r1/STATUS.md`) extracted an injected-runtime packet-engine seam and passed patch reapply, format and static R10 checks only; it was not built or run. Independent review (`evidence-archive/testing/2026-10-15/B06-R25-independent-review-r1/review.md`), SHA-256 `93d57ed10122e0dedc787a10062c94535e6de4ed4471519691775191b19bad9e`, found two P1 lifetime gaps: the NE worker can drop runtime before terminal relay work, and detached TCP/UDP tasks have no complete join ledger; the UDP handle is aborted without await. Runtime injection alone cannot prove H2/Store/packet terminal ordering. R25 is **NOT ADOPTED**; factory, installed NE and B-06 acceptance remain closed.

The dependent R26/R27 isolated continuation (`evidence-archive/testing/2026-10-15/B06-R27-inline-DNS-relay-9b-source-only-r1/STATUS.md`) added a packet task ledger, then removed a nested TCP DNS child task that an independent R26 review found could escape cancellation. R27 patch SHA-256 `33b93ab3bd90f3735eb7f75fb30c59ba1d5d768469c10c2d16ed8dc44faeec01` passed two in-memory duplex DNS tests, ledger 3/3, NE 1/1, strict client/NE Clippy and static R10 custody in isolated source. Its first socket test was denied by sandbox `EPERM` before behavior could run and remains failed evidence. Independent R27 review (`evidence-archive/testing/2026-10-15/B06-R27-inline-DNS-relay-9b-source-only-r1/independent-review.md`), SHA-256 `05dcbebe970ed248cdd5d661e2f2f80551e3eddf98f4bf9f04b710022a9094a9`, found no new P1/P2 in that narrow change but no real non-A DNS/authenticated relay or outer-cancel fixture. The wider relay descendants, held Store/H2/credential composite, provider factory and installed traffic are still missing. R26/R27 are **NOT ADOPTED**; B-06 **NO-GO**.

The exact-`7bd3df3` notarization receipt (`evidence-archive/testing/2026-10-15/B06-7bd3df3-notarization-r1/receipt.md`), SHA-256 `db6326b8ffa89cb301242e7bf93c43a8f50501b7dfff8bb4b77dc9d69e00b006`, binds Apple submission `adfac1f7-5f85-4f92-b1b4-207519dc9445` **Accepted**, signed ZIP SHA-256 `a2d89708dfe4e761e5daabb2c87acce4d140fa58c57a29913f3ec1ada25b9a9f` and stapled ZIP SHA-256 `956e61be7f3fc8692838fd9a808c9c0db39aff9cdd34244b382fc2090398e351`. Fresh extraction passed both ZIP CRCs, strict host/provider codesign, staple and Gatekeeper `Notarized Developer ID`; temporary build output was removed after receipt and retained ZIP verification. This is a diagnostic package only, `installed=false`: no registered factory, NE consent, authenticated relay or packet witness. B-06 **NO-GO**.

The R28 source map and independent review (`evidence-archive/testing/2026-10-15/B06-R28-composite-owner-feasibility-r1/independent-review-20261015T1629Z.md`), review SHA-256 `dda3c41edf58fee29f7b70ff2181c2ad097426a805e2afc1730bb7721d64b36e`, confirmed that H2/Driver and path-backed bridge credentials remain binary-private, NE prepared crypto has no live H2/ACK, factory returns only `PacketEngineOwner`, and the packet worker drops its runtime before provider stop can join a composite. The isolated R29 single-claim constructor (`evidence-archive/testing/2026-10-15/B06-R29-single-claim-constructor-9b-source-only-r1/STATUS.md`) consumes an existing protected App Group claim and passed 2/2 existing identity tests, strict NE Clippy and static R10. Independent R29 review (`evidence-archive/testing/2026-10-15/B06-R29-single-claim-constructor-9b-source-only-r1/independent-review.md`), SHA-256 `595de73968c7d5c3b4a9356610ec7892d403f10c031a182685495c6d16cbe3fb`, found no new narrow P1/P2 but no real provider transfer or direct signed-claim test. The R30 test blocker (`evidence-archive/testing/2026-10-15/B06-R30-signed-claim-test-blocker-r1/STATUS.md`) records that ordinary cargo tests cannot create the exact signed, entitled provider process required for a real claim, while the signed provider has no call path to the new constructor. None of R28–R30 changed canonical source or an installed provider; retaining Store alongside a packet owner without terminal join would be unsafe. B-06 **NO-GO**.

The R31 exact-source factory closure map (`evidence-archive/testing/2026-10-15/B06-R31-factory-closure-map-r1/STATUS.md`), SHA-256 `9ce14e79a4815847e34d8bc3258fb4f13a0128dc0c584f683f551b989633fa47`, confirms the diagnostic notarized 7bd provider cannot invoke isolated R29, and the current factory cannot retain Store, authenticated H2/PolicyAck, packet descendants and the Tokio runtime through one observed terminal join. The safe implementation order is one signed claim transferred by value, a held-byte library dialer with live ACK, one composite lifetime owner, then factory registration and a newly signed installed test. No code, registration or installed evidence changed; B-06 **NO-GO**.

The R31 isolated one-claim builder (`evidence-archive/testing/2026-10-15/B06-R31-one-claim-builder-r1/STATUS.md`), SHA-256 `59a206d3e645442a280ac3f557c706e4186dd6d1451dc7fd4cf2fe33cf39d649`, combines reviewed R29 by-value claim capture with protected Store and held-byte crypto preparation in one scratch patch. Format, strict Apple-feature Clippy and one existing local-identity test passed; that test did **not** execute the new builder or a signed provider claim. Independent review (`evidence-archive/testing/2026-10-15/B06-R31-one-claim-builder-r1/independent-review.md`), SHA-256 `d646ec61fffa7095fea3e9b5151965731a717f023c08cd5cc747be1d2c1af9ab`, found no P1/P2 within the inert source slice. The current `FACTORY` still takes a mutable borrowed claim and returns only `PacketEngineOwner`; registering this builder without H2/ACK/runtime/packet terminal ownership could drop Store prematurely. R31 is **NOT ADOPTED**; no canonical app, Apple notarization, installation or packet result changed. B-06 **NO-GO**.

The R32 isolated held-H2 request proposal (`evidence-archive/testing/2026-10-15/B06-R32-held-h2-request-r1/STATUS.md`), SHA-256 `851c67e162b49e8010893b38e08be94057e08b51512ed66a01013a52de7580b1`, prepares a shared request from held credential bytes without reopening the private file. NE focused tests **2/2**, format and strict NE Clippy passed; full client library and binary checks were interrupted during fresh `aws-lc` compilation, so they are not PASS. Independent review (`evidence-archive/testing/2026-10-15/B06-R32-held-h2-request-r1/independent-review.md`), SHA-256 `2529d24a5e226a494b1d5ab2864b92f7d06a73f4009738c5a87b7360f9daed67`, found no narrow P1/P2 but required the future dialer to retain the request, protected Store/App Group inputs and terminal H2 owner together. There is no actual dialer, ACK, factory or installed packet witness. R32 **NOT ADOPTED**, B-06 **NO-GO**.

## 16 October diagnostic notarization and dormant helper source

The later uncommitted diagnostic host/provider ZIP SHA-256 `d1b43a176c20aaaa7650935cfb6b864df8a798fe9eb4e406be7055e16f96adc3` was submitted after exact-file approval. Its Accepted notarization addendum (`evidence-archive/testing/2026-10-15/B06-current-tree-diagnostic-r1/notarization-accepted-r2.md`), SHA-256 `d6458d6ac37fa2a5135200aabd0c9f1ef47dcb5e223a3912e70daeb58337a3ff`, binds Apple submission `133835ae-760a-46e4-a49c-35e30a63ea89`, stapling, strict extracted signatures and Gatekeeper acceptance. This is a diagnostic dirty-tree snapshot from 15 October; later source edits and any final commit need a separate build, signature and notarization. No provider was installed or admitted.

The R75 canonical receipt (`evidence-archive/testing/2026-10-16/B06-R75-xpc-diagnostic-canonical-r1/canonical-adoption.md`), SHA-256 `444162bbae43382664309c327e8a038b4232d3f981f708be57d72d39112278b8`, records a tracked but uncalled XPC custody target; mocked-peer and inert-child `make check` passed **3/3**. The R76 canonical receipt (`evidence-archive/testing/2026-10-16/B06-R76-staging-canonical-r1/canonical-adoption.md`), SHA-256 `3cfdeb1bacac20d7d01ee3323eed1bf75a5eacb2198e638c84239bdd4b920a57`, records independently reviewed unsigned ObserveHelper/ObserveChild staging and canonical Python mock layout **3/3**. Its workflow invocation is uncommitted and has no hosted result. These roles are uncalled and unsigned; their App IDs/profiles are not verified. `FACTORY`, installed Network Extension traffic, one Store/H2/ACK/packet owner and final-source notarization remain absent. B-06 **NO-GO**.

The 16 October Keychain readback (`evidence-archive/testing/2026-10-16/B06-keychain-readback-r1/receipt.md`) preserves failed default-sandbox calls and a distinct authorized host-context success: one valid Developer ID Application identity for Team `ABCDE12345`, usable local `aegis-notary` profile, and Apple history listing the earlier diagnostic submission as `Accepted`. This checks current local credential availability only; it does not sign or notarize today's source or validate ObserveHelper/ObserveChild grants. No credential value is recorded.

## 16 October R77 precheck remains diagnostic

The isolated R77 receipt (`evidence-archive/testing/2026-10-16/B06-R77-readiness-audit-r1/RECEIPT.md`), SHA-256 `fc12b8112af8d465fd75fdafac9c668b8ad2830d7ea421082c20b9f736ff575e`, records real arm64 builds of R76 ObserveChild and ObserveHelper; their direct runs both exited 2 with no output, the expected inert refusal. A first direct helper build failed exit 126 because its script was mode 0644; `build-observe-helper.sh` is now mode 0755 in uncommitted source. The separate read-only R77 four-role validator passed **7/7 synthetic claim/path tests** and labels itself `PRECHECK_ONLY`; it did not inspect a signed four-role assembly or real helper/child profiles.

The independent R77 review (`evidence-archive/testing/2026-10-16/B06-R77-readiness-audit-r1/INDEPENDENT-REVIEW.md`), SHA-256 `2a6b7d826ab41858f04f549716662a4e2e2e810b`, found **P1 for any release-admission use** because decoded profile claims are neither authenticated against Apple CMS trust nor bound through `DeveloperCertificates` to the code-signing certificate. Developer ID identity, path replacement and entitlement-alias gaps also remain. R77 was **not adopted** into canonical source or CI as an acceptance gate. There is no signed four-role package, installed extension, product `FACTORY`, authenticated packet path or final-source notarization; B-06 **NO-GO**.

## 16 October current-tree library checks and R77 v3 review

The uncommitted-tree receipt (`evidence-archive/testing/2026-10-16/B06-current-tree-unit-r1/receipt.md`), SHA-256 `37b7c50d6cc9aa8bd109a79680787f5f8096d08458cd226195070c2df814720f`, records a first macOS library run **81 passed, 1 failed** when sandboxed loopback returned `EPERM`; its first output was not saved as a raw file. The same command with loopback permitted passed **82/82**, and strict all-target/all-feature Clippy exited 0 with retained logs. This is local uncommitted source evidence, not a final-commit CI or installed Network Extension result.

The isolated R77 v3 receipt (`evidence-archive/testing/2026-10-16/B06-R77-readiness-audit-r1/R77-V3-RECEIPT.md`), SHA-256 `bc000c10b5e5dff6890e9bebdc3a78193e5924a68b6239477e3964b45c1668f1`, records **6/6 synthetic** claim tests and a `PRECHECK_ONLY` result on an older signed host/provider artifact; a separately re-signed hostile extra App Group was refused. Its independent review (`evidence-archive/testing/2026-10-16/B06-R77-readiness-audit-r1/review-v3.md`), SHA-256 `ba98a3c6ab514aa09b7784a0d95adf34d0e93fa3beec03e4719dfbe46ef6a407`, found **P1 if used for release** because nested DER profile claims are authenticated but not semantically parsed and compared with outer claims, and **P2** same-UID snapshot/verifier path replacement. The real precheck covered only host and PacketTunnel. R77 v3 remains scratch; v4 is pending and has no accepted result. No four-role signed package, final-source notarization, `FACTORY` or installed traffic; B-06 **NO-GO**.

## 16 October R79 direct-call XPC gate is not product FACTORY

The curated R79 receipt (`evidence-archive/testing/2026-10-16/B06-R79-factory-seam-r1/RECEIPT.md`), SHA-256 `626368dc14feeda01447b822ba38df88eea0f0854b238036ef150321c8510ae1`, preserves a failed assertion and later corrections to one-shot Start, Stop-before-Start and late-Ready refusal, exact provider peer requirement, and a fresh XPC connection per mocked scenario. Final direct-call C/SDK test compiled with warnings as errors on arm64 macOS and passed the narrow sender/helper gate. Independent review (`evidence-archive/testing/2026-10-16/B06-R79-factory-seam-r1/INDEPENDENT-REVIEW.md`), SHA-256 `0ab1e9569dc992e873a85a96951f85ee80e94e8abb642cc29faedf021bb013b6`, found no P1/P2 in that boundary; real peer requirement/EUID getter were mocked, held-digest callback was a fixture, and complete callback destruction/lifetime remains a product prerequisite. No source was adopted into canonical provider `FACTORY`; no signed four-role app, installed XPC, Store/H2/ACK/packet owner or final-source notarization resulted. B-06 **NO-GO**.

## 16 October R80 inert remote control chain is not installed XPC

The R80 receipt (`evidence-archive/testing/2026-10-16/B06-R80-factory-control-r1/RECEIPT.md`), SHA-256 `4b15dc805bad0d2a6cecd10379a68c5efd1461bedaad7e237d1d300d6986afff`, retains initial failed assertion and corrected arm64 macOS SDK direct-call Start→helper parse→scratch-lock child→Ready→Stop→`waitpid`→one terminal. Independent review (`evidence-archive/testing/2026-10-16/B06-R80-factory-control-r1/INDEPENDENT-REVIEW.md`), SHA-256 `68ecb56264906b364542deaf37bc67d9c78a74f4dac6de1c0e3ac904c34333e2`, repeated the inert test and accepted only that narrow control-chain result. Provider/helper XPC services and authenticated terminal transmission were fixtures; the held lock/digest were not Aegis Store, and no fixed signed child, H2/ACK/packet owner or installed Network Extension ran. R80 remains isolated scratch, with no canonical `FACTORY`, signed four-role assembly or final-source notarization. B-06 **NO-GO**.

## 16 October R81 signed XPC diagnostic is same-process only

The R81 receipt (`evidence-archive/testing/2026-10-16/B06-R81-two-channel-xpc-r1/RECEIPT.md`), SHA-256 `26bb3fc02070fd866b8d4c02170f709211aead5561f0b72456f351215a925196`, binds frozen final source and retained 01–09 historical failed/intermediate attempts. Final attempt 11 used the existing Developer ID Application identity for one temporary process hosting two anonymous local XPC listeners and opposite Start/Ready/Stop/terminal channels; an inert scratch child held a disposable lock until physical reap, **exit 0**. Attempt 12 changed the diagnostic identifier requirement and refused Start, **exit 5**. Independent review (`evidence-archive/testing/2026-10-16/B06-R81-two-channel-xpc-r1/INDEPENDENT-REVIEW.md`), SHA-256 `586e10a86c14eb66bd0c138f26d041baf8553af2e22bc81cc787d52b17c08f5c`, found no P1/P2 in that same-process scope. This did not verify separate installed ObserveHelper/PacketTunnel signing identities, registered service, App Group/Store, product child code, H2/ACK/packet owner or provider `FACTORY`. No final-source notarization or installed NE traffic; B-06 **NO-GO**.

## 16 October R82 separate-process signed XPC is still diagnostic

The R82 receipt (`evidence-archive/testing/2026-10-16/B06-R82-separate-process-xpc-r1/RECEIPT.md`), SHA-256 `a35ded8f0ae6f832a7de0ab83b8b306560b9e39e0521181db264aa2812eabdd7`, preserves a failed wrong-helper prehandshake attempt and final signed distinct diagnostic provider/helper executables. A temporary user launchd Mach service carried Hello/Ack before Start, Ready, Stop and terminal after an inert child's physical reap; wrong provider and wrong helper identifiers refused before Start. Independent review (`evidence-archive/testing/2026-10-16/B06-R82-separate-process-xpc-r1/INDEPENDENT-REVIEW.md`), SHA-256 `6360a6f524c901223332c99f0a51803fda61494b5f5a9530b5e583cdf7733c4a`, found no P1/P2 within that scope but notes missing separate raw identity/reap/teardown transcripts. These are temporary diagnostic identities, not installed PacketTunnel/ObserveHelper/ObserveChild roles or verified profiles/entitlements. App Group Store, H2/ACK/packet, `FACTORY`, installed NE traffic and final-source notarization remain open; B-06 **NO-GO**.

### 2026-10-16 — R85–R87 H2/Store diagnostic boundary

R85 (`evidence-archive/testing/2026-10-16/B06-R85-h2-store-custody-r1/INDEPENDENT-REVIEW.md`) established only a scratch Store/H2 source handoff and separate local H2/TLS/PolicyAck loopback; the new composite constructor lacked a combined runtime witness. R86 (`evidence-archive/testing/2026-10-16/B06-R86-real-h2-composite-r1/INDEPENDENT-REVIEW.md`) exercised the common handoff with real local H2/TLS/ACK and retained Store through zero-budget Stop, but its fixture ignored Stop until peer closure. [R87 scratch review](../../../.scratch-b06-factory-runtime-r10/INDEPENDENT-REVIEW.md) observed local active-H2 Stop and pending-custody recovery, then identified P2: early `PendingComposite::into_terminal` may consume the retry owner. R87 is being revised in scratch and its final independent review is pending. These are local source diagnostics only: product signed `run_claim`, post-ACK packet attachment, registered `FACTORY`, four-role profiles/signatures, exact-final-source notarization and installed Network Extension traffic remain open. B-06 **NO-GO**.

### 2026-10-16 — Observe role profiles and R87 frozen diagnostic

B-06 Apple role-profile receipt (`evidence-archive/testing/2026-10-16/B06-apple-observe-profiles-r1/receipt.md`), SHA-256 `af3d91ad4905bb49d428f3b7e65dfb510f3c7532aca38b6fa6c54668ad2a3f60`, records portal registration of exact Team `ABCDE12345` App IDs `dev.aegis.macos.ObserveChild` and `dev.aegis.macos.ObserveHelper`, both assigned the existing `group.ABCDE12345.dev.aegis.macos`. Downloaded Developer ID Application profiles decoded locally with matching Team/App Group claims: Child UUID `ffad7bbe-4290-4d23-b4f1-a031a48a2783`, file SHA-256 `246f56b8adcf8f0893a4a8c58b8aaa35b5724f7305a41d8cde479bd31a15e5fc`; Helper UUID `18553c41-ae60-4370-9887-4d9f2858a2cc`, SHA-256 `c3d1daeda21f558eb0f74290c178564b9922df0c91e8d3d129dc10c0556d3d34`. A first expired portal session made no change. Profile bytes stay outside Git. This is portal/profile readiness only; no signed installed roles, `FACTORY`, traffic or final-source notarization. B-06 **NO-GO**.

The frozen R87 receipt (`evidence-archive/testing/2026-10-16/B06-R87-pending-custody-stop-r1/RECEIPT.md`), SHA-256 `42c4eb6521eb149666c2ba374c9c1aa83955b28ac7ca054d02dcb1498c3cbfde`, and independent review (`evidence-archive/testing/2026-10-16/B06-R87-pending-custody-stop-r1/INDEPENDENT-REVIEW.md`), SHA-256 `af03e2168dcdfa9614b1932f7e3085e5018e6c7578caf8963bec72301b22e11c`, supersede the provisional scratch P2: `into_terminal` now returns the same pending owner when custody is unavailable, and a focused test proves retry/Stop/join. Scoped local H2/TLS/ACK active Stop, Store retention and strict Clippy passed; old compile/P2 attempts remain retained. Signed `run_claim`, installed signed four-role bundle, packet attachment, `FACTORY` and final-source notarization remain unexecuted; B-06 **NO-GO**.

### 2026-10-16 — R88 signed Observe-role diagnostic

B-06 R88 receipt (`evidence-archive/testing/2026-10-16/B06-R88-signed-observe-roles-r1/RECEIPT.md`), SHA-256 `71493a9a628453497f80352574fdd5b8c8e2ee0712c4403bb1f54569712c312a`, and independent review (`evidence-archive/testing/2026-10-16/B06-R88-signed-observe-roles-r1/INDEPENDENT-REVIEW.md`), SHA-256 `f66357536d10138eec3c615647d31b8a4d22c590aff5b16f522121bbf5bece62`, establish a **scoped signed-role diagnostic PASS**: exact Child/Helper Developer ID profiles and code claims, 33/33 artifact hashes, strict signature readbacks and bounded exits Child 32 (role accepted, held Aegis inputs absent), Helper 2, wrong-role 31. Failed sandbox/extraction attempts remain. R89 source map (`evidence-archive/testing/2026-10-16/B06-R88-signed-observe-roles-r1/R89-PRODUCT-INPUT-SEAM.md`) is planning only: no issued App Group `Aegis/` generation, product `run_claim`, Store/H2/packet/FACTORY, installed four-role lifecycle or final-source notarization. B-06 **NO-GO**.

### 2026-10-16 — R91/R92 held public-bundle source checks

B-06 R91 receipt (`evidence-archive/testing/2026-10-16/B06-R91-held-public-bundle-r1/RECEIPT.md`), SHA-256 `9ee451c646b2622cc684be0d8cc228b0e976874eff8b167a2292ef165dd29574`, and independent review (`evidence-archive/testing/2026-10-16/B06-R91-held-public-bundle-review-r1/REVIEW.md`), SHA-256 `b5fb08f80f7f4439eb2ed52b41d47565bff47f9beb0e2ac4f7bb1e9643ee709f`, give scoped scratch source GO for a four-file held-FD public-bundle validator (**3/3** inert tests). R92 receipt (`evidence-archive/testing/2026-10-16/B06-R92-held-public-revalidate-r1/RECEIPT.md`), SHA-256 `e18a49a58ad64dffbfaf55b85f7e2176a462c6f8d5ebdefd73c54264ebe47082`, and review (`evidence-archive/testing/2026-10-16/B06-R92-held-public-revalidate-review-r1/REVIEW.md`), SHA-256 `05a2d5b81528e91dfce2bedd9ef18ddc2ac6cfcc621143c8455efc85ccfb765f`, close the specific held-directory metadata omission with **4/4** inert tests. Earlier compile failures remain in R91's receipt. Both checks assume an externally protected root-stage directory; they do not establish its provenance or Store issuance correlation. No canonical product caller, signed broker handoff, installed four-role app, traffic, `FACTORY` or final-source notarization. B-06 **NO-GO**.

### 2026-10-16 — Held identity CSR/completion product P1

The independent product-contract addendum (`evidence-archive/testing/2026-10-16/B06-R92-product-contract-addendum-r1/ADDENDUM.md`), SHA-256 `90af6639283d4f6225da55607bd288491ffe49fc08149d77b6eb98399bcfc8b2`, finds that the held App Group claim omits `device.csr`, which the separate Store validator later reopens, and does not hold or require `online-completed.json` with an issuance generation/snapshot for a genuinely issued B-06 online identity. A valid identity with CSR may pass the separate validator; this is a **P1 adoption custody mismatch**, not a proven installed bypass. The product path needs held CSR/completion bytes or pinned absence and issuer correlation under one Store generation, plus negatives and an issued positive. R91/R92 scratch parser tests and signed diagnostic roles do not close it; `FACTORY`, installed traffic and final-source notarization remain open. B-06 **NO-GO**.
