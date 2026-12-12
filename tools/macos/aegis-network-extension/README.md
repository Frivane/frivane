# AEGIS macOS NetworkExtension source package

This opt-in standalone Rust package provides a containing-app executable, Packet Tunnel
system-extension class, public full-wide policy intent, bounded packet queues,
owned engine-thread cancellation/join and saved VPN-manager lifecycle controls.
It is a reviewed source/build slice, **not a usable full-wide AEGIS client**.
It stays outside the ordinary workspace build until explicitly selected with
its manifest and Apple feature. The runtime source is Rust using objc2/block2
bindings to Apple frameworks.
The Python unsigned-bundle assembler is packaging tooling.

Since B-06 S07 the provider executable registers exactly one factory, the
composite provider session (`provider_session_body::start_session`), before
`NEProvider::startSystemExtensionMode`. Start keeps its completion while the
session is Constructing and applies tunnel network settings only after that
session reports Ready under an authenticated PolicyAck lease. Do not substitute
a dummy factory, a ready flag or an unvalidated credential path for it. The
historical sections below describe earlier, factory-less source cuts.

User and operator documentation for the installed client (approvals, host
commands, enrollment, logs, troubleshooting and known limits) is in
[docs/platforms/macos](../../../docs/platforms/macos/install-and-enable.md).

## Stream receive window: bounded fixed mode (23 November 2026)

The default remains `fixed` for bare, on-demand and System Settings starts.
It now lets a busy stream grow from 128 KiB to **256 KiB**, using the existing
`stream_window` credit-loop policy, step judgment, queue response and reclaim.
`--window-policy adaptive` remains a separate, disabled-by-default 1 MiB mode.
The initial SETTINGS stream window stays 131072; the connection window stays
15 MiB (initial WINDOW_UPDATE 15663105). Only stream WINDOW_UPDATE credit grows.
Both modes share the unchanged 7 MiB session growth budget; fixed adds at most
128 KiB per stream, with the existing total receive bound below 40 MiB.

This source change follows the [v36 stand amendment](../../../docs/platforms/macos/v36-load-acceptance.md#bounded-fixed-growth-23-november-2026).
The candidate's own winprobe run on 23 November compared the unchanged
`afce76b0` policy with this branch's policy (runtime code `5bda7253`), over
kernel TCP in isolated namespaces on linux-builder: cubic, 90 ms delay each way,
20 seconds per arm, one pair per row, alternating arm order. No TLS, utun or
smoltcp. Disk free was 37.1 GiB before and 33.0 GiB after; the heavy-work and
measurement locks were held. The first launch timed out waiting for the
local dispatch lock; that failed receipt is retained.

| Path / streams / echo connection | Before MB/s | After MB/s | Echo p50 ms, before → after | Echo p90 ms, before → after |
| --- | ---: | ---: | ---: | ---: |
| 80 Mbit/s / 1 / apart | 0.528 | 1.000 | 180 → 180 | 180 → 182 |
| 80 Mbit/s / 4 / apart | 2.068 | 3.683 | 180 → 180 | 182 → 185 |
| 11 Mbit/s / 1 / apart | 0.498 | 0.892 | 180 → 191 | 192 → 231 |
| 11 Mbit/s / 4 / apart | 1.261 | 1.261 | 323 → 323 | 324 → 324 |
| 80 Mbit/s, 0.1% loss / 1 / apart | 0.444 | 0.944 | 180 → 180 | 180 → 180 |
| 80 Mbit/s, 0.1% loss / 4 / same | 0.600 | 1.080 | 841 → 521 | 1022 → 867 |

Maximum granted window after the change was 256 KiB; peak growth budget use
was 512 KiB for four streams (zero on the four-stream narrow path, which did
not grow). The narrow single-stream path trades some echo latency for
throughput. Loss rows are single random-loss samples, with no statistical
non-inferiority claim. Probe binaries, input hashes, lock and disk receipts
are retained privately. This is not an installed application measurement.
The branch stays unmerged until the owner's explicit word; installed Mac
acceptance and a successful full CI remain open.


## Disconnected certificate check

`aegis-ne-host --idle-renew` asks the pinned provider for one ordinary
`identity_renewal::before_capture` step without creating a session. The menu
requests it once per application launch after confirming that the tunnel is
off, the provider answers and an identity is present. There is no renewal
timer or automatic retry while disconnected. The command answers immediately;
`idle_renew_started` means the worker was admitted, not that issuance finished.
The next ordinary `--cert-status` query observes completion through the same
process Carry used by Connect, including a certificate whose renewal is not
yet due and an expired certificate. Existing menu expiry warnings use that
window. A capture failure cannot manufacture a certificate window.

Admission refuses a published or constructing epoch (`epoch_active`), an armed
leak guard (`guarded`), another idle step (`busy`) or a missing identity
(`no_identity`). The worker reports expiry as `expired` in `cert-status`.
An expired certificate gets no fresh renewal authorization; the existing
pre-expiry journal recovery rules of `before_capture` still apply. A thread
creation failure answers
`worker_unavailable`. Unknown outcomes and extra reply fields are refused by
the host. The normal provider/host signing requirements apply; this step needs
no administrator approval, just as Connect does. Forced `--renew` retains its
existing approval and behavior.

Connect reserves the shared admission gate before constructing or publishing
its epoch, signals the idle step's stop predicate and waits at most two seconds
for its completion. The gate stays reserved throughout construction. If the
join bound elapses, Connect follows its existing custody checks and refusals.
The idle worker uses the same App Group tree lease, protected Store lock,
renewal checks, carried backoff and physical-interface resolver as Connect.
It neither weakens the leak guard nor captures a tunnel session. Import,
forget and stop retain their existing Store ownership rules. Local macOS
notifications are a separate signed-host change requiring user permission;
this change adds no notification prompt or notification code.

The [idle-step regressions](src/idle_renewal_tests.rs) use the existing
loopback authority, real protected Store and renewal test seams. The
[menu regressions](src/menu_flow/tests/idle_renewal.rs) check the single launch
request and certificate polling after its asynchronous completion. They cover
expiry, guard and epoch refusal, cancellation, duplicate requests and carried
backoff; installed signed-provider acceptance remains a separate check.

## Requirements and source checks

Minimum macOS 14.4 matches the unguarded routing-exclusion setters; use an SDK
supporting these APIs. Rust toolchain is the repository pin 1.97.1. Exact direct
pins are in Cargo.toml; use the independently reviewed resolved Cargo.lock and
record exact source, lock, toolchain, target and SDK for each check.

From this package directory, source checks are:

```sh
MACOSX_DEPLOYMENT_TARGET=14.4 cargo +1.97.1 check --locked --target aarch64-apple-darwin --features apple --all-targets
MACOSX_DEPLOYMENT_TARGET=14.4 cargo +1.97.1 clippy --locked --target aarch64-apple-darwin --features apple --all-targets -- -D warnings
MACOSX_DEPLOYMENT_TARGET=14.4 cargo +1.97.1 test --locked --target aarch64-apple-darwin --features apple --lib
```

R7 exact frozen source `1c8def29b3562541daa35b505b0615e04afd39ac0356c0fb5fa1fd1fa50dafcb`
passed the root-owned native Apple all-target source check (exit 0, 0.235 s) and
all eight actual library regressions (exit 0, 8.604 s whole operation): input queue
bound, output saturation seals, stopped queues reject late callbacks, owned
thread cancellation/join, timeout retains join owner, stale manager operation
cancellation, dual-family/catch-all-DNS policy and stale settings completion.
These exercised Rust policy/queues/threads; neither host nor provider executed,
no engine adapter compiled, no NE activation, signing, settings or capture ran.

The following R7 strict Clippy check failed solely on start-callback type
complexity. R8 named that existing retained callback type without behavior
changes or warning suppression. Its root-owned locked Apple all-target strict
Clippy check then passed (exit 0, 0.295 s), executing zero tests and neither
binary. The original eight R7 tests remain the executed regression evidence.
R9 applies pinned Rust 1.97.1 formatting and documentation updates only; its
root-owned locked Apple all-target strict recheck passed (exit 0, 0.318 s),
and both real Mach-O binaries linked successfully (exit 0, 1.103 s). Neither
binary executed. The R9 formatting/alias changes do not relabel the eight
executed R7 tests as R9 test execution. Earlier failures remain preserved.

Evidence lives in the repository operations/testing journal under dated paths:
`evidence-archive/testing/2026-10-12/macos-NE-R7-native-locked-typecheck-r1/`,
`macos-NE-R7-native-pure-regressions-r1/`, and
`macos-NE-R7-native-strict-clippy-r1/`, and
`macos-NE-R8-native-strict-clippy-r1/`. These are scoped engineering receipts,
not installed/release acceptance or certification of the current canonical HEAD.

## AppGroup capture-only source successor

AppGroup R4 adds native read-only capture of the current process's code signature, observed Team/application identity, NE entitlement and OS-resolved application-group container. The current source additionally requires the fixed `dev.aegis.macos.PacketTunnel` code identifier, its exact Team-prefixed application identifier and the `packet-tunnel-provider-systemextension` entitlement. This is a local provider-role predicate, not approval of the signing Team or exact release. Descriptor-held parents/private inputs enforce no-follow, owner/mode, single-link and bounded-size rules; readers revalidate generations even when their callback fails. Renewal/replacement requires a separately admitted successor, not reuse of an old capture lease.

The exact independently reviewed lock changes only the package's direct `libc` edge; existing resolved dependencies remain pinned. Root-owned locked native Apple all-target strict Clippy passed in 5.484 seconds with zero tests. The separate native library invocation passed all 10 methods in 7.96 seconds: the eight existing bridge/thread/manager/policy controls plus two actual filesystem descriptor controls covering callback failure/mutation and links/FIFO/replacement. This is AppGroup R4 execution, distinct from the eight earlier R7 methods. It did not execute either app binary, the signed-process/container admission path, Apple activation or real relay delivery.

The R1 offline check stopped before compilation at missing `block2`. After fetching locked dependencies, the distinct R2 local macOS run passed 11/11 library tests, including the new role predicate, and strict library/test Clippy. Its Security.framework path has not run in a signed provider. The App Group and renewed profiles were completed on 13 October in a later B-06 signing preflight; this older R2 run did not test them. No real factory, outer/inner PKI, identity/renewal lease or permission ACK is attached. The existing start refusal before tunnel settings remains. Neither local descriptor tests nor the signed preflight bundle supplies notarization, installed capture or full-wide acceptance. R5/R6/R7 source failures and R9 compile/link receipts remain unchanged.

The 13 October B-06 policy successor rejects unscoped relay or DNS addresses
that cannot be used safely as numeric manager endpoints: IPv4-mapped IPv6,
link-local addresses and IPv4 broadcast, in addition to the existing
unspecified, multicast and loopback refusals. The local Apple-feature library
suite passed 18/18 methods, strict all-target Clippy passed and targeted
formatting passed. Neither check executed the host/provider binaries or an
installed extension; approved App Group/profile, authenticated provider
session, signed delivery and independent capture remain open.

## Shared Aegis packet engine adapter

With the explicit `client-engine` feature, `src/packet_engine.rs` implements the
shared `aegis-client::PacketIo` interface over this package's bounded packet
queues and calls the real Rust packet engine. Its injected `RelayServices` is a
mechanics seam, not a credential, relay or permission authority. The adapter
tracks returned relay futures, cancellation and worker completion; terminal
bridge errors and worker panics remain errors on repeated joins.

The privately reviewed R6 source passed standalone formatting, native Darwin
all-feature/all-target strict Clippy and 16/16 library methods, including six
packet-engine controls. It was adopted into this package as scoped source
mechanics. The exact canonical 11-path source and lock also passed formatting,
native strict Clippy and the same 16/16 methods. The first canonical offline
attempt stopped before compilation because the default Cargo cache lacked
`block2`; its preserved retry used the prior verified registry and cleaned
its temporary cache/target. These checks did not execute host/provider binaries, register an
engine factory, authenticate a relay, install the extension or capture traffic.
The exact final-commit CI and signed installed proof remain separate gates.

The optional adapter is included in the standalone package's all-feature
source checks:

```sh
MACOSX_DEPLOYMENT_TARGET=14.4 cargo +1.97.1 fmt -- --check
MACOSX_DEPLOYMENT_TARGET=14.4 cargo +1.97.1 clippy --locked --target aarch64-apple-darwin --all-features --all-targets -- -D warnings
MACOSX_DEPLOYMENT_TARGET=14.4 cargo +1.97.1 test --locked --target aarch64-apple-darwin --all-features --lib -- --test-threads=1
```

## Explicit future host commands

The source contains the following interfaces for an authorized, signed and
installed app. They are not setup instructions to run against the development
host, and no such command ran during this source work:

```text
aegis-ne-host --request-activation PROVIDER_BUNDLE_ID
aegis-ne-host --deactivate [PROVIDER_BUNDLE_ID]
aegis-ne-host --list
aegis-ne-host --remove-profile
aegis-ne-host --emergency-stop
aegis-ne-host --save-profile PROVIDER_BUNDLE_ID NUMERIC_RELAY_IP [--replace-existing]
aegis-ne-host --connect PROVIDER_BUNDLE_ID OWNER_GENERATION NUMERIC_RELAY_IP
aegis-ne-host --disconnect PROVIDER_BUNDLE_ID OWNER_GENERATION NUMERIC_RELAY_IP
aegis-ne-host --status PROVIDER_BUNDLE_ID OWNER_GENERATION NUMERIC_RELAY_IP
aegis-ne-host --ping | --status | --profile-terms | --forget-identity | --cert-status | --idle-renew | --renew
aegis-ne-host --import ABSOLUTE_PRIVATE_AEGIS_DIR [--remove-source]
```

Activation asks Apple for user approval; an activation result is separate from
VPN profile approval and traffic readiness; since S11 it is bounded at 120 s
with distinct exit codes (see [bin](src/bin/README.md)). Existing extension
replacement proceeds only for a numerically newer CFBundleVersion. Saving a new profile does not connect. Without
`--replace-existing` an existing provider profile refuses overwrite/adoption;
with it (S16d) only the one idle (Disconnected or Invalid) profile of this
provider is rewritten with a fresh full-wide intent and owner generation, and
more than one profile, or a non-idle one, is refused. Subsequent actions reload and match the exact saved
public owner generation/policy; wrong, duplicate or changed profiles refuse.
Printed native VPN status is neither relay health nor completed disconnect.
Since S16a save, connect and repair take relay endpoint, DNS and MTU from the
provider's `profile-terms` reply (its held, validated tree) and refuse a
`NUMERIC_RELAY_IP` other than the held relay host; no host-side tree is read.
Disconnect and four-argument status make no provider query: they match the
saved profile's own typed intent (exact generation and relay). One 30 s
deadline bounds each profile verb, terms query included.
Expired preference saves remain unknown rather than fictional rolled-back results.

The unsigned assembler accepts independently built Mach-O host/provider files
and explicit reviewed bundle/team/application-group identifiers. It creates a
fresh `.app/Contents/Library/SystemExtensions/*.systemextension` layout and
entitlement review inputs. It does not sign, read provisioned profiles, install,
change trust/keychain, activate anything or establish entitlement permission.
The App Group argument uses the registered Apple Developer identifier `group.ABCDE12345.dev.aegis.macos` (generally `group.<Team ID>.<name>`);
the assembler binds its Mach service and both entitlement review inputs to that
exact value. Both regenerated Developer ID profiles authorize it in the 13 October local preflight; final release exports still need exact signature/profile revalidation.

### Mach service packaging and post-activation readiness (B-06/E)

The **system extension's** `Contents/Info.plist` must contain
`NetworkExtension` → `NEMachServiceName` =
`group.ABCDE12345.dev.aegis.macos.packet-tunnel.<CFBundleVersion>`: one name
per build, because macOS registers a replacing extension before the replaced one
is gone and launchd gives a name to only one job (not a top-level key,
not `NSExtension`, and not the gateway helper's `MachServices` plist).
The containing app and provider signing inputs both grant the exact App Group
`group.ABCDE12345.dev.aegis.macos`; its Team is `ABCDE12345`. Both retain
`packet-tunnel-provider-systemextension` and
`content-filter-provider-systemextension`. The assembler now reads product
entitlements from `packaging/entitlements/`, checks these bindings, and
reads back the extension plist before accepting the assembly. Review-only
mode checks its generated inputs. These are **unsigned layout checks**, not
permission grants: do not skip the existing exact committed-entitlement,
profile, Developer ID, hardened-runtime, notarization or installed-signature
checks. `tests/test_assemble_mach_service.py` uses synthetic Mach-O headers.

The host uses libxpc (`xpc_connection_create_mach_service`), not
`NSXPCConnection`, and the privileged bootstrap namespace. After Apple's
activation callback reports `.completed`, `--request-activation` now waits up
to **30 additional seconds** for an authenticated ping, at most 1 s per
attempt, with 250 ms between attempts. Native timeout cancellation has a
bounded additional join of up to 50 ms. Every attempt creates a new connection,
pins the unchanged provider Developer ID requirement **before resume**, decodes
the canonical ping, and cancels the connection. Only unavailable/interrupted/
timeout transport results retry; signer, protocol and provider refusals fail
immediately. Pending approval, activation failure and
`.willCompleteAfterReboot` never probe an old provider. No import, identity
change, profile change or tunnel start is retried.

Success adds `provider_service_ready=true`; failure reports
`activation_result=failed exit_code=11 provider_service_ready=false` (fields
need not be adjacent), with `error_domain=provider_service_not_ready_timeout`
and `error_code=69` on deadline expiry. Apple's request did complete in this
case; the **post-activation service check** failed. Other activation outcomes
add `provider_service_ready=not_checked`. The installer and menu subprocess
watchdogs allow 165 s for the 120 s request plus readiness and margin.
`tunnel_ready=unknown` remains honest: a signed ping does not prove the active
provider's build version, carrier, gateway, relay ACK or VPN acceptance.

#### Build 52: what the repository does and does not establish

`CHANGELOG.md` records **no Mach service in the launchd job**, host
`service_unavailable` / “No such process”, and extension 48 “terminated
waiting to uninstall on reboot”. This is not evidence that the plist key was
absent: the assembler at build 52's source `5846b45c` already emitted the
nested key and the same service name as Rust. The packaging path calls this
assembler and signs the resulting bundle; no key-removal step was found.
The activation delegate already waited for a finish/failure callback and
replaced only a numerically newer version of this provider. A missing
post-completion readiness check is confirmed; a pending/stale sysext/launchd
registration during 48→52 replacement is a **hypothesis**, not a diagnosed
Apple defect or a guarantee that reboot fixes it. The installed plist, signed
entitlements and launchd job from that run are not present in this repository.

Owner acceptance, **before any reboot**, on a fresh monotonically newer build:

1. Build → assemble → existing entitlement/profile review → sign → notarize →
   staple → Gatekeeper check → install using the normal approved receipt/ZIP.
   Record the source, bundle versions, plist SHA-256 and provider CDHash.
2. Read `NetworkExtension.NEMachServiceName` from both the nested extension in
   `/Applications/AEGIS.app` and the **actual registered copy** named by
   `systemextensionsctl list` / its launchd job. Compare provider versions,
   CDHashes and the signed `com.apple.security.application-groups` for both
   host and provider (`codesign -d --entitlements :-`); do not edit signed
   plists or add sandbox/Mach exceptions to get a passing test.
3. Save activation/replacement callbacks and the final result. Require
   `.completed`, exit 0, `provider_service_ready=true`, the expected new active
   provider version, and the exact Mach service in `launchctl print` for its
   system job. Run the installed host's `--ping` and `--status`. Check both a
   clean install and replacement with the old 48/52 state retained, where
   available. `.willCompleteAfterReboot` is **not** no-reboot acceptance.
4. If the key exists but registration does not, retain sysextd/nesessionmanager/
   provider logs, `systemextensionsctl list`, launchd job state and provider
   `xpc_listener_event` errors. If the key is absent, compare signed ZIP,
   installed app and active-copy plist/hash to locate the first divergent
   artifact. Reboot, if later approved, is a separate recovery observation,
   not proof of the cause. Only then proceed to carriers/gateway/live relay.

## Remaining implementation and acceptance

The B-06 provider owner gate (private receipt
`evidence-archive/testing/2026-10-13/B06-provider-owner-gate-r1/receipt.md`)
keeps `AdmittedEngine` and its factory type private and removes the public
registration function. An external crate cannot supply a bare `ThreadEngine`
as a purported admitted tunnel session. The exact native arm64 source passed
strict all-feature Clippy and 18/18 library methods, and a downstream import
of the removed API failed. The standalone provider still refuses before
network settings; one private constructor must retain credential, relay,
renewal, ACK and packet-engine authority before it can be linked.

The dual-stack packet engine now has a shared library boundary and an opt-in
native `PacketIo` adapter. The real relay and online credential code still
need a singular library/binary owner and a composed provider session; a
private extraction attempt was not accepted because it left distinct binary
types, unbound services and incomplete admission/teardown. The AppGroup reader does not complete configuration/credential
admission, captured outer/inner TLS trust, identity lease, permission ACK or
renewal ownership; these must be connected to the actual engine before
registering its factory. The existing VM worker's inherited socket/account/launch authority is
not an AppGroup or NetworkExtension credential authority.

### Authenticated session extraction boundary

The remaining integration should move the existing product implementations
behind one library owner rather than create a second relay or identity stack.
These are the current source boundaries:

| Existing implementation | Required consumer boundary |
| --- | --- |
| `aegis-client/src/ingress/wide/packet_engine_services.rs` (`ClientRelayServices`) | Move the actual TCP, single-datagram and UDP-flow adapters with their existing relay selection, TLS and events into the shared library. The public `RelayServices` trait alone is not this implementation. |
| `aegis-client/src/device_bundle_online.rs`, `device_identity_store.rs`, `device_identity_online.rs` | Keep the existing profile/CA/key/receipt validation and protected store locking. Expose an opaque validated generation, not public expectation fields or arbitrary paths as an admission token. |
| `aegis-client/src/device_renewal.rs` (`PreparedIdentity`, `Supervisor`) | Retain preparation and the monitor in the same session owner. Renewal requires stopped ingress and a newly admitted generation; the existing monitor signals restart rather than mutating a live capture identity. The current client retains the authenticated ACK deadline and full issuance and refuses final READY if either expires or changes after worker/backend checks (seven local methods and strict binary/tests Clippy). That readiness check is not continuous expiry sealing for the standalone extension or an extension-held online owner. |
| `aegis-client/src/relay/secure.rs` (`policy_ack`) and `macos_tunnel/worker_launch.rs` (`AuthenticatedPolicyAck`) | Use the existing authenticated targetless relay operation. Bind its unexpired result to the captured profile and certificate, issuance generation and snapshot. A local ready event or packet-engine construction cannot replace the ACK. |
| `aegis-client/src/macos_tunnel/worker_runtime.rs` (`run_parts`) and shared `capture_lease_gate.rs` | The production worker consumes the library's exact receive/send lease gate, retaining its native monotonic clock and authenticated deadline producer. It pins certificate, expiry, issuance generation and snapshot across startup, each refresh ACK and a five-second grant-wait check; a focused real client-binary regression passed 1/1 and strict Clippy passed with raw R2 evidence. The gate alone grants no admission. This worker custody still needs a composed shared owner and an active file-mutation/stop-timing regression; neither VM account, socket nor parent-authority protocols authorize the standalone NE. |
| `src/app_group.rs` (`CapturedAppGroupInputs`) | Retain native descriptors and revalidate around each synchronous validator and before/after asynchronous admission. An approved Team/release/profile must additionally authorize the observed provider role; a Team observed from the running code is not an approved Team. |
| `src/apple.rs` (`AdmittedEngine`) | Replace the concrete `ThreadEngine` field only after a composite owner retains the native generation, authenticated session, monitor and `PacketEngineOwner`. Its readiness must require an unexpired bound ACK, and terminal observation must include every owned worker. |

The executable currently declares the identity, renewal and relay modules in
`aegis-client/src/main.rs`; they are absent from `aegis-client/src/lib.rs`.
Adding only a public online-expectation accessor would leave the production
transport adapter and cancellation owners unavailable to this package. The
extraction must also keep binary and library callers on the same types and
implementation; earlier private extraction candidates are not permission to
adopt duplicate module graphs.

Before factory registration, exercise the composed owner with changed or
replaced input generations, expired/revoked/mismatched ACKs, renewal becoming
due, cancellation during bootstrap and refresh, bridge failure, and an engine
that does not exit within its stop budget. Every such refusal must seal packet
queues and retain unresolved owners. Then use the signed installed provider
to establish relay socket exclusion, positive delivery and recovery. These
are implementation and acceptance requirements, not checks executed by this
architecture description. B-06 status is in `docs/ROADMAP.md`.

The intended policy includes IPv4 and IPv6 default routes, catch-all DNS,
includeAllNetworks and all configurable exclusions disabled. Apple retains
mandatory network-control/captive-portal/companion/system exceptions. This
source cannot establish a universal kill switch, leak freedom, crash/reboot
persistence or loop-free BSD-socket relay connections inside the provider.

R19 source-only bridge capture accepts an optional `identity/https-bridge.toml`
whose `credential_file` names exactly one direct child of the same held
`identity` directory. It rejects case-insensitive aliases of Store, device
identity and sidecar names. Existing installations whose bridge credential is
elsewhere need an explicit host-side migration before this capture can be
adopted: stage a mode-0600, single-link credential under `identity`, publish a
new sidecar referencing that exact child as one recoverable generation, and
admit a fresh provider owner with its own authenticated ACK. Keep the old owner
and files until its relay and packet work are terminal; on any failure, seal
the new bridge and roll back the staged generation. No provider-side automatic
copy or path fallback is implemented, and the credential must stay out of Git
and receipts. This migration is a required implementation and installed test,
not an acceptance claim from the R19 unit checks.

Actual signed app/system-extension packaging, reviewed profiles/entitlements,
notarization/stapling, user approvals, installed start/stop/upgrade/removal,
positive TCP/UDP/DNS/IPv6 relay delivery, reconnection, route-loop exclusions,
independent capture and crash/reboot/timeout recovery remain gates. The canonical
NetworkExtension proof wrapper stays BLOCKED until observed runtime supports a
truthful evidence change. Historical utun lab evidence cannot supply these gates.

### B-06 R36 held H2 prerequisite, 15 October

The uncommitted cumulative R36 source introduces a prepared outer TLS/H2 owner
that consumes captured bridge credential and CA bytes, bounds connect,
handshake and carrier response by one original deadline, and hands the stream
with its unspawned H2 driver to a future composite owner. The local identity
builder consumes one captured App Group claim. See the [canonical R36
addendum](evidence-archive/testing/2026-10-15/B06-R36-canonical-r1/canonical-addendum.md),
SHA-256 `53de390bc073ebef78b446598e15e20ad259f0a9d89061e972d88aa6718c90fb`.
Isolated Apple-feature NE methods passed 2/2, 1/1 and 4/4 including real H2
loopback; strict NE and client-binary Clippy passed. After three formatting
changes, canonical strict client-binary Clippy also passed. Earlier cache,
disk and formatting failures remain in that addendum. The packet factory is
still unregistered and the actual inner TLS/PolicyAck, Store revalidation,
renewal and packet terminal owner, installed signed NE and traffic proof remain
open. This preparatory code does not admit provider start.

The separate canonical native follow-up (`evidence-archive/testing/2026-10-15/B06-R36-canonical-validation-r1/receipt.md`),
SHA-256 `9b3ec8ab631fa0efc6144aec0cb668e03ff4e7b6f6fe12328103f2448d5899ed`,
ran strict NE Clippy and focused Apple-feature methods **2/2 + 1/1 + 4/4**
on the formatted candidate, including real localhost TLS/H2. It did not
install the extension or activate the factory; B-06 remains **NO-GO**.

### B-06 R37 targetless ACK observation prerequisite, 15 October

The reviewed uncommitted R37 owner composes held outer H2, device-authenticated
inner TLS and a real nonce-bound targetless PolicyAck under one deadline and
protected Store revalidation before/after the ACK. The [canonical R37
receipt](evidence-archive/testing/2026-10-15/B06-R37-canonical-r1/STATUS.md),
SHA-256 `e3e3526ae808e6e473b976a6dc4281fdccc1fa0be69828831fd08c5e7d141df3`,
records strict NE all-target Clippy and focused **4/4** PASS including localhost
nested TLS/H2/ACK, plus failed fixture attempts. The focused test constructs
crypto inputs directly; it does not exercise the full App Group/Store path.
No factory, manager handoff, packet lease, installed extension or traffic
witness was enabled. B-06 remains **NO-GO**.

### B-06 R38 saved-manager intent boundary, 15 October

The reviewed uncommitted R38 source requires a `SavedProviderIntent` when the
prepared session observes ACK. It checks that the saved relay matches the TCP
peer, binds the held App Group runtime and protected Store to the saved
generation/policy before and after ACK, and retains the intent for later
checks. The canonical receipt (`evidence-archive/testing/2026-10-15/B06-R38-canonical-r1/receipt.md`),
SHA-256 `d3fcdb6698313d840948989e032a86496a5c7316e9a40888688065a38515f67e`,
records strict Apple-feature Clippy, 2/2 identity, 3/3 binding and 1/1 real
local nested TLS/H2/ACK PASS after an initial sandbox loopback refusal. The
type can be constructed within this crate, so the future factory must get it
from the actual saved native manager. No factory, packet owner or installed
traffic is admitted; B-06 remains **NO-GO**.

### B-06 R39 inert H2 terminal owner, 15 October

The reviewed uncommitted R39 source keeps the same H2 driver polled after the
authenticated ACK, rechecking saved intent, runtime, protected Store and ACK
under the original expiry. The canonical receipt (`evidence-archive/testing/2026-10-15/B06-R39-canonical-r1/receipt.md`),
SHA-256 `025945a2b3a1f0a8b80107bd813f292a705ec67f90f7b971d481bddaccc96a56`,
records strict NE Clippy and a **1/1** real local nested TLS/H2/ACK test that
observed peer-close refusal after a periodic recheck. The terminal loop has
only an inert observation lifetime; it is not linked to a packet lease or a
registered FACTORY. Signed manager/App Group/Store end-to-end and installed
traffic checks remain open. B-06 is **NO-GO**.

### B-06 R40–R43 single-claim and sealed-bridge prerequisite, 15 October

R40 was rejected because its factory result required a second App Group claim;
R41 moved the one claim into the observed session. R42 was rejected after
independent review found that its panic fallback could leave an older packet
bridge active. The reviewed R43 successor seals both newly constructed and
existing bridges in that fallback, retains both owners on an inconsistent
state, and withholds new admission and stop success. The [canonical
receipt](evidence-archive/testing/2026-10-15/B06-R40-R43-canonical-r1/receipt.md),
SHA-256 `8e97af6fd6aefb4def66e29b0daed753a6d1d86843b6d9d19edac2af8c4bd320`,
preserves rejected reviews and records strict Clippy, **52/52** library and
**4/4** integration tests, including real local nested TLS/H2/ACK and
synthetic two-bridge sealing. FACTORY remains unset. A real ACK-derived packet
grant, concurrent H2/packet owner, installed panic/join behavior, signed
current-source bundle and packet witness remain open. B-06 is **NO-GO**.

### B-06 existing Apple signing inputs, 15 October

The read-only readiness receipt (`evidence-archive/testing/2026-10-15/B06-signing-readiness-r1/receipt.md`),
SHA-256 `188ff430bc2c740c6fd1887042046507b7c80ffd05dabab2fba5929150a8c60a`,
confirms a valid Developer ID Application identity, historical profiles for the
exact host/provider App IDs, Team-prefixed App Group and Packet Tunnel
entitlement, plus an authenticated `aegis-notary` history request. No current
candidate was signed or notarized by that read-only check. The production
factory, packet lifetime, exact-source signed build and installed acceptance
still block B-06.

### B-06 R44 rejection and R45/R46 inert source, 15 October

R44 was rejected after independent review found that it could arm a packet worker before the H2/Store monitor ran, using caller-provided queue/config/services not bound to the signed relay. The canonical R45/R46 receipt (`evidence-archive/testing/2026-10-15/B06-R44-R46-canonical-r1/receipt.md`) retains exact rejected and adopted patch/review hashes. R45 consumes the sole observed App Group/Store/H2/ACK claim into an inert monitor whose ready signal follows revalidation and one pending H2 poll. R46 keeps prepared signed policy/crypto and the actual peer with that claim and refuses a mismatched direct relay. Neither opens a packet queue or constructs a worker. Canonical strict Clippy and **52/52 + 4/4** NE tests passed. Continuous native callback revocation, signed packet settings, held relay services, FACTORY, current-source notarization and installed traffic remain absent; B-06 **NO-GO**.

### B-06 R47 signed packet policy, 15 October

The canonical R47 receipt (`evidence-archive/testing/2026-10-15/B06-R47-canonical-r1/receipt.md`) binds an optional, validated `macos_packet` field in the signed public v4 full-wide UDP profile to an inert packet config derived from held policy and saved native MTU/DNS. Strict Apple-feature Clippy and **53/53 library + 4/4 integration** tests passed locally. A sandbox-only loopback denial before the authorized retry remains recorded. Existing clients reject profiles with the new field; rollout must gate on client version. Held relay services, actual packet grant, FACTORY, signing/notarization of this source and installed packet evidence remain open.

R49 adds source-only held-credential target and `RelayServices` mechanics for
TCP and UDP. Every trait operation still refuses before opening a socket,
even when the signed relay policy and observed ACK match. The earlier R48
`AtomicBool`/25 ms polling gate was rejected: it could not prove that an
in-flight write stopped before the Store owner dropped. R49 has no arm method,
factory registration or packet grant. The crate-visible `open_target_on_held`
helper is a raw dial mechanism, not an authority check; no current production
caller uses it. A future live adapter needs one synchronized composite that
stops and joins each target flow before releasing the Store and authenticated
channel, plus real relay-socket exclusion and installed positive delivery
evidence. The inert R49 tests cannot satisfy those gates.

### B-06 R51 bounded monitor join, 15 October

The R51 canonical receipt (`evidence-archive/testing/2026-10-15/B06-R51-monitor-join-r1/canonical-receipt.md`)
binds an independently reviewed inert `stop_and_join` method and local strict
Apple-feature Clippy plus **58/58 library + 4/4 integration** tests. Timeout
retains the exact task handle for a later join. No production owner invokes it;
the existing Drop and terminal-observation methods are not a synchronized
stop/join contract for packet authority. Store-last release, FACTORY,
current-source notarization and installed traffic remain open.

The later current-source notary readback (`evidence-archive/testing/2026-10-15/B06-current-notary-readiness-r1/receipt.md`)
found `aegis-notary` unavailable in the checked login Keychain (exit 69),
despite historical Accepted diagnostic bytes. The current private `FACTORY`
remains unset; no new Apple submission was made.

The isolated R52 review (`evidence-archive/testing/2026-10-15/B06-R52-inert-owner-r1/INDEPENDENT-REVIEW.md`)
validated only a caller-retained inert owner. Dropping it still aborts without
joining, so R52 remains outside canonical source and cannot grant packet
authority or prove Store-last release.

### B-06 R53 private Store-last worker, 15 October

The R53 receipt (`evidence-archive/testing/2026-10-15/B06-R53-store-last-r1/receipt.md`)
records a reviewed, unused private OS worker. Its closure owns the protected
Store until it returns or unwinds; two isolated macOS tests and strict Clippy
passed on source bytes matching canonical. The canonical addendum (`evidence-archive/testing/2026-10-15/B06-R53-store-last-r1/CANONICAL-ADDENDUM.md`) records full Apple-feature **60/60 library + 4/4 integration** and strict Clippy PASS after a retained sandbox loopback EPERM attempt. A blocked worker may outlive its
controller, so this is neither bounded provider stop nor permission for packet
I/O. The R54 provider diagnostic was rejected (`evidence-archive/testing/2026-10-15/B06-R54-provider-diagnostic-r1/INDEPENDENT-REVIEW.md`)
because it could strand ordinary stop completion. The R55 review (`evidence-archive/testing/2026-10-15/B06-R55-rollback-r1/INDEPENDENT-REVIEW.md`)
confirmed rollback to the existing immediate `FACTORY` refusal. R54 did not
enter canonical source; R53 has no production caller.

### B-06 R57–R60 Store-held packet worker prerequisite, 15 October

The R57, R58 and R59 candidates were not adopted. Their retained R57 (`evidence-archive/testing/2026-10-15/B06-R60-store-packet-r1/R57-rejected-review.md`), R58 (`evidence-archive/testing/2026-10-15/B06-R60-store-packet-r1/R58-rejected-review.md`) and R59 (`evidence-archive/testing/2026-10-15/B06-R60-store-packet-r1/R59-rejected-review.md`) independent reviews found P2 defects: a worker-panic busy loop, a false-success race after relay work, and unobserved spontaneous worker exit respectively.

The reviewed direct R53→R60 patch (`evidence-archive/testing/2026-10-15/B06-R60-store-packet-r1/R60-direct-canonical-R53.patch`), SHA-256 `e8bd684f60cec2b586c57f19c3dde40e6b4ebf5fc44f994e595b7841d8a4bbd3`, was applied to uncommitted canonical source. The direct-equivalence review (`evidence-archive/testing/2026-10-15/B06-R60-store-packet-r1/R60-direct-equivalence-review.md`), SHA-256 `edb732e1487f4817bb708890138d085d764e6f557b4e1cc5b5677d3851bc788a`, matched the independently reviewed R60 source without importing the unadopted R56 synthetic test module; independent R60 review (`evidence-archive/testing/2026-10-15/B06-R60-store-packet-r1/R60-independent-review.md`), SHA-256 `b9f2343671c5e1a1f888eeb77549fcf06cf1bdd8418650e4d9d7221c99f313d9`, found no P1/P2 within the private inert lifetime scope. The canonical addendum (`evidence-archive/testing/2026-10-15/B06-R60-store-packet-r1/canonical-addendum.md`), SHA-256 `3206e0027b75e3dc0e2e8f74960b45588c033816ee4e7f082493935f274c7bef`, binds `src/lib.rs` SHA-256 `b4e14c5654b840ae55a2992dc37cd02a6c9e2f5792af7a54f8233c11288df562`, `src/bridge.rs` `0d953aa8651d596b464c6a97edf19086adda10d8ddaa640150a4f6b2a5062dc6`, `src/packet_engine.rs` `7aa6f0c343f5e8fc2ea0f8393c6f48191224d3c3136339749f2b5e6a82f3e203` and `src/store_scoped_packet.rs` `037131878570ef2076b87a226fc79d7b0c8de50e8181e626311ea573c737e23b`.

Canonical Apple-feature tests passed **63/63 library + 4/4 integration**; strict all-target Clippy, rustfmt and `git diff --check` passed. The isolated 66 library tests included three R56 synthetic tests deliberately absent from canonical source. R60 retains the Store through its private packet worker, but its relay services permanently deny and it does not own an actual authenticated H2/PolicyAck session. No packet grant, `FACTORY`, signed installation or independent traffic witness follows. The earlier Apple Accepted/stapled diagnostic ZIP is from a pre-R60 source snapshot and is not current-source notarization. B-06 **NO-GO**.

### B-06 R62 private Store observation owner, 15 October

The independently reviewed direct R60→R62 patch (`evidence-archive/testing/2026-10-15/B06-R62-store-observation-r1/R62-direct-canonical-R60.patch`), SHA-256 `df9f1f080ac9f8d7f3fce762a46e800d94c62b54bde004f7f7a1460c07186365`, is applied to uncommitted canonical source. The isolated receipt (`evidence-archive/testing/2026-10-15/B06-R62-store-observation-r1/receipt.md`), SHA-256 `f8d760f8a0d38f7083f1db4aec54fb8374a85d9531ebb95f1386597412b72951`, records focused **3/3**, scratch **69/69 library + 4/4 integration**, strict Apple-feature Clippy and format PASS. A read-only canonical versus scratch comparison (`evidence-archive/testing/2026-10-15/B06-R62-store-observation-r1/canonical-test-delta-verification.md`), SHA-256 `c4024bac3b9f0f85363bf46a5a664bfe7298aa994a5b62e5314c7bb0bdc768f4`, identified exactly three scratch-only R56 inert tests and confirmed every R62 test in canonical; canonical `lib.rs` SHA-256 is `fe4e88fe58dbbdd224ffae83b9a70cc07357fb5e176846aa3e599816a0f535c1`, and new `store_scoped_observation.rs` is `15050e80b46803ba8997e2b735c9295fcc1cd39ab8d4e894c727315bd0f5aee0`. Canonical NE test log (`evidence-archive/testing/2026-10-15/B06-R62-store-observation-r1/canonical-tests-attempt-01.log`), SHA-256 `1f13b99359cb0612cff86145a88669deb0f0dcf66990fd663e7b4e8f5211c2be`, passed **66/66 library + 4/4 integration**; canonical strict Clippy log (`evidence-archive/testing/2026-10-15/B06-R62-store-observation-r1/canonical-clippy-attempt-01.log`), SHA-256 `771098c3b16408c0fb1ad8b2a2dbf9a98fa51e04d3b4ba3379e0dc9ac26b067e`, reached `Finished` with no diagnostics.

Independent review (`evidence-archive/testing/2026-10-15/B06-R62-store-observation-r1/INDEPENDENT-REVIEW.md`), SHA-256 `4c6e03aa2aa699aa37b180dca27debd94fdf47bf6912181d71d1ab3bd0978d4a`, found no P1/P2 in the private controller/thread/Store lifetime scope. The new tests use the actual protected Store and shared `from_worker` readiness, bounded stop/join and Drop machinery, but replace production App Group claim capture with a controlled closure. Production `run_claim` requires the signed provider's actual Security.framework entitlements and App Group URL; no unsigned unit fixture can establish it. R62 observation owner and R60 packet owner remain separate; real ACK cancellation, composite packet/H2/renewal/callback join, registered `FACTORY`, installed provider and traffic witness remain open. The earlier Apple diagnostic notarization predates these bytes. B-06 **NO-GO**.

### B-06 R63 observe-only provider attempt rejected, 15 October

The opt-in `provider-observe-only` scratch patch retained here (`evidence-archive/testing/2026-10-15/B06-R63-observe-only-rejected-r1/R63-observe-only-rejected-logfix.patch`), SHA-256 `4f28cb633be337d0f36b8f16a919a31753c381744c670c2ea81cfb11c2f05878`, was not applied to canonical NE source. Its first independent review (`evidence-archive/testing/2026-10-15/B06-R63-observe-only-rejected-r1/INDEPENDENT-REVIEW.md`), SHA-256 `618b285e1ce3cc9405ff7b0f7dcdea42351f34aaf9632c0bff95c294e1849568`, found a fallible `eprintln!` panic inside the native start callback and a false terminal provider lifecycle after timeout. The later scratch patch replaced the status writer with a non-panicking path and a focused failing-writer test, but kept the lifecycle P2: `finish_observe_only` can drop the owner while its worker retains Store; the start-error/stop path can then publish `Stopped` with no pointer or later join event for that worker. The rejected receipt (`evidence-archive/testing/2026-10-15/B06-R63-observe-only-rejected-r1/REJECTED-RECEIPT.md`), SHA-256 `ddbe112fc96284a2c82fbaf449a721aee83c24c2c9660fcbf0f0b9ebc0e45f3b`, retains a sandbox `EPERM`, first escalated retry's packet-engine expectation failure, exact scratch retry **69/69 library + 4/4 integration** and strict Clippy PASS. Controlled Store tests do not run signed App Group `run_claim` or native provider stop completion. The candidate never reached canonical source, signing, notarization or installed traffic; default Apple builds still have unset `FACTORY`. A successor must retain the diagnostic worker through terminal join or supervise a separately killable process before claiming reversible stop. B-06 **NO-GO**.

### B-06 R64 external stop boundary model, 15 October

The isolated R64 receipt (`evidence-archive/testing/2026-10-15/B06-R64-xpc-stop-contract-r1/RECEIPT.md`), SHA-256 `7f7ce19288f97d8a0ea68246df8cc6f56e7d780e2615990e53afe5ec9c881857`, and state model (`evidence-archive/testing/2026-10-15/B06-R64-xpc-stop-contract-r1/r64_stop_contract.rs`), SHA-256 `92d09e64ee9317873799e10cdb1a7a54f344ffdd6103f9a55c28183faf7fe17e`, are **not canonical implementation**. `rustc --edition 2021 --test -D warnings` compiled and the model tests (`evidence-archive/testing/2026-10-15/B06-R64-xpc-stop-contract-r1/tests.log`), SHA-256 `6d22ea0f791199267bd96ac9b5b29b682d21cbed407484a03cea7402652de961`, passed **3/3**. A timer requests kill once but never reports child reap; only an authenticated exact-epoch, one-use challenge plus physical reap can emit one terminal provider stop. This addresses the R63 false-`Stopped` requirement as a control invariant only. The current bundle has no signed helper/daemon, XPC peer-requirement enforcement, separate App ID/profile, per-user UID transition for Store, `waitpid` owner, real Apple stop callback or installed test. The [Apple stopTunnel contract](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider/stoptunnel%28with%3Acompletionhandler%3A%29) requires the completion block when the tunnel has fully stopped; a pending worker cannot be called stopped. Keep R63 inactive and `FACTORY` unset; B-06 **NO-GO**.

### B-06 S07 factory registration and native lifecycle (source only), 20 October

`provider_main` calls `register_factory()` (one `FACTORY.set`, idempotent)
before system-extension mode. The start/stop transitions are a pure
`policy::Lifecycle`: Ready yields at most one settings application, a seal
while Constructing fails the start exactly once, and only a session join
completes Apple's stop. A stop during Constructing seals the session and
polls `try_join`; when the 2 s stop budget runs out the provider seals, logs
`provider_exit_70` and exits with status 70, so root Store custody ends with
the process instead of withholding the completion forever.

The tunnel interface addresses are `198.19.255.1` and `fd00:ae61::1`; the DNS
anchors stay `198.19.255.2` and `fd00:ae61::2`. `FullWide` refuses a relay in
`198.19.255.0/24`, `198.18.0.0/16` or `fd00:ae61::/32`, and any DNS value
there except the two anchors. Stable codes go to `syslog` at `LOG_NOTICE`,
including the capture sub-codes `container_unresolved`,
`custody_ancestor_errno`, `aegis_tree_missing` and `file_missing:<leaf>` (the
configured credential leaf is reported as `file_missing:credential`, never by
name). Provider-side `runtime.json` handling is unchanged.

Only lib tests, strict Clippy and a release build of the binaries ran for this
step. No provider binary executed, and no signing, installed extension,
native start/stop callback or traffic was exercised. B-06 remains **NO-GO**.

### B-06 S13 container-only custody anchor (source only), 21 October

The first installed v7 ping showed the sandboxed root provider can open `/`
but gets `EPERM` opening `private`, so the S03 descriptor walk from `/` could
never capture. `HeldContainer` now holds no descriptor above the App Group
container. The container URL is resolved once with realpath(3); the
canonical path is opened once by its absolute path (`O_DIRECTORY`, with
`O_NOFOLLOW` on the final component) and `fcntl(F_GETPATH)` on that
descriptor must equal the canonical path byte for byte, which refuses a
route through a symlinked, swapped or differently spelled component. The
container is admitted by `fstat` (directory, owner root or the euid, not
group/other writable). Each directory above it is checked by path only
(`lstat`: a real directory owned by root or the euid that group and other
cannot write), at capture and on every revalidation. Revalidation re-opens
the canonical path, re-proves F_GETPATH and requires the container's full
generation (dev, ino, owner, mode, links, size, mtime, ctime) on both the
held and the fresh descriptor; everything under `Aegis/` keeps its full
generation checks as before. `capture_test_root` uses the same anchor.

Capture sub-codes are `container_unresolved` (also an `ENOENT` open),
`custody_container_errno` (any other open errno, replacing
`custody_ancestor_errno`), `custody_container_path_mismatch` (F_GETPATH
failed or differed), `custody_container_ancestor_errno` (an ancestor's
`lstat` failed; the errno is kept apart from a policy refusal) and
`custody_container_ancestor_refused` (an ancestor's owner or mode was
refused). Ancestors are checked `/` first and the first refusal is reported.
That the sandbox permits `lstat` on the ancestors is an assumption, not yet
measured on the installed provider.

The XPC `ping` report runs the same gates as capture, through the same
functions, with the provider's euid. `container_ancestors` lists every
directory above the container, `/` first (`component`, `lstat_errno`,
`policy_ok`; bounded like the custody walk, with a `too_deep` marker).
`container_open` reports `errno`, `getpath_errno`, `path_matched` and
`admitted` (capture's owner/mode check of the container), or `null` when
no realpath resolved. The decoder refuses `policy_ok` with a nonzero
`lstat_errno` and `admitted` without `path_matched`. `identity_present` is
observed below the matched container anchor and is presence only. The
historical per-component walk from `/` is still reported. The ping schema
name is unchanged, so a host and provider must come from the same build.

Only lib tests, strict Clippy and a release build ran for this step; no
provider binary executed and nothing installed was exercised. Provider-side
`runtime.json` is still unreachable in production (S03 part 4). B-06 remains
**NO-GO**.

### B-06 S03 part 4 provider-derived runtime binding (source only), 21 October

The installed v7 provider runs as root and resolves the root App Group
container, while the host runs as the console user and publishes
`runtime.json` into that user's container. The provider therefore can never
read the host's record. It now derives its runtime binding itself and never
opens, holds or parses `Aegis/runtime.json`; capture no longer requires it,
and `file_missing:runtime.json` is no longer a capture code.

`runtime_binding::derive` builds the binding from the saved manager intent
(owner generation, relay, DNS, MTU), the held signed bundle's terms, the held
profile digest and the held protected Store issuance (certificate, expiry,
issued generation, snapshot). The saved intent is written by the console-user
host, so it is cross-checked rather than trusted. The saved relay must equal
the bundle's one pinned numeric relay, with the same `direct_peer`
constraints the dialer uses. The saved DNS list (order included) and MTU must
equal the bundle's `macos_packet` section; a bundle without that section
binds nothing. The identity's profile digest must equal the digest of the
public files the signed policy was built from. Issuance comes only from the
held Store. The owner generation is the one field nothing signed can
authorize: it is a well-formed opaque identifier only, and the session pins
it. `PreparedLocalSession::observe_ack` derives the binding before the ACK
request and keeps it in the observed session; every later check (after the
ACK, each monitor tick, re-ACK begin and install, `revalidate_bound_ack`)
re-derives and requires the exact same generation, relay, DNS, MTU, profile
digest and full issuance. A DNS or MTU the bundle does not name is now
refused before any ACK is requested (`session_ack_refused`), not first at
packet configuration.

A stale `runtime.json` in the provider container is ignored, not refused. It
is never read, so it cannot add or override any binding term; refusing it
would turn a harmless leftover into a start denial with no security gain. A
record created or removed under `Aegis/` after capture still changes the held
directory generation and fails revalidation, like any other entry.
`HostRuntimePublisher` and `render_for_host` are unchanged, and a test
requires the host document to name exactly the provider-derived values.

Residual: the provider reads the saved intent once at start. The old record
could, in principle, end a session when the host re-saved the profile and
republished the record mid-session. That never worked in production, because
the record was unreachable there. Noticing a mid-session re-save from the
provider's `protocolConfiguration` is not implemented.

Only lib tests, strict Clippy and a release build ran for this step. No
provider binary executed and nothing installed was exercised. B-06 remains
**NO-GO**.

### B-06 S14 provider identity import over authenticated XPC (source only), 21 October

The root provider's App Group container is under `/private/var/root`, which
the console-user host cannot reach. The provider now accepts its identity
tree from the host over the S10 channel and writes it into its own container
(`identity_import.rs`, `provider_xpc.rs`).

Verbs and authorization. `import` and `forget-identity` are new XPC verbs.
libxpc still delivers only a peer that satisfies the pinned Developer ID
requirement of the containing app (S10). Each identity verb additionally
requires the peer euid (`xpc_connection_get_euid` of the admitted
connection) to equal the console user (`SCDynamicStoreCopyConsoleUser`; no
console user, `loginwindow` or uid 0 is refused) and to be a member of the
admin group (`mbr_check_membership` against gid 80). The check runs before
any payload byte is copied: an unauthorized peer gets its refusal even for a
malformed payload. Refusal codes: `peer_unidentified`,
`peer_not_console_user`, `peer_not_admin`, `console_user_unknown`,
`console_user_absent`, `admin_membership_unknown`.

Payload. One dictionary: the canonical `frame`, a `manifest` (at most
4096 bytes, `{"version":1,"files":[{"name","length","sha256"}...]}` in table
order, one canonical spelling) and one data value per file under its member
key, with no other key. Members and caps: `bundle/{bundle.json, outer-ca.pem,
inner-ca.pem, device-ca.pem}` (64 KiB each), `identity/{identity.json,
device.key, device.csr, device.pem, device-ca.pem}` (64 KiB each),
`identity/bundle-profile.sha256` (256 B), optional
`identity/online-completed.json` (256 KiB) and the optional bridge pair
`identity/https-bridge.toml` (8 KiB) with `identity/bridge-credential`
(65 B), both or neither. No `runtime.json`: the provider derives its binding
(S03 part 4). The caps together are below the 1 MiB total, asserted at
compile time. Each file's length is checked against its cap before it is
copied; each copy is then bound to its declared length (`import_file_truncated`,
`import_file_length_mismatch`) and SHA-256 (`import_digest_mismatch`). Other
refusals: `import_version_unknown`, `import_manifest_oversized`,
`import_manifest_malformed`, `import_manifest_noncanonical`,
`import_manifest_order`, `import_file_unknown`, `import_file_missing`,
`import_file_oversized`, `import_file_empty`, `import_bridge_incomplete`,
`import_envelope_shape`. `ping`, `status` and `forget-identity` still accept
only the one `frame` key.

Commit. Under the provider tree gate (below) the provider anchors its
container exactly as capture does (S13: realpath, ancestor lstat policy,
O_NOFOLLOW anchor with F_GETPATH, owner/mode), removes leftovers of earlier
interrupted runs (`.aegis-import-*`, `.aegis-retired-*`; a non-directory
leftover is unlinked, a link never followed; import refuses with
`import_sweep_failed` while one cannot be removed), and requires an
existing `Aegis` entry to be absent or a private directory of the provider
euid (`aegis_tree_unsafe` otherwise; a symlink is never followed or
swapped). It then stages a fresh 0700 `.aegis-import-*` directory with
`bundle/` and `identity/` (0700). Right after creating `identity/`, before
any file is written into it, it marks `identity/` with the sticky Time
Machine exclusion (`com.apple.metadata:com_apple_backup_excludeItem` =
binary plist `com.apple.backupd`, what `tmutil addexclusion` writes; it
travels with the directory through the rename) and reads it back
(`import_backup_exclusion_failed`). Every file is then created
O_EXCL|O_NOFOLLOW, 0600, owned by the provider euid (root in production),
fsynced. It adds an empty `identity/.lock` and rewrites the bridge sidecar so
its credential path names the provider's own
`Aegis/identity/bridge-credential`. The staged tree is then checked by the
production validators: `BoundRelayPolicy::from_snapshot` over the four public
files and bridge snapshot (`import_bundle_refused`, `import_bridge_refused`),
then `ProtectedOnlineExpectation::open_existing` and `expectation_at(now)` on
the staged identity with the public digest (`import_identity_refused`). The
Store lock is released before the commit. Just before the commit the
container is re-proved (`import_container_changed`), the staged tree must
still be exactly the written entries (same inodes, private, no link or extra
entry: `import_staging_tampered`) and the `Aegis` entry must be unchanged
(`import_tree_changed`). One `renameatx_np` commits the whole tree:
`RENAME_SWAP` over an existing tree, `RENAME_EXCL` for the first. The bundle
and the identity therefore change together. This deviates from the plan's
rename "into Aegis/{bundle,identity}": two renames could leave a mixed tree.
The reply lists each committed file (path, length, SHA-256) read back through
the committed descriptors (the staged inodes), with the lock last, and
`retired_removed`. The replaced tree, old key included, is removed through
descriptors; if that fails it stays in the `.aegis-import-*` name and the
next import or forget sweeps it first. Every refusal before the rename
removes the staging directory and leaves the existing tree untouched. A
failure after the rename (`import_commit_unverified`) is reported as a
refusal although the tree is committed.

`forget-identity` requires `Aegis/identity` to be absent or a private
directory of the provider euid (`aegis_tree_unsafe` otherwise, nothing
moved), moves it out of the live path with one `renameat` and removes it
through descriptors. The reply says whether an identity was present and
whether its removal was verified (`key_material_removed`). A leftover the
sweep cannot remove does not stop the live identity's removal; it makes
`key_material_removed` false, since it may hold old key material. The bundle stays; capture then refuses with
`file_missing:identity` until the next import.

Live session. `TreeGate` (`PROVIDER_TREE_GATE`) is leased by
`CapturedAppGroupInputs::capture_claim` before its first filesystem access
and released when the capture is dropped, last of its fields. A provider
session owns its capture for its whole life. Import and forget take the
gate's mutex for their whole run and are refused (`session_live`) while any
lease exists. A provider start that arrives meanwhile waits for the mutex and
then captures the committed result, so no capture can observe a
half-committed tree.

Host. (Superseded by S15 below: the verb is now `--import`, the source
admission is stricter and the credential must lie inside the source.)
S14's `aegis-ne-host --import-identity ABSOLUTE_AEGIS_DIR` read
`DIR/bundle` and `DIR/identity` (O_NOFOLLOW, regular files within their caps,
into zeroizing buffers), sent one request and checked the committed manifest
against what it sent (every path, length and digest, except the
provider-rewritten sidecar; `import_reply_mismatch`). `aegis-ne-host
--forget-identity` sends the forget. Exit codes as `--ping`, plus 74 when an
import kept the replaced tree or a forget could not verify the removal, and
66 for an unreadable or incomplete source directory.

Key material. Every Rust-owned copy of a received or read file is in a
`Zeroizing` buffer reserved in full before the copy, as are the read-back
buffers used for the reply digests. Residual copies outside Rust: libxpc
holds the received message (and the host's sent dictionary, since
`xpc_dictionary_set_data` copies) in its own memory until it releases the
object, possibly in Mach out-of-line pages; Rust cannot zeroize those.
Removal is `unlinkat`; APFS copy-on-write, local snapshots and any backup
taken before the exclusion was set are outside this guarantee. The reply
carries SHA-256 digests only, never file bytes, and the unified log records
only `xpc_import`/`xpc_forget_identity` with a stable code.

Executed: lib tests (filters `identity_import`, `provider_xpc`, `host_`)
over S02 fixtures under `$TMPDIR`, strict Clippy and a release build.
Mutant checks removed each added check once and saw a test fail. Not
executed: no provider or host binary ran, nothing installed was exercised,
and under the installed sandbox the console-user lookup, the
opendirectoryd membership query, `renameatx_np`, `fsetxattr` and the
Store's path ancestry checks are unmeasured. B-06 remains **NO-GO**.

### B-06 S22 identity custody on the provider path (source only), 21 October

The provider capture now holds two more identity leaves and refuses an
unfinished online transition (`app_group.rs`, `identity_custody.rs`).

Held leaves. `HeldIdentityFiles` opens and revalidates `identity/device.csr`
and `identity/online-completed.json` like every other private leaf (0600,
owner, one link, O_NOFOLLOW, full generation). Missing ones refuse with
`file_missing:device.csr` and `file_missing:online-completed.json`. Before
any leaf is opened, `online-request.json`, `online-response.json` and
`online-profile-migration.json` must be absent (`fstatat`, no link
followed): any entry at those names, whether file, directory or link,
refuses with `identity_journal_pending`, and an errno other than ENOENT stays
opaque. A journal entry created after capture changes the held identity
directory generation and fails the next revalidation.

Checks over held bytes. At capture, `identity_custody::verify` reads the
held record, key, CSR, certificate and receipt through the held descriptors
(64 KiB, receipt 256 KiB). It then requires the following:
- `identity.json` is exactly `{version: 1, device_id, phase: "ready",
  device_ca_sha256, certificate_sha256}` with a valid device id and digests
  (`identity_record_refused`).
- `enrollment::csr_for_key(record.device_id, held key)` equals the held CSR
  byte for byte, so key, device id and CSR are bound
  (`identity_csr_mismatch`).
- the receipt is exactly `{version: 1, receipt, predecessor_certificate_pem}`,
  passes `EnrollmentReceipt::validate`, and names the record's device id, the
  SHA-256 of the held CSR, the held public profile digest and the record's
  certificate digest. Its `certificate_pem` must equal the held `device.pem`
  byte for byte, which is how completion writes it. A predecessor must be
  present exactly for `renew` (`identity_completion_refused`).
After the protected Store opens under that claim, `from_claim` and every
`revalidate` require the Store's `OnlineExpectation` to name exactly the
receipt's certificate digest, `not_after`, `Some(issued_generation)` and
`Some(snapshot_sha256)` (`identity_issuance_mismatch`). No Store byte accessor
was added. `runtime_binding::derive` also refuses an expectation without an
issued generation and snapshot. `render_for_host` is unchanged.

Import. `identity/online-completed.json` is now a required member
(`import_file_missing`; the host reports `import_source_missing` for an
unissued source). After the Store validators, the import runs the same
`identity_custody::verify` over the received bytes (`import_identity_refused`).
The journal leaves are not import members.

Diagnosis. Capture-time refusals reach `status` through
`custody_refusal_code` with the codes above. A mismatch found after the Store
opens is reported as `session_identity_refused`, as before. The host-side
capture (`CapturedHostAppGroupInputs`) shares `HeldIdentityFiles`, so it now
needs the CSR and receipt too and refuses a pending journal.

Fixtures. `ReadyTree::new` is now the issued fixture (same as
`with_online_completed`). `ReadyTree::unissued` is the offline-ready identity
the Store still admits; capture and import refuse it.

Executed: lib tests (filters `custody`, `identity_import`, `runtime_binding`
and the full lib, 225 tests), strict Clippy and a release build. Mutant
checks removed each added check once. A test failed for each one except two:
the expectation comparison in `from_claim` and in `revalidate`. Under one held
claim the Store's expectation always comes from the same receipt and
certificate bytes, so no fixture can make those two comparisons differ. They
stay as defense in depth, and their function is mutant-checked directly. Not
executed: nothing installed was exercised. That
`csr_for_key` reproduces the installed identity's CSR byte for byte, and
that the installed identity has a completion receipt, are unmeasured.
B-06 remains **NO-GO**.

### B-06 S15 host import client (source only), 21 October

The S14 host verb `--import-identity` is replaced by
`aegis-ne-host --import ABSOLUTE_PRIVATE_AEGIS_DIR [--remove-source]`
(`host_lifecycle::parse_host_args`, `host_import.rs`, `bin/host.rs`).
`--forget-identity` is unchanged. The wire format, member table, caps and
manifest version are S14's; the host builds the payload with
`ImportPayload::from_members`, which applies the provider's own manifest
checks.

Arguments. Exactly one directory and at most one `--remove-source`, in
either order. A relative or empty path, a second directory, a repeated
`--import` or `--remove-source`, and any other flag (including
`--remove-source=yes`, `-r` or another verb) are usage errors (exit 2).

Source admission (`SourceTree::open`, before anything is sent; exit 66 and
`import_result=not_sent`):
- the path is absolute and canonical: no symlink component, `.`, `..`,
  doubled or trailing slash (`import_source_not_canonical`);
- `DIR` is a real directory, owned by the caller (euid), mode exactly 0700;
  `bundle/` and `identity/` are real directories of the caller with no
  group/other or special bits (`import_source_not_private`,
  `import_source_not_owned`, `import_source_symlink`,
  `import_source_not_directory`);
- `DIR` holds only `bundle/` and `identity/`, and they hold only import
  members plus the Store's empty `.lock` (`import_source_unexpected_entry`,
  `import_source_lock_invalid`), so `runtime.json` and pending online
  journals are refused;
- every file is opened through the held directory descriptor with
  `O_NOFOLLOW` and must be a regular single-link file of the caller within
  its cap (`import_source_not_regular`, `import_source_linked`,
  `import_source_oversized`); identity files have no group/other bits;
- a bridge sidecar must name its credential at exactly
  `DIR/identity/bridge-credential` (`import_source_credential_outside`).
  This is stricter than S14, which read the credential from wherever the
  sidecar pointed: every sent byte now lies in the admitted tree, so the
  link, owner and removal guarantees cover all of it.

Result (`conclude_import`). One stdout line of codes, counts and booleans
(`import_result=committed|refused|unavailable|manifest_mismatch|not_sent|unknown`,
`manifest_match`, `committed_files`, `retired_removed`, `remove_source`,
`source=kept|removed|removal_incomplete`); refusal codes go to stderr. No
path, digest or file byte is printed. The provider echo is compared with
every sent path, and with every sent length and digest except the bridge
sidecar's, in `query_import` and again in `conclude_import`, which is where
deletion is decided. The provider rewrites the sidecar's `credential_file`
to its own container (S14), so only the sidecar's presence is checked.
Exit 0 committed; 65 the provider refused before its commit; 69 the
request cannot have reached the provider (connection or message not
created, provider requirement not pinned or failed, service name not
found); 73 committed but the requested source removal did not complete; 74
the provider kept its replaced tree (wins over 73); 75 no reply in 10 s;
76 manifest mismatch (source kept); 77 the request may have reached the
provider but no decoded answer says whether it committed: an interrupted
connection or other libxpc error, a reply that does not decode, or a
refusal the provider makes only after `renameatx_np`
(`import_commit_unverified`, or a committed report that cannot be encoded).
75 and 77 print `import_result=unknown manifest_match=unknown source=kept`;
the caller must query the provider before assuming either outcome.

Source removal. Only after an exact echo and only with `--remove-source`.
The result is claimed before removal, so the watchdog can neither exit
during it nor let a late reply remove anything. Removal first re-checks the
whole tree through the held descriptors: the same three directories at
their names, exactly the read entries, and each file the same single-link
inode with the sent length and digest. Any difference removes nothing
(`import_source_changed`, exit 73). It then unlinks each file and directory
relative to its held parent and reports `removed` only once `DIR` is gone.
Unlinking is the guarantee; APFS copy-on-write, snapshots and backups are
outside it, as for the provider side.

Installed-run fixture. The ignored lib test `write_installed_fixture`
writes an issued S02-style tree (signed bundle pinning
`AEGIS_B06_FIXTURE_RELAY_IPV4`, an IPv4 address with an optional port,
default 443; complete identity with the Redeem completion receipt) as the
`Aegis` directory `AEGIS_B06_FIXTURE_DIR`, which must not exist and whose
parent must be canonical, the caller's and not group/other writable. Before
keeping it, the writer admits it with `SourceTree` and commits it in
process through the real provider envelope parser (`respond_entries`) and
S14 `import_tree` into a temporary container whose capture pins the relay.
The relay's outer and inner server identities and the device CA go to a
separate `<dir>.relay` (0700, files 0600), never into the import source.
The device certificate is valid for 24 hours from writing.

Executed: strict Clippy, the lib tests (filter `host_import`, then the
full lib in parallel three times and single-threaded), a release build of
the binaries, and one run of the ignored writer into a scratch directory
(it passed its in-process admission and was deleted). Mutant checks removed
each added host check once; a test failed for every one except the
stat-versus-open inode equality in `open_source_dir`, which only a rename
racing two syscalls can violate and which stays as defense in depth. Not
executed: no host or provider binary ran and nothing installed was
exercised. B-06 remains **NO-GO**.

Installed window harness (S16c). [`harness/installed-run.sh`](harness/README.md)
runs one bounded, owner-attended window: it refuses unless the executor timing
lock is absent, the provider is activated with an admitted identity, exactly
one non-on-demand profile exists, no earlier rollback is still alive and the
fixture relay accepts a connect; it takes the executor timing lock, arms a
rollback outside its own process tree (reparented to launchd, ignoring
INT/TERM/HUP/QUIT) before `--connect`, runs bounded in-tunnel checks into a
JSON receipt, disconnects and verifies `scutil --nc status` Disconnected on
two polls in a row with the physical default route, and only then cancels the
rollback and releases the lock. An unverified disconnect leaves both in place
for the rollback to release. Executed: `bash -n` and its tests against fake
system commands (`tests/test_installed_run_harness.py`), with a mutant check
of each refusal, verification, detachment, lock and cleanup guard. Not
executed: the harness has not run against the installed app. B-06 remains
**NO-GO**.

### B-06 S16e re-ACK on pre-warmed channels (source only), 21 October

Installed v13/v14 against a real relay reached Connected and then sealed with
`capture_lease_expired` about 1.1-1.5 s later: the first ACK granted
`ack_valid_ms ms:3881`, a whole fresh exchange (TCP, outer TLS, H2, inner
mTLS, PolicyAck) took about 2.4 s, and a re-ACK on a fresh connection 2 s
before a lease of under 3 s could not finish.

An ACK is now two phases. `PreparedCryptoInputs::establish_ack_channel` is
phase (a): `direct_peer` on the TCP peer, outer TLS and H2 from held material,
inner mTLS, under `connect_timeout_ms`; it sends no request. `exchange_ack`
is phase (b): one targetless PolicyAck on that channel under
`connect_timeout_ms` or a caller's shorter bound, refused before any write if
the channel's driver has ended. The first ACK keeps one deadline over both.
Refusals log the step under `ack_stage` (first ACK, fresh re-ACK) or
`reack_prewarm`.

Validity runs from the request, so a lease left at Ready is about the grant
less 250 ms less one PolicyAck round trip, whatever the setup cost. A channel
opened only after an ACK (the first review round) therefore could not be
ready inside the first lease on the installed relay, and one channel at a
time cannot keep up once a setup takes longer than an exchange. The session
now keeps up to two pre-warmed channels (`PREWARM_SLOTS`):

- Both are dialed right after the first ACK's TCP connect, beside its
  exchange (`PreparedLocalSession::begin_first_prewarm`: the Store, signed
  bundle and saved intent must derive the session's binding; the opener
  holds the same held-crypto allocation the observed session keeps, so
  `observe_on` accepts its channels and refuses any other session's
  (`foreign_channel`)). If that derivation fails, nothing is dialed and the
  first ACK refuses as before.
- Each free slot is dialed again `PREWARM_LEAD` (3.5 s) before its predicted
  use: with the server's 3 s ACKs that is at once, including while a request
  is out, so each setup overlaps the exchanges before its use; with long ACKs
  no channel idles past its 4 s age bound (`prewarm_due_ns`). A channel that
  failed to open or ended while idle (`idle_closed`) is replaced at once, at
  most `PREWARM_DIALS_PER_REACK` (slots + 1) dials between two bound
  requests, so a relay that ends every channel never draws a dial loop.
- When the re-ACK is due, `begin_reack` binds the issuance and the request
  goes out on the oldest open channel under 4 s old (older ones are dropped,
  `reack_prewarm stale`); while one is still opening it waits for it; with
  none it dials fresh. A request on a pre-warmed channel is bounded by
  `prewarm_exchange_limit` (2 x the last round trip + 250 ms, at least 1 s,
  at most the lease left); on that bound or any failure
  (`reack_prewarm request_failed`) the same bound request goes on the next
  channel at once, then fresh.

Install, lease renewal from the request time on the bridge clock and the
no-revival rule are unchanged. Schedule: due at max(deadline - lead, last
attempt + 500 ms), lead = max(2 s, 2 x the last PolicyAck round trip +
250 ms). Diagnostics: `ack_exchange_ms`, `reack_ok prewarm_ms:N|fresh_ms:N`
(first five renewals, then every 20th), `reack_prewarm_connect
errno:N|timeout`, and `reack lease_budget_elapsed` when the monitor seals on
an elapsed lease with a re-ACK still in flight. Teardown joins every
pre-warm task (abort, then await) before the monitor or, for one the
monitor never took, the transport is released. The remaining limit is
physical: renewals are serial, so the session holds only while two PolicyAck
round trips fit inside the grant less 250 ms and a setup fits inside about
two round trips; the installed relay's split of its 2.4 s between setup and
request is not known.

The test relay can now delay each fresh connection's setup and each ACK
after its request (`Behavior::AckAfter`), drops an idle authenticated
channel after its admission timeout and ends abandoned connections quietly.
A relay calibrated to the installed first ACK (1.45 s setup, 0.85 s per
request, 2.4 s grant: `ack_valid_ms` about 3.9 s, Ready 2.3 s after the dial
with about 1.3 s of lease left) stays Ready for 10 s on pre-warmed re-ACKs,
each cycle with about 0.45 s to spare; it sealed with `capture_lease_expired`
with the first pre-warm started after the first ACK (as in the first review
round) and, in its second cycle, with one slot. Executed: strict Clippy, the
full lib tests twice in parallel and once single-threaded (280 passed, 2
ignored),
the release build of the binaries and the staging Python tests, with a
mutant check of each added check (first pre-warm overlap, second slot, one
dial again, dial bound, exchange bound, binding derivation before the first
pre-warm, the outstanding-request schedule and carrying a failed request on
another channel). Not executed: no provider binary ran and nothing installed
was exercised; the installed finding is not fixed until an installed window
logs `reack_ok`. B-06 remains **NO-GO**.

### B-06 S16g relay channel establishment cap (source only), 21 October

Installed v17 against a real relay carried traffic through the tunnel, but
right after the tunnel came up macOS sent a burst of flows; the provider
opened one outer TLS + H2 + inner mTLS channel per flow beside its
pre-warmed ACK channels, and the first session lost its lease after
`reack_prewarm outer_h2` and three `reack_prewarm inner_tls` failures. The
relay owner's limits: 16 concurrent inner handshakes per peer IP, one 5 s
deadline over mTLS and the first Open or PolicyAck, 3 authentication
failures per IP before a 300 s ban.

Every channel establishment of a session now takes a permit of one
session-wide `EstablishLimiter` (`establish_limit.rs`) from before its TCP
dial: flows (TCP, `udp_once`, `udp_flow`), the first ACK, pre-warms (which
keep their permit while idle, until their PolicyAck) and fresh re-ACKs. An
ACK-path establishment holds it until its PolicyAck or its failure; a flow
until its Open request is written (aegis-server has returned its
handshake permit by then), after which it only counts as an unanswered Open
until its status, so a slow or black-holed target never holds a permit. At
most 6 run at once; flows may hold at most 3, the other 3 are the ACK
path's (both pre-warm slots and one request in flight, checked at compile
time), and a waiting ACK-path establishment goes before every waiting flow.
The pool keeps both pre-warm slots whatever the flow load: one slot loses
the installed relay's lease (S16e). Flows establishing or awaiting their
status are capped at 16, and live flows at 120 (aegis-server allows 128
inner sessions per peer IP, and every live flow and ACK channel holds one);
a flow over the live cap is refused at once and logs `flow_live_cap` at
most once a second. A flow waits for a permit at most the signed connect
budget inside its liveness recheck and is then refused; queueing logs
`establish_queue depth:N` at most once a second. A pre-warm waits up to the
backoff plus the connect budget, and its age runs from its dial after the
permit, so a wait never makes a good channel stale.

Authentication class is now opt-in: a TLS error anywhere in the chain at
any step, or an explicit carrier refusal (`secure carrier rejected with
HTTP`, wrong content type, refused ALPN or ECH, matched as aegis-client's
message prefixes). It logs `relay_auth_failure ack|flow` and
`establish_backoff ms:2000`: no establishment of the epoch (pinned in
`EpochPins`, so an S17 rebuild waits too) starts for 2 s, and then each
purpose runs one establishment at a time until the relay answers one
started after the failure, so a flow probe never holds the ACK path back.
A timeout, a transport drop at TLS or inside H2 (an h2 error hides its io
error; the H2 driver ending before the carrier response), an H2 reset or
GOAWAY, a local network error and anything unrecognised are not. A flow
channel the relay ends after the inner handshake and before its Open
status is an unanswered Open: aegis-server ends one without a delivered
alert both when it refuses the device and when its session cap is full
(which it does not count). It logs `relay_open_unanswered flow` and
`flow_backoff ms:2000` and backs off flows alone, then runs flows one at a
time until a flow's status arrives; the ACK path, whose identity the
current lease proves, keeps running. A PolicyAck channel ended without a
reply is neither (the relay also ends one when it refuses the ACK).

The test relay counts connections from the start of their outer TLS to the
end of their inner handshake (`HandshakeGauge`, aegis-server's handshake
permit) and can refuse a device with an alert (`AlertInner`), after its
handshake (`RejectDevice`), with a TLS error on the ACK or Open
(`GarbleAck`), end Opens without a status (`RefuseOpens`), hold an Open
(`HoldOpen`), drop a connection before its carrier response
(`DropBeforeCarrier`) or refuse the carrier (`RejectCarrier`), and serve
both with a slow ACK (`ServeAckAfter`). Executed: strict Clippy, the full
lib tests twice in parallel and once single-threaded, the release build of
the binaries and the staging Python tests, with a mutant check of each
added check (total cap, flow share, ACK reserve size, ACK priority,
cancelled wait, backoff, probing per purpose, probe verification
generation for the epoch and for flows, flow backoff and flow probing,
unanswered-Open class on both paths, opt-in handshake class, carrier
refusals, TLS error at Open, permit returned at the Open request, Open
cap, live cap, pre-warm wait budget and age origin, two slots under flow
load). 64 simultaneous TCP flows against a relay paying 120 ms per
establishment never put more than 6 handshakes at the relay; the S16e
installed geometry (1.45 s setup, 0.85 s per ACK, 2.4 s grants) stays Ready
and renews for 8 s with flows establishing the whole time; a relay ending
every Open keeps the lease; black-holed targets never block another flow.
Not executed: no provider binary ran and nothing installed was exercised;
the installed finding is not fixed until an installed window shows the
burst without lease loss. B-06 remains **NO-GO**.

### B-06 merged-line interaction review (source only), 21 October

Fixes for the reviewed S16g × S18 × S21 interactions on the merged line:

- A fresh re-ACK (the dial carrying the request that renews the lease)
  takes its ACK permit with `acquire_bound` and goes before every waiting
  pre-warm. While probing after an ACK-path authentication failure, a
  pre-warm can no longer take the single ACK-path slot and idle on it until
  the relay's 5 s admission deadline while the bound request waits behind
  it and the 3 s lease lapses.
- A re-pin (`EpochPins::repin`) advances the epoch's pin generation and
  counts the outgoing session's live flows and ACK-path establishments as
  stranded at the relay for `STRANDED_HOLD` (65 s: aegis-server's 60 s idle
  timeout and a margin; logged `relay_sessions_stranded count:N`), once per
  session: their sockets cannot deliver FIN/RST over the lost interface or
  address. Every session of the epoch caps its live flows at 120 less that
  count meanwhile, so stranded and new sessions stay under the relay's 128
  per IP with the ACK path's 3.
- A session bound under an earlier pin generation never becomes Ready
  (`relay_path_changed`, recoverable, logged `session_pin_stale
  constructing`), and a Ready one seals itself at its next monitor tick
  (`session_pin_stale running`): a reasserting epoch's attempt that was
  constructing on the lost interface is no longer swapped in.
- Before sleep no new establishment of the epoch starts until the wake, at
  most `QUIESCE_MAX` (10 s) of awake time: one begun then would most likely
  stall mid-handshake, which aegis-server counts as an authentication
  failure of the public IP (3 per 300 s ban it). Handshakes already in
  flight when the Mac sleeps or an interface vanishes cannot be finished
  or closed from here; that strike policy is aegis-server's.
- `aegis-ne-host --import` appends one line (time and pid only) to
  `~/Library/Application Support/dev.aegis.macos/identity-import-journal`
  (0700 directory, 0600 file, no link) before anything is sent, and refuses
  with exit 66 `import_journal_unwritable` otherwise. `uninstall-app.sh`
  binds its resume markers to that journal's digest as read before its
  forget, so a marker written before a later import is never honoured.
- `harness/real-relay-window.sh` waits for the burst's own curl PIDs only;
  its bare `wait` also waited for the detached rollback (a child of the
  script's shell until it exits), so the rollback ended every window.

Each added check was mutant-checked. Not executed: no provider binary ran
and nothing installed was exercised. B-06 remains **NO-GO**.

### B-06 S16h-5+6 flows as pooled streams (source only), 22 October

Every flow is now one H2 stream of the session's `FlowPool` (S16h-4) with
its own carrier request, inner mTLS and Open; `open_target_on_held` is
deleted and the flow path no longer dials per flow. `HeldRelayServices`
takes the session's pool (built in `run_observed` beside the gate) and opens
a flow in two phases under the signed connect budget: a stream reserved on
the pool with no limiter permit held, then a flow permit for the carrier,
the inner mTLS and the Open (`open_target_on_stream`). The inner mTLS and
the Open write run under `min(2.5 s, 3.5 s - idle age)` and the status under
`min(4.0 s, 4.5 s - idle age)`, both from when the carrier request was sent
(`StreamBounds`), so a late 200 never moves them past the relay's deadline;
giving up is a reset or a timeout, never a strike or an unanswered Open. A stream error on a
connection whose end is recorded within 250 ms is `conn_lost` (neither
class); a TLS error stays authentication class; a stream-only end after
mTLS before the status stays an unanswered Open; three carrier resets
before a 200, pool-wide within 10 s, count as one unanswered Open. A flow
whose connection ended before its Open was written is retried once on
another connection (`pool_conn_lost retry`). A live flow ends with its
connection (`StreamGuard`); a graceful GOAWAY that covers its stream keeps
it. The ACK path keeps its own dials, unchanged.

Code finding: aegis-server computes a connection's idle deadline at the top
of its loop (grpc.rs:231) and hands it to the next accepted stream
(grpc.rs:260), so a stream accepted before the loop ran again since a
sibling authenticated inherits the stale deadline (TLS accept or last
authenticated end + 5 s) even while that sibling is live. The pool's idle
age now runs from that anchor while streams are live too, until a carrier
was sent one RTT after a live sibling's handshake or 5.5 s passed
(`StreamSlot::sent`, `STALE_ANCHOR`).

Review fixes (22 October), each with a mutant-checked regression test:
- The bounds ran from the 200; a 200 delayed by one RTO pushed the status
  read past the relay's status-less reset (an unanswered Open: flow backoff
  and probing) and a long delay the watchdog past its deadline (a strike).
  They now run from the request, and the 200 itself waits at most the
  handshake bound (`a_late_200_never_moves_the_status_bound`,
  `a_late_200_never_moves_the_handshake_watchdog`).
- At 170 ms RTT with the real TCP handshake, a new connection's first
  streams returned just past `IDLE_REUSE` while its relay deadline was still
  stale: it took no stream until `STALE_ANCHOR` yet counted toward
  `POOL_CONNS`, and a 24-flow burst stalled at three flows per connection. A
  live connection now takes a stream past `IDLE_REUSE` while
  `min(2.5 s, 3.5 s - idle age)` leaves two RTTs and 0.5 s, bounded by the
  stale deadline, and that stream makes it fresh
  (`a_burst_at_the_design_rtt_completes_within_its_budget`,
  `a_stale_relay_deadline_bounds_the_stream_that_freshens_its_connection`).
- A TCP flow whose relay forwarded its target's FIN kept its connection
  counted live although the relay's channel ends at its idle timeout and the
  flow never reads the later reset. Its authenticated place is released at
  the inner EOF or read error (`RelayEnd`,
  `a_half_closed_flow_the_relay_ended_never_keeps_its_connection_live`).
  Residual: an application that stops reading for the relay's idle timeout
  while the relay has data to send still counts as live.

The pooled test relay answers PolicyAcks and gained per-stream faults
(carrier refusal, connection drop, inner alert, device refusal, stalled
handshake, refused/garbled Open, refused target, failing target) and
connection/stream setup delays; the flow-path tests (held services,
session relay bursts, fixture relay) run on it, and the fixture relay serves
every stream of a connection with aegis-server's H2 limits. Executed:
strict Clippy, the lib tests twice in parallel and once single-threaded,
the release build, the staging Python tests and a mutant check of each
added check. Not executed: no provider binary ran and nothing installed
was exercised. B-06 remains **NO-GO**.

### B-06 S16h-7 limiter sizing for the pool (source only), 22 October

With flows on the pool, a flow permit covers one stream's carrier request
and 200, its inner mTLS and its Open (about 2 RTT), and a pool dial's TCP,
outer TLS and H2. `ESTABLISH_PERMITS` is now 11 (was 6) with `ACK_RESERVE`
3 unchanged, so flows take at most 8, exactly the pool's 4 connections of 2
handshakes each; `FLOW_OPENS` is 24 (was 16), `LIVE_FLOWS` 120 unchanged.
Compile-time checks: `ESTABLISH_PERMITS - ACK_RESERVE == POOL_CONNS *
H_CONN`, `ESTABLISH_PERMITS + 4 <= 16` (aegis-core's
`max_handshakes_per_peer`, secure_channel/mod.rs:123; a skew of 2 and as
much spare), `FLOW_OPENS >= 8 + 16`, and `ACK_RESERVE > PREWARM_SLOTS` as
before. A re-pin also records the outgoing session's establishments in
progress as stranded relay handshakes for `STRANDED_HS_HOLD` (6 s: the
relay's 5 s deadline and a margin), and its flows whose Open was written
within that hold and is still unanswered (the latest writes, as many as
are unanswered), each until 6 s after its write: over the lost path the
relay may never have read their Finished (logged `relay_handshakes_stranded
count:N`). Meanwhile every session of the epoch runs at most
`min(16 - 2 - stranded, 11)` establishments, however many re-pins within
the hold stranded them, flows only beyond the ACK reserve; below it the
ACK path itself waits within its budget (the first ACK's 4 s) rather than
meet the relay's capacity refusal, and a waiter wakes at the expiry by
itself. Review fix: the first cut kept a floor of `ACK_RESERVE + 1` and
counted only establishments in progress, so a re-pin at every permit (11
stranded, 4 new and a skew of 2), two re-pins within the hold, or a lost
batch of written Opens could exceed the relay's 16.

Measured on loopback at 170 ms RTT through the latency link (production
limiter and pool): a 24-flow burst echoes its last flow 2.14 s after its
first flow started, a 90-flow burst 5.4-5.5 s, with at most 8 concurrent
relay handshakes, 2 per connection, 4 connections, 8 permits, no strike
and no capacity refusal; 150 flows (120 live at once, 30 refused at the
live cap) meet neither the relay's 17th handshake per peer nor a 33rd
stream. The plan's model (2 RTT per stream cycle from the first stream)
gave 1.7 s and 4.8 s: the relay's timeline shows a cycle of about 2.15 RTT
and batches of 2 (each fresh connection probes alone), 6, then 8 after
about 0.45 s of dial, so `burst_24_timing` and
`flow_pool_burst_90_at_170ms` bound the bursts by the installed window's
acceptance (2.5 s and 6 s) instead of the plan's 2.0 s and 5.0 s; at
S16g's 3 flow permits the 24-flow burst took 3.94 s and the 90-flow burst
failed. Each cycle's excess over 2 RTT is the debug build's inner mTLS on
the one-threaded test relay, and the 90-flow burst's last carrier 200
arrives only tens of milliseconds inside its 5 s connect budget, so both
timing tests are `#[ignore]`d and run alone on an otherwise idle Mac under
`~/.aegis-lab/locks/timing-reviewer_b` (`cargo test ... --lib burst -- --ignored
--test-threads=1`). `a_burst_at_the_design_rtt_completes_within_its_budget`
is now `burst_24`, which stays in the suite with its own checks (every flow
within its connect budget, the pool's bounds) and asserts that the burst
reached all 8 flow permits.
The 64-flow session burst pays 320 ms per stream (8/3 of 120 ms) so it
still spans two re-ACKs. With the flow share equal to the pool's handshake
slots, a burst queues for a stream in the pool rather than at the limiter:
the held-services burst now checks the pool's `max_waiting` instead of the
limiter's `establish_queue` log, which flaked at the new sizing.
Executed: strict Clippy, the lib tests twice in parallel and once
single-threaded (451 passed, 4 ignored), the two timing tests alone under
the timing lock (2.14 s and 5.36 s), the release build, the staging Python
tests and a mutant check of each added check. Not executed: no provider
binary ran and nothing installed was exercised. B-06 remains **NO-GO**.

### B-06 S16i-1 per-flow outcomes and the pool pre-dial (source only), 22 October

The v20 window left the first TCP flow after Connected and the refused
burst flows without a trace: every refusal path they could take was silent.
Each flow's open now ends in one outcome, recorded in the epoch
(`flow_log`, `AuthBackoff`), so a rebuilt session keeps counting:

- `flow_refused class:<c> n:<k>`, per class at most once a second (the
  first refusal of a class at once; what a second held back is logged by
  the next event, the session's 2 ms poll, or the forced flush at the
  session's end). Classes: `pool_wait` (no pool stream within the budget),
  `permit_wait` (no limiter permit within the budget: for a stream's
  carrier request, or for the flow's own pool dial, which then sent no
  SYN), `dial_failed` (the flow's own pool dial failed after its permit, or
  ran out of the budget), `hs_bound` (no 200, inner mTLS or Open write within the
  stream's bound), `hs_refused` (ended after the 200, the relay's handshake
  cap), `carrier_reset`, `status_budget`, `status_refused` (a nonzero Open
  status), `live_cap`, `conn_lost`, `auth`, `unanswered`, `other`.
- `flow_open <outcome> ms:<bucket>` (`ok`, a class, `closed` for a stale
  session or a flow refused at admission because its gate closed or its
  lease was not live, before or as its open started, `other` for relay
  settings other than the signed ones, `dropped` for an open ended
  unfinished; buckets `le100` to
  `le5000`, `gt5000`), for every flow within 5 s of the epoch's Running
  (or its first flow), then one in 16 and any open of 2 s or more at most
  once a second.
- `pool_state conns:<open>-<probing>-<draining> streams:<n> waiting:<n>` at
  most once a second while flows wait for a pool stream. Deviation from the
  plan's `<open>/<probing>/<draining>`: the stable log path refuses `/`
  (it keeps `name:192.0.2.1/24` out), so the counts are joined by `-`.
- `pool_prewarm dialed|busy|held|stale|failed|unused`.

Every line goes through `apple::log_fields` as stable tokens: no address,
host or key material.

When the provider reaches Running (`startDrain`, `mark_running` on the
epoch), the Ready session pre-dials one pooled connection (a rebuilt
session does so at its own Ready, since its epoch already runs), as a gate
task the relay join aborts. The pre-dial takes a flow permit only through
`EstablishLimiter::try_prewarm`: never during the epoch's backoff, the
flows' own backoff, either probing phase or the pause before sleep, never
while an establishment waits, never by waiting. It dials only into an empty
pool (no connection, dial, waiting flow or ENHANCE_YOUR_CALM pause) of a
session whose pin generation is current, before and after the dial; its
wake generation is read before its TCP connect like any dial's. It joins as
a Probing connection with no stream, so the first flow takes its probe,
counts against no live flow, and, unused, drains and closes by the pool's
idle rule (`IDLE_REUSE`, 1 s from its TCP connect), which the task waits
out. Flows that reserve during the pre-dial wait for it as for any dial in
flight. The pre-dial therefore saves the first flow's TCP, outer TLS and H2
only when that flow arrives within about one second of Running; later
flows dial lazily as before.

Review fixes before commit. (1) A pool dial that gets no flow permit
(the limiter's wait, or the flow's deadline during that wait) is
`permit_wait`, not `dial_failed`: only an error or a timeout after the
permit, in the bind, TCP, outer TLS or H2, is the flow's failed dial. (2)
Refusals at admission (`gated`: gate closed, lease not live, unreadable
clock, substituted settings) and a lease that ended before the flow's first
poll are now recorded, so no flow leaves no trace. (3) A dial slower than
`IDLE_REUSE` was unusable on arrival: the open's post-permit reuse check
gave back the dialer's own probe slot, so a lazy dial of 1.1 s redialed
until the 5 s budget ran out (5 dials, `dial_failed`, measured before the
fix), and a pre-dial that slow drained before the flows that waited for it
could take it. A connection's probe (its one stream ever) is now still sent
while `hs_budget` leaves `HS_FLOOR`, bounded by the relay's deadline from
the TCP connect, and a pre-dial that joins with flows waiting keeps its
probe offered on the same rule; unused, it closes once that passed.

Tests: the half-close cases on the Echo target and on a server-faithful
`Target::Socket` that bridges a loopback echo socket (echo each recv, close
at EOF) with aegis-core's `copy_with_idle_timeout` as secure.rs does
(`ping` then FIN, 64 KiB then FIN, and a FIN queued before the Open
completed with the stream's 200 held 300 ms); one test per refusal class
and outcome code; the pre-dial (the first flow opens no TCP connection of
its own, unused it closes at the idle rule, none during either backoff or
before the wake, none on an old pin generation before or during its dial,
a second finds the pool busy, one slower than `IDLE_REUSE` serves the flow
that waited for it with no second dial, and an awaited one no flow took
closes after its probe's last chance); a lazy dial slower than
`IDLE_REUSE` serving its own flow; permit waits and failed dials told
apart; admission refusals recorded; the session-level trigger (no pre-dial
before Running, one after it); and `try_prewarm` at the limiter. Not
covered by a test: the `mark_running` call in `startDrain` (Objective-C
provider path). Executed: strict Clippy, the lib tests twice (501 passed,
4 ignored; was 475), the release build, the staging Python tests (63 OK)
and a mutant check of each added check (41 mutants, then 18 more for the
review fixes, all killed; the pre-permit budget check's `dial_failed`
mapping is unreachable after admission and has no mutant). Two of
eleven full-suite runs failed `stall_watchdog_spares_a_connection_whose_uplink_is_backlogged`
(its flow ended before `HS_WATCHDOG`), and one of three runs at the
unchanged 9f5f5ced failed `handshake_watchdog_prevents_strike`: both look
like load-timing flakes of the suite, and neither reproduced alone. Not executed: no provider binary ran and nothing
installed was exercised. B-06 remains **NO-GO**.

### B-06 S16i-2 SETTINGS-derived stream cap, derived live cap, wait at the cap and idle reap (source only), 22 October

The v20 burst_90 refusals were partly an accounting artefact: `gated()`
took a flow's live place before the flow reserved a stream, so 90 queued
flows holding no relay session counted as live and were refused at once,
and every pooled connection was held at 30 streams whatever the relay
advertised. This change follows fix plan sections B, C (the NE part), D
(without eviction) and the idle reap of the v20 capacity diagnosis.

Stream cap (`flow_pool`). `STREAMS_PER_CONN` is replaced by
`STREAMS_BEFORE_SETTINGS` (30, h2's `initial_max_send_streams` and each
connection's cap until its first 200), `STREAM_MARGIN` (2) and
`STREAMS_CAP` (62). After every 200 a connection reads h2's
`current_max_send_streams` (the relay's SETTINGS_MAX_CONCURRENT_STREAMS,
`usize::MAX` when it sent none) and takes `stream_cap(advertised) =
min(advertised - 2, 62)` streams at once: 32 gives 30 (today's relay is
unchanged), 128 and an absent limit 62, 16 gives 14, 2 or fewer 0, which
drains the connection so a new dial may replace it. The cap bounds a
connection's probe slot, its handshake slots, the slots it offers once its
probe returns (`Entry::capacity`) and whether a slot reserved before the
cap fell still fits (`StreamSlot::fits`); it is read again at every 200,
since a later SETTINGS may lower it (logged `pool_streams cap:<n>` on a
change). The pool's own `Limits::streams_per_conn` default is now
`STREAMS_CAP`. `POOL_CONNS` 4, `H_CONN` 2, `POOL_DIALS` 2,
`MAX_CONN_STREAMS` 256, `CONN_WINDOW` and every ACK-path bound are
unchanged.

Live cap (`establish_limit`). `LIVE_FLOWS = 120` is now derived:
`live_cap(max_flows) = min(max_flows, RELAY_SESSIONS_PER_IP -
ACK_SESSIONS - LIVE_MARGIN, LIVE_FLOWS_MAX)` with `RELAY_SESSIONS_PER_IP`
128, `ACK_SESSIONS = ACK_RESERVE` (3), `LIVE_MARGIN` 5 and `LIVE_FLOWS_MAX =
POOL_CONNS * STREAMS_CAP` (248): 120 today, 248 at 1024 relay sessions with
`max_flows` 256. `RELAY_SESSIONS_PER_IP` stays 128 here; a later one-line
change raises it to 1024 once the server owner confirms the deployed
value. A session starts at `live_cap(usize::MAX)` (`LIVE_FLOWS`), and
`run_observed` binds it to the verified packet config's signed
`max_flows` (`bind_signed_max_flows`, logged `flow_live_bound cap:<n>`)
before the engine starts; the test tree signs 64. `ESTABLISH_PERMITS` 11,
`ACK_RESERVE` 3, `FLOW_OPENS` 24, the 16-handshake bound and its skew are
unchanged. Compile-time checks: `live_cap(512) + ACK_RESERVE <
RELAY_SESSIONS_PER_IP`, the derivation at 128 and 1024 sessions,
`LIVE_FLOWS_MAX <= POOL_CONNS * STREAMS_CAP`, the `stream_cap` mappings,
the gate's 4096 permits above every flow the bundle admits, and
`RELAY_IDLE_REAP = RELAY_IDLE + 2 s`.

Wait at the cap (`held_relay_services`, `establish_limit`). A flow beyond
the live cap is no longer refused at once. Its open first takes a
`LiveTicket` (a first-come-first-served place in the live queue) and waits
(`live_ready`) within its 5 s connect budget until fewer tickets are ahead
of it than places left; only then does it reserve a pool stream, and it
takes its `LiveFlow` (`take_live`) with that stream, holding it across the
one conn-loss retry until the flow ends. A flow queued for a place or for a
pool stream therefore holds no live place, and a re-pin strands only flows
that reserved a stream. A returned place, a ticket that leaves and a bind
wake the queue (`LiveFlow::drop` now notifies), and a stranded count is
looked at when it expires. A flow still queued at its deadline is refused
in class `live_cap` (logged `flow_live_cap live:<n> waiting:<n>` at most
once a second).

Idle reap. A TCP flow with no byte read or written on either side for
`RELAY_IDLE_REAP` (62 s: aegis-server ends an inner session after 60 s
idle) ends on this side (`copy_or_reap`), which returns its live place and
its stream; any byte restarts the time, so a flow with traffic is never
ended so (logged `flow_idle_reap total:<n>` at most once a second). UDP
flows keep their own budgets.

Deviations. (1) The fix plan acquires the live place before the first
reservation; this follows the task's rule instead: it waits before the
first reservation and takes the place only with the reserved stream. (2)
The plan's idle and eviction tests ask for paused tokio time, but this
crate's tokio has no `test-util` feature and `Cargo.toml` must not change:
the 62 s / 59 s / 121 s rule is tested on the idle clock's own arithmetic,
and end to end with a 400 ms idle. (3) Not in this change: eviction at the
cap (`EVICT_IDLE`, `relay_ended` first, `EVICT_PER_SEC`), so
`cap_evicts_most_idle_over_30s`, `relay_half_closed_evicted_first` and
`eviction_rate_bounded` are not written; the ignored 170 ms 200-flow timing
test; the packet-engine `LISTENERS_PER_PORT` test (shared aegis-client);
the signed `relay_sessions_per_peer` field (shared code and a bundle
re-issue). (4) A relay advertising 0 streams refuses the probe itself in
its own H2, before any 200 is read; the drain is tested at 2 (cap 0 after
the probe's 200).

Tests: `stream_cap_follows_advertised_settings` (128, 32, 16 and absent on
the multi-stream relay, now configurable, filling one connection past 30 at
128), `settings_lowered_mid_connection_stops_new_slots` (a second SETTINGS
of 8 injected mid-connection, its client ACK swallowed before the relay's
H2: that connection stops at 6, the next flows dial, nothing REFUSED),
`stream_cap_zero_drains_connection`, `stream_cap_bounds_slots_capacity_and_fits`,
`live_cap_derivation`, `bind_signed_max_flows_lowers_cap`,
`live_wait_admitted_on_release` (within one `RECHECK`, oldest first, a
ready ticket keeps its place), `live_wait_admitted_when_stranded_sessions_expire`,
`held_relay_services_queued_flows_do_not_take_live_before_cap` (one
connection of one handshake, cap 10, 30 flows: 10 served, 20 refused
`live_cap` at their budget, never more than 10 live at the limiter or the
relay), `..._a_flow_at_the_live_cap_waits_and_takes_a_returned_place` (it
replaces the immediate-refusal test), `..._a_flow_waiting_for_a_pool_stream_holds_no_live_place`,
`..._idle_flow_reaped_after_relay_idle`, and
`relay_session_binds_its_live_cap_to_the_signed_max_flows`.
Executed: `cargo fmt --check`, strict Clippy, the lib tests three times in
full (513 passed, 4 ignored; was 501: 13 added, the immediate-refusal test
replaced), the release build, the staging Python tests (63 OK), and a
mutant check of each added check (24 mutants, all killed, every file
restored byte for byte; three of them fail at compile time on the new
const asserts). One full run failed the existing timing bound of
`a_late_200_never_moves_the_handshake_watchdog` (+150 ms), which passed
five runs alone and both other full runs: a load-timing flake like those
recorded under S16i-1. Not executed: no provider binary ran and nothing
installed was exercised. B-06 remains **NO-GO**.

### B-06 S20 packet-capture leak proof for the real-relay window (source only), 22 October

`harness/real-relay-window.sh` gains an opt-in `LEAK_CAPTURE=1` mode. Before
the timing lock, the rollback and `--connect` it requires `sudo -n -l` for
both `/usr/sbin/tcpdump` and `/bin/kill` (no prompt ever: run `sudo -v`
beforehand, or it refuses with exit 3 and connects nothing), then starts
`sudo -n /usr/sbin/tcpdump -i <physical> -p -s 160 -B 4096 -G <ROLLBACK_S+60>
-W 1 -U -w $OUT/physical.pcap`: headers only, not promiscuous, and bounded by
itself (tcpdump exits at the first packet after the bound, so no signal is
needed when the window shell is SIGKILLed or sudo refuses a kill). It finds
the real tcpdump pid as the leaf under sudo (sudo, sudo monitor, tcpdump
with `use_pty`), verified by its own `-w` file, and refuses unless that
process is alive and its file exists. The window records
`leak_window_connected_at` (wall clock when Connected was first observed) and
`leak_window_disconnect_at` (just before `scutil --nc stop`, with whether the
capture was still alive) in `results.tsv`, and stops the capture after the
disconnect check with `sudo -n /bin/kill -INT <tcpdump>` (TERM after 5 s;
the user's signal to sudo is only a fallback, since sudo drops it); an EXIT
trap stops it on every other exit, and the detached rollback, when it fires,
also asks `sudo -n /bin/kill -INT` for the verified pid (best effort: the
rollback has no tty, so a tty-bound sudo timestamp may refuse it; the `-G`
bound is the guarantee). `harness/leak_review.py` (python3 -I, standard
library) parses classic pcap (either byte order, micro- or nanosecond) and
pcapng (either byte order, `if_tsresol`, `if_tsoffset`) with Ethernet (VLAN
tags), BSD loopback and raw IPv4/IPv6 link types, IPv4, IPv6 with extension
headers, TCP, UDP and ICMP, and writes `leak-review.json`
(`connected_interval`, `total_packets`, `relay_packets`, `excluded_control`
by kind, `leaks`, `leak_classes`, `pass`). A relay packet is TCP or UDP
(`--relay-proto`, the window passes `tcp,udp`) between the relay IP and the
handoff's relay port (`--relay-port`, required) on the relay side. Inside
the Connected interval less a 1 s guard at each end, every other packet is a
leak, including echo TCP/UDP 7, whoami 8080 and ICMP to the relay host
(flagged `relay_host`), except link-local control, counted separately: ARP,
DHCP (UDP 67/68, DHCPv6 546/547), ICMPv6 ND/RA/redirect and MLD, mDNS (UDP
to port 5353 of 224.0.0.251 or ff02::fb) and IPv4 broadcast
(255.255.255.255 or the physical interface's own broadcast address). Non-IP
frames, records that do not parse and untimed records are leaks too (fail
closed). Each leak carries a diagnostic class that never changes `pass`:
`link_control` (EAPOL, LLDP, 802.3 LLC such as STP), `igmp`, `foreign`
(neither Ethernet address is the Mac's, from `--local-mac`, and the IP
source is neither a local nor the tunnel address), `host` or `unparsed`.
`pass` needs no leak and at least one relay packet in the interval; the
`leak_proof` row in `results.tsv` passes only with that, a capture alive at
disconnect, a capture stopped afterwards and tcpdump's `0 packets dropped by
kernel`. Excluding EAPOL, LLDP, STP, IGMP or foreign LAN frames from the
leak count is an open owner decision (the exclusion list is closed), so a
real Wi-Fi or managed-switch capture that carries them fails until reviewed
by class. `physical.pcap` is headers only but still holds LAN metadata: the
`leak_capture_sha256` row records its digest, and retained evidence is
`leak-review.json`, `results.tsv` and that digest, never the capture. Tests:
synthetic captures written with `struct` (clean, a TCP SYN and DNS to
8.8.8.8 while Connected, the same SYN before connect and after disconnect,
the guard, control classes and their neighbours, IPv6 leaks, pcapng, link
types, zero relay packets, off-port flows and ICMP to the relay host, UDP
relay transport, argument checks, each leak class, unreadable input) and the
window against fake system commands, a fake sudo and a fake tcpdump (sudo
-n unavailable for tcpdump or for kill, a tcpdump that does not start and a
capture whose pid cannot be identified by its `-w` file all refuse before
connect; a clean window, test flows bypassing the tunnel to the relay host,
a leak, kernel drops, a capture that ends early, a sudo that stays the
parent through a monitor and ignores every signal, a refused kill at stop
even after a SIGINFO-style `0 packets dropped by kernel` line, and a
SIGKILLed window whose detached rollback stops the capture or leaves an
ended one alone). Executed: the staging Python tests
and a mutant check of each added check (among them matching the relay by IP
only, dropping the time guard, a one-level pid search, a user kill first,
no `-G` bound, treating any IPv6 as control and passing with zero relay
packets). Not executed: no tcpdump, sudo or installed app ran. B-06 remains
**NO-GO**.

### B-06 S16i-3 timed TCP echo probes and IPv6 window checks (source only), 22 October

**Why the probe changed.** The v20 investigation ruled out half-close. Every
layer passes a FIN on and keeps the reverse direction open, so the empty
`tcp_echo_v4` is most likely first-flow latency or a refusal the NE does not
log. The current record cannot tell which. `harness/real-relay-window.sh` now
measures the flow instead of `printf ping | nc -w 3`.

**New probe.** The new `harness/net_probe.py` runs under the system
`/usr/bin/python3 -I` (3.9), uses only the standard library, and is bounded
by `PROBE_LIMIT_S`, 10 s by default. Its rows record
`<bytes>/<ms>/<eof|full|reset|timeout|error>`:

- `tcp_echo_v4`: connect, write `ping`, `shutdown(SHUT_WR)`, read to EOF. It is still the first user flow.
- `tcp_echo_v4_nohc`: write, read 4 bytes, close, with no half-close.
- `tcp_echo_v4_nc`: the old nc line, kept for the series.
- `tcp_echo_v4_warm` and `tcp_echo_v4_warm_nohc`: both probes again, after the bursts and the re-ACK wait.

**How to read the result.**
- Cold fails and warm passes, or cold passes in more than 3000 ms: first-flow latency.
- A fast `0/…/eof` or `reset`: a refusal.
- `nohc` passes and a warm `hc` fails: half-close is back in question.

**IPv6 checks, following the ipv6 fix plan.**

*Handoff and baseline:*
- Optional handoff fields come through `ofield`.
- Before connect, the physical IPv6 baseline is recorded as an interface name and a count, never an address. The Mac's own IPv6 addresses come from every interface, since macOS picks the IPv6 primary interface separately from the IPv4 one.

*While Connected:*
- utun IPv6 address and default route.
- Kernel source-address selection, recorded as a class unless it is fd00:ae61::1.
- `nameserver[1]` fd00:ae61::2.
- A over UDP6 and TCP6 to the anchor.
- AAAA through the relay asked over IPv4 and over IPv6: a 2000::/3 answer and no other IPv6 answer.
- System AAAA as info.
- `http6_by_name`: `info_` while `relay_ipv6` is absent.
- Echo6 and whoami6: `skip` without their fields. The whoami6 body is scanned for the /64 of any of the Mac's own addresses by `net_probe.py scan64`, which prints nothing. Body text is recorded only on a pass; a failure is recorded as a class.

*After the unchanged rollback-cancel gate:*
- `disconnect_v6_route` and `disconnect_v6_addr`.

**Leak capture.** With `LEAK_CAPTURE=1`, `no_v6_leak_physical` comes from the
same S20 capture through a new `leak_families` count in `leak-review.json`;
there is no second tcpdump. Without the capture the row is `unavailable`, and
it is also `unavailable` when the IPv6 default interface is not the captured one.

**Rollback timer.** `ROLLBACK_S` now defaults to 180, against a worst case of
about 165 s.

**Tests.** Probe outcomes against loopback servers under `/usr/bin/python3`:
- eof with bytes;
- no-half-close against a server that never closes;
- reset after read, and refused;
- timeout;
- a 3.3 s slow first flow;
- wrong payload;
- IPv6 loopback;
- bad arguments;
- source6;
- scan64.

`v6_checks` with fakes on PATH, covering every case in the plan.

Whole-window runs with LEAK_CAPTURE on, with it off, and with an IPv6 leak frame.

Static tests:
- the gate is byte-for-byte unchanged and the IPv6 rows follow it;
- `ROLLBACK_S` defaults to 150 or more;
- `ofield` and `field` behave as specified.

**Executed:** the staging Python tests and a mutant check of each added check.

**Not executed:** no window ran and nothing installed was touched. B-06 remains **NO-GO**.

### B-06 live cap for the deployed 1024-session relay and v21 prep review (source only), 22 October

This supersedes the S16i-2 statement that `RELAY_SESSIONS_PER_IP` stays
128, and the earlier sections' live cap of 120 under the relay's 128
(S16g, the merged-line review, S16h-7); those sections stay as written.

Live cap (4b67c66c). relay-host, the only macOS relay, runs 1024 inner
sessions per peer since 2026-10-22 07:21 UTC (handoff `capacity`:
`max_sessions_per_peer` 1024, `max_sessions` 4096, H2
MAX_CONCURRENT_STREAMS 128, 16 handshakes per peer).
`RELAY_SESSIONS_PER_IP` is 1024, so `LIVE_FLOWS = live_cap(usize::MAX)` is
the pool's bound `LIVE_FLOWS_MAX` (4 connections of 62 streams), 248, and
`live_cap(256)` is 248. A relay still at aegis-server's 128 default would
be over-admitted (up to 248 live flows against its 120 places) until a
signed per-relay value exists: this build is for relay-host only. The
tests of a relay at aegis-server's defaults (`caps`,
`server_limits_never_exceeded`: 128 sessions per peer, 32 streams per
connection) tune their limiter to `live_cap_for(usize::MAX, 128) == 120`
and its relay room to 128 sessions, so the 121st flow and later still never
reach the relay. `deployed_relay_geometry_holds_every_live_flow` runs
relay-host's geometry: 260 flows, 248 live at once on at most 4
connections of at most 62 streams, 12 refused at the live cap only at their
deadline, no `HandshakeCapped`, REFUSED_STREAM or strike. Its flows end 16
at a time: 62 flows ending at once on one connection exceed h2 0.4.16's
small-DATA-frame budget of a lagging relay (GOAWAY ENHANCE_YOUR_CALM, seen
under a loaded parallel suite; the deployed reset guards did not help).
That is recorded in the test, not fixed; a real window should watch for
`ENHANCE_YOUR_CALM` connection ends.

Re-pin room (review fix). A re-pin (S18) records the outgoing session's
live flows and ACK-path establishments as stranded for `STRANDED_HOLD`
(65 s). They were taken off the session's live cap; with the cap now the
pool's bound (248) rather than the relay's room, 248 live flows at a Wi-Fi
to Ethernet switch left the rebuilt session no live place for up to 65 s
(every flow refused `relay live flow budget elapsed`) while relay-host
held 251 of its 1024 sessions. Stranded sessions hold no stream of the
rebuilt pool and no place of the signed `max_flows` (only this side
enforces it), so they now narrow the relay's room alone: a session runs
`min(live_cap, relay_live_room(RELAY_SESSIONS_PER_IP, stranded))`, where
`relay_live_room(r, s) = r - ACK_SESSIONS - LIVE_MARGIN - s` (saturating).
At 1024 the rebuilt session keeps all 248 places with 251 or 153
stranded, and a signed cap of 64 keeps 64 with 67 stranded; against a 128
relay it keeps `120 - stranded`, none at 120 or more. Stranded and new
sessions together stay under the relay's sessions per IP. Tests:
`a_repin_at_the_live_cap_leaves_the_rebuilt_session_every_live_place_at_1024`,
`a_repin_against_a_128_relay_leaves_120_less_the_stranded_sessions`, and
the existing stranding tests with a relay room equal to their synthetic
cap. Mutants checked: the old `live_cap - stranded`, ignoring the stranded
count, dropping the ACK and margin sessions from the relay room, and
reading the build constant instead of the limiter's relay value each fail
at least one of them.

**Executed:** `cargo fmt --check`, clippy `-D warnings` (all targets), the
NE lib tests twice (516 passed, 4 ignored each run), the release build of
the bins, the staging Python tests (118), and a mutant check of each added
check.

**Not executed:** no window ran and nothing installed was touched. B-06 remains **NO-GO**.

### B-06 S16j-1 flow establishment under the post-connect burst (source only), 22 October

The v21 window opened flows in 1-5 s right after Connected, refused 22 as
`pool_wait` and 21 as `hs_bound`, and refused the cold `tcp_echo_v4` at its
5 s budget although it was the epoch's first flow. Diagnosis: the opens
mostly waited in a queue for one of the pool's 8 handshake slots (about 13
opens/s against a 20-25 flows/s reconnect storm), the queue was not first
come first served, a new connection probed alone for about 0.85 s, and
handshakes stalled on live connections. This change (flow_pool.rs,
held_relay_services.rs, prepared_crypto.rs, flow_log.rs) addresses what
needs no relay change.

- **First come, first served** (`FlowPool::reserve`). Each waiting flow
  holds a ticket. It takes a slot only while fewer tickets ahead of it
  (those not dialing) wait than the connections offer free slots, so a
  new arrival never takes a slot while older flows wait, whichever waiter a
  release wakes first. Only the youngest waiter dials when the pool grows.
  A dialed connection joins with its probe free, as a pre-dial does, and
  the oldest waiter takes it; the dialer keeps its ticket and a dialing
  ticket holds back no one. A cancelled or refused flow's ticket leaves.
  A joined connection whose probe is free counts as its probe and
  `H_CONN`, so it never makes the next waiter dial again.
- **Establish floor.** A waiter with less than three round trips left (its
  200, inner handshake and Open status: `establish_floor`, the pool's
  shortest round trip, at least 250 ms; 510 ms at 170 ms) leaves as
  `pool_wait` before it takes a slot, rather than spend a slot as
  `hs_bound`. Every pool wait now ends so, before its deadline (no separate
  class, so the count stays comparable with v21). Deviation: the
  diagnosis's `2 x srtt + HS_FLOOR` (840 ms) refused 8 of the 90-flow
  burst's flows (82/90 opened), which open within their budget with no
  floor (90/90, last echo at 5.09 s).
- **Deadline clamp.** A stream's handshake and status bounds are clamped to
  its flow's connect deadline (`StreamBounds::within`): no open completes
  after the application gave up (v21 logged two `ok ms:gt5000`). A clamped
  inner handshake still waits for its connection's verdict, so a stream lost
  after its 200 to a frozen path is still counted as a strike.
- **Strike-neutral ramp.** Once a stream of the session authenticated (the
  pool is proven), a Probing connection whose first 200 arrived takes
  `H_CONN` streams, as an Open one does, within the same stale-deadline
  bounds. The first connection of an unproven pool still probes alone. A
  strike, the fallback, a capacity refusal or a wake unproves the pool.
  `H_CONN` stays 2 and `POOL_CONNS` 4, so a frozen connection still costs
  at most 2 strikes.
- **Two pre-dials** (`PREWARM_CONNS = POOL_DIALS = 2`) at Running, each
  under a flow permit of its own; each logs `pool_prewarm <outcome>`, and
  each one no flow took logs `pool_prewarm unused` whichever look swept it.
- **Bulk data no longer holds back new streams.** A pooled connection
  writes to its socket only while at most 16 KiB of its send buffer is
  unsent (`CountedTcp::poll_backlog`). The unsent bytes are the buffer's
  bytes less the lesser of the congestion and send windows
  (TCP_CONNECTION_INFO), never more than the true count. XNU applies
  TCP_NOTSENT_LOWAT to write events only: a `write()` is taken while the
  buffer has room, and tokio writes while the last write event stands.
  Each socket still sets the option (macOS 0x201; libc 0.2.190 lacks the
  constant), so a gated writer is woken once no more than the mark is
  unsent. The h2 client buffers at most 128 KiB per stream
  (`max_send_buffer_size`, h2 default 400 KiB). The client's connection
  window is 8 MiB, up from 512 KiB: a stream window for each of the 62
  streams a connection may hold, and two more, so unread streams never
  hold back another stream's bytes. The stream windows bound memory, at
  most 128 KiB unread per live flow (about 31 MiB at 248 live flows).
  (v34: the connection window is 15 MiB, the same 64 stream windows and
  the session's 7 MiB growth budget beside them, and the bound is 38 MiB;
  see [v34](#b-06-v34-an-adaptive-receive-window-per-stream-a-session-budget-and-bulk-aware-placement-source-only-27-october).)
  A new handshake goes to a connection whose oldest handshake in flight is
  younger than `max(4 x srtt, HS_FLOOR)` while one has a free slot.
- **A granted slot is judged as it was granted.** `StreamSlot::reusable`
  and `fits` read the pool's limits as `reserve` does (proven, under the
  epoch's pool mode). Before, a ramped Probing connection's slot granted
  past `IDLE_REUSE` failed the check after its permit. Its flow gave it
  back and took it again, losing its place in the queue, until the
  connection's 256-stream budget was spent and it drained.
- **Telemetry.** `hs_bound` is now only "no 200 within its bound"; an inner
  mTLS or Open write past its bound is `hs_inner`. Each `pool_state` line is
  followed by `pool_detail oldest_ms:<n> sndq_kib:<n> hs_ms:<p50>-<p90>`:
  the oldest waiter's age, the largest send buffer (SO_NWRITE, as the stall
  watchdog last read it), and the latest 64 handshake times (carrier request
  to an authenticated inner connect). It is a second line because a stable
  line takes at most four fields.

Not done here, each for the reason given:

- `H_CONN` 4, `ESTABLISH_PERMITS` 19 and a per-peer relay handshake cap of
  32 need relay-host's `admission.max_handshakes_per_peer` raised to 32.
  They also need written confirmation that R2 is deployed (timeouts and
  transport loss are no auth strikes) before `H_CONN < BAN_STRIKES` can be
  dropped.
- The unread receive bytes per connection need an `H2Stream` accessor of
  `used_capacity` in aegis-core: a `shared:` change for that lane.
- Driver tasks on the packet-engine runtime (low priority) and sending the
  inner ClientHello behind the carrier request (it needs a fingerprint and
  strike review) are left for later.
- A relay-side TCP_NOTSENT_LOWAT and per-stream relay timing are server
  changes.
- No upload-backlog test through `TestLink`: it buffers the backlog in its
  own receive buffer, so the client's send buffer stays near empty (57
  bytes measured). The gate is tested on a socket whose peer reads nothing.
- The relay's own connection window (relay-host 4 MiB) still bounds the
  client's uploads per connection: 32 stalled upload streams there would
  hold back a new stream's ClientHello. That is a server change.

Tests (flow_pool_tests unless noted):

- Arrival order: `waiters_take_slots_in_arrival_order` (a cancelled
  middle ticket leaves), `a_new_arrival_does_not_barge_past_queued_waiters`,
  `a_lazy_dials_probe_goes_to_the_queue_head` (and the dialer's own failure
  is still `dial_failed`), `a_dialing_waiter_holds_back_no_one`,
  `the_youngest_waiter_dials`, `predial_probe_goes_to_the_oldest_waiter`
  (the v21 cold echo), `fifo_bounds_the_order_of_a_burst`.
- Floor and clamp: `a_waiter_without_establish_time_leaves_as_pool_wait_without_a_slot`,
  `an_open_never_completes_after_its_flows_connect_deadline`.
- Ramp: `proven_session_opens_new_connections_after_their_first_200`,
  `unproven_session_keeps_one_probe`,
  `a_strike_or_a_capacity_refusal_unproves_the_pool`.
- Ramped slot after its permit: `a_ramped_slot_granted_past_idle_reuse_is_kept_once_its_permit_comes`,
  and in held_relay_services_tests
  `held_relay_services_a_ramped_slot_past_idle_reuse_serves_the_flow_that_took_it`
  (without the fix: the connection drained at 256 opened streams and the
  flow dialed a third connection).
- Connection choice and sockets: `a_new_handshake_avoids_a_connection_whose_handshake_is_slow`,
  `pooled_socket_sets_notsent_lowat_and_a_large_connection_window`,
  `pooled_writes_wait_while_more_than_notsent_lowat_is_unsent` (without
  the gate 80 KiB stayed unsent; the writer runs as its own task, so
  only its socket can wake it),
  `unread_streams_never_hold_back_a_new_streams_handshake` (five unread
  windows; at four, v21's window still carried a ServerHello in its last
  few KiB), `a_connection_full_of_unread_streams_still_carries_a_new_handshake`
  (40 unread streams on a 62-stream connection; a 4 MiB window fails it).
- Telemetry: `tcp_acks_record_the_send_buffer`,
  `pool_detail_reports_the_oldest_wait_and_handshake_times`, and the
  `pool_detail` line in flow_log_tests.

Adjusted tests: `probe_then_fill` asserts the one-probe rule for the
first connection to authenticate only. The pre-dial tests expect two
pre-dials. The stalled-handshake test expects `hs_inner`. The `pool_wait`
test expects the refusal at the floor. The permit-wait and silent-dial
tests leave their reservations the floor. `relay_burst_of_64...` checks
the pool's queue high-water instead of the limiter's `establish_queue` log,
which no longer reliably forms (1 of 3 runs alone): the pool's 8 slots
equal the flows' 8 permits and are handed out first come first served.

**Executed:** `cargo fmt --check`, clippy `-D warnings` (all targets), the
NE lib tests twice (533 passed, 4 ignored each run), the release build of
the bins, the staging Python tests (118), the two ignored timing tests
alone under the timing lock twice (24 flows 2.10 s, 90 flows 5.08-5.09 s,
both under their bounds), and a mutant check of each added check (22
mutants, each killed). Cargo.toml and Cargo.lock are unchanged.

After the review fixes (slot judged as granted, the unsent-backlog gate,
the 8 MiB connection window): `cargo fmt --check`, clippy `-D warnings`,
the NE lib tests twice (537 passed, 4 ignored each run), the release build
of the bins and the staging Python tests (118). Six mutants were each
killed: `reusable` on the pool's static limits (the connection drained at
256 opened streams), `reusable` ignoring the pool mode, no gate (80 KiB
unsent), a gate that returns Pending without clearing write readiness
(the writer never woke), a gate 64 times the mark, and a 4 MiB window.
One full-suite run failed the new services test once: the relay logged
its stall before the client read the probe's 200. The test now waits for
that 200. The ignored timing tests were not rerun after these fixes.

**Not executed:** no window ran and nothing installed was touched; the
installed real-relay rerun with the new telemetry is next. B-06 remains
**NO-GO**.

### B-06 S16j-2 IPv6 routed into the tunnel (source only), 22 October

**What v21 showed.** The provider applied `fd00:ae61::1/128` with
`NEIPv6Route.defaultRoute()`, and macOS installed no IPv6 route on the utun.
While Connected there was no unscoped IPv6 default at all (`default_route_v6
none`, before connect en0), the kernel's source lookup failed
(`source_v6_tunnel error:OSError`) and TCP to `fd00:ae61::2` was "host
unreachable": IPv6 was blocked, not tunneled and not shown leaking (no
capture ran). IPv4 (`198.19.255.1/32` point-to-point) got its default. The
/128 and the IPv6 default route date from the first version of
`network_settings`; v21 was the first window to check IPv6. The likely cause,
not yet proven by a window, is the /128: the IPv6 side has no peer and no
on-link prefix. WireGuard's Apple client clamps IPv6 interface prefixes to
/120 for the same reason, and this repo's non-NE utun worker adds `::/0`
itself.

**Changes.**
- `policy::INTERFACE_V6_PREFIX = 120`, checked at compile time by
  `interface_v6_prefix_admitted`: the anchor must be on-link from
  `fd00:ae61::1` and the prefix inside the reserved `fd00:ae61::/32`.
- `network_settings` applies `fd00:ae61::1/120`, keeps the IPv6 and IPv4
  default routes, and sets explicitly empty `excludedRoutes` on both
  families. DNS (`198.19.255.2`, `fd00:ae61::2`, match domains `[""]`, no
  search), MTU, `tunnelRemoteAddress` and `includeAllNetworks` with no
  exclusions are unchanged.
- `policy::native_packet_admitted`, applied by `LeasedPacketBridge::from_native`
  in the packetFlow read loop: a packet to `198.19.255.0/24` or
  `fd00:ae61::/32` is admitted only as UDP or TCP to port 53 on one of the two
  DNS anchors; any other address, port or protocol there (an IPv6 extension
  header included) is dropped before the engine. Every fragment to an anchor
  is dropped, the first one included (IPv4 MF or a non-zero offset, IPv6
  Fragment header): the engine reassembles before decoding, so only the
  whole datagram can be judged, a lone first fragment would only wait out
  reassembly, and passing all fragments would let a reassembled datagram to
  another anchor port reach the relay. DNS to an anchor larger than the MTU
  (rare: large EDNS options, DNS UPDATE) gets no answer; before S16j-2 it was
  reassembled and answered on IPv4. The /120 puts `fd00:ae61::3`-`::ff` on-link, and the default routes
  already sent the whole ranges into the utun; the engine would have
  forwarded each such flow as a literal address to the relay (the relay test
  shows it does when the filter is bypassed). Fake IPs (`198.18.0.0/16`) and
  every other destination pass; a packet the bridge refuses still reaches
  `from_os` and is refused there as before. One visible change: ICMP echo to
  an anchor is dropped, so the anchors no longer answer ping. A utun does
  no neighbour discovery, so nothing else on-link needs ICMPv6 to them.
- `harness/real-relay-window.sh`: `utun_addr_v6` expects `/120`; new rows
  `route_v6_anchor` (the anchor routes through the utun),
  `scoped_phys_v6_default` (info: `<if>:present|absent`) and
  `utun_routes_v6` (info: the utun's `netstat -rn -f inet6` rows, with
  every destination outside the tunnel, link-local and multicast prefixes
  only counted).

**Not done here, for the reason given.**
- The split routes `::/1` and `8000::/1` are the fallback only if a /120
  window still shows `default_route_v6 none` (then v23 under a new name).
- The same refusal inside the shared `aegis-client` packet engine (so the
  Windows and utun-worker paths get it too) is a `shared:` change for that
  lane; the NE drops these packets before the engine.
- IPv6 to the internet (`http6_by_name`, echo6, `whoami6_egress`) needs
  IPv6 egress on relay-host and `relay_ipv6`, `echo_tcp6`, `echo_udp6` and
  `whoami6` in the handoff: fleet-host work in the executor's lane. Until then
  global IPv6 is refused at the relay, not leaked. Answering AAAA with
  NODATA while `relay_ipv6` is absent is left as an engine (shared) option.
- The beta-exit register and the change-and-incident log (both now in the
  evidence archive) were outside this change's paths; their B-06 entries (v21's IPv6 as a
  retained blocked-not-leaked failure) are still to be written.

**Tests.** `network_settings_route_both_families_into_the_tunnel_with_an_on_link_v6_prefix`
(apple.rs: the settings object read back without applying it),
`interface_v6_prefix_is_120_and_puts_the_anchor_on_link_inside_the_reserved_range`,
`native_packets_to_tunnel_local_addresses_other_than_an_anchor_are_dropped`
and `native_packets_to_an_anchor_are_admitted_only_as_udp_or_tcp_to_port_53`
(policy.rs), `relay_dns_to_the_ipv6_anchor_is_answered_through_the_engine`
(A over UDP6 and TCP6 to `[fd00:ae61::2]:53` answered locally with a fake IP
and no relay stream; AAAA upstream through the relay and validated),
`relay_native_tunnel_local_destinations_other_than_anchor_dns_never_reach_the_relay`
(`[fd00:ae61::3]:53`, `[fd00:ae61::2]:54`, `198.19.255.3:53` and others open
no relay stream through `from_native`, `[2001:db8::7]:7` still echoes, and
the same packet through `from_os` does reach the relay), and
the harness tests for `/120`, the anchor route, the scoped default, the
utun routes without addresses and the v21 rows (all still fail).

**Next window (v22).** `LEAK_CAPTURE=1`, owner-attended, under the timing
lock. Required: `utun_addr_v6 fd00:ae61::1/120`, `default_route_v6` and
`route_v6_anchor` on the utun, `source_v6_tunnel fd00:ae61::1`,
`dns_udp6_anchor`/`dns_tcp6_anchor` with 198.18.x, `dns_aaaa_v6_anchor`,
and `no_v6_leak_physical pass` (the baseline IPv6 default was en0, the
captured interface). Expected on en0: fe80 ND/RS/MLD/DHCPv6 control only.

**Not executed:** no window ran and nothing installed was touched. B-06
remains **NO-GO**.

### B-06 S23 provider-epoch certificate renewal (source only), 22 October

Installed on 22 October, the 24 h device certificate of macos-test-1
(not_before 1792585053, not_after 1792671453) expired at 12:17:33 UTC; it
had been due since 04:17:33 UTC (two thirds of its lifetime), but the
provider had no renewal, so every later session was refused and the tunnel
stayed blocked (S17). An already expired identity cannot be renewed (the
library refuses a new Renew request and an Authorize proof once
`not_after` passes), so renewal must happen before expiry.

The provider now renews as the Linux client does, only while ingress is
stopped (`identity_renewal.rs`, `renewal_journal.rs`,
`renewal_exchange.rs`):

- **Due monitor.** The drain timer judges every 5 s (250 ms once forced),
  with no I/O: a live Running session whose admitted certificate is past
  `renewal_due_at` (`nb + (na - nb) * 2 / 3`, the library's formula) plus a
  60 s clock-skew margin (`renewal_attempt_at`, at most a quarter of the
  time left to `not_after`; a forced or journaled renewal does not wait for
  it), whose next attempt is due and whose epoch has no authentication
  backoff in force (`AuthBackoff::auth_until`) is sealed with
  `identity_renewal_due`.
  The S17 loss policy keeps the settings, sets `reasserting` (native
  packets drop) and rebuilds. `EpochPins` now records the admitted window
  with `not_before` (from the held receipt, `HeldIssuance::window`) and the
  epoch's `RenewalState`.
- **Renewal before the capture.** The rebuild factory (which now receives
  a stop probe) and the provider start run `before_capture` after the lost
  session has joined and before the fresh claim. Under the provider tree
  lease (`CapturedRenewalInputs`: the same signed authority, container,
  tree, bundle, public files and bridge, no identity payload descriptors)
  and the protected Store lock it finishes a saved response, reads the
  installed window and journal, and when renewal is due or a request is
  journaled runs one exchange of at most three attempts within 20 s, each
  attempt at most 8 s (so a stalled attempt leaves receipt recovery its
  time), stop polled every 10 ms; at start the stop probe reads the
  provider lifecycle, and a start stopped during the step captures and
  spawns nothing (`identity_renewal_stopped`). Each attempt dials the profile's numeric enrollment
  authority on a socket bound to the epoch's pinned physical interface
  (resolved from the authority before any settings at start), then the
  product outer TLS/ECH and H2 carrier from held bytes
  (`connect_h2_from_held`, `Purpose::Enrollment`) and the pinned inner
  enrollment TLS with aegis-core's restricted policy (ChaCha20-Poly1305 or
  AES-128-GCM, X25519MLKEM768 then X25519). The request is written after
  the challenge is read and before the first request byte, so an unreachable authority
  leaves no journal and the old certificate keeps carrying traffic. Against
  an authority clock that leads ours, a challenge waits at most 3 s for our
  clock before anything is journaled (one it still cannot sign journals
  nothing, `renewal_clock_skew`), and a successor whose signed `not_before`
  is ahead waits at most 3 s before the same full verification.
- **Store update.** The Renew subset of aegis-client's binary-private
  journal, with the same files, bytes, checks and write order: request
  (no clobber), verified response (no clobber), `device.pem` replaced only
  while it is still the predecessor, `identity.json`, the installed facts
  re-verified, `online-completed.json`, then the request and the response
  removed; each write a private temp file, fsync, rename (exclusive where
  no clobber) and directory fsync. After it, the library's own
  `ProtectedOnlineExpectation` must admit the successor under the same
  lock. The next session's capture then admits it (S22) and its ACK picks
  it up, without a provider restart.
- **Failure.** Busy, unavailable, timeout, rejected, recovery_required,
  local_refused or interface_unresolved: 60 s doubling to 15 min, never
  scheduled at or after `not_after`. A fresh authorization the authority
  rejects within the skew margin after the first scheduled attempt (its
  clock may lag ours) is retried after 15 s instead. Without a journal the old certificate
  is captured and traffic resumes; with one the capture is refused with
  `identity_renewal_pending` (recoverable, blocked), since a capture beside
  a journal would be the terminal `identity_journal_pending`.
- **Expired.** A held receipt past `not_after` refuses the session with
  `session_identity_expired` (recoverable, blocked; no longer the terminal
  `session_identity_refused` at first start), and `admission_refusal`
  reports it for a rebuild. The capture (and an import) trusts that window
  only once it equals the held `device.pem`'s own signed validity under the
  device CA the record pins (`identity_custody::verify`); a receipt edited
  to another window stays the terminal `identity_completion_refused`. No
  renewal is attempted; only a Renew request journaled before expiry gets
  receipt recovery, at most every 5 min. The expired gate then refuses each
  rebuild before any capture or lease while the import generation is
  unchanged and the clock is still at or past the judged `not_after`: an
  import or forget (`identity_import::IDENTITY_GENERATION`) or a clock
  corrected back before `not_after` lifts it, so `--import` with a newly
  redeemed identity recovers without a restart.
- **Status.** New XPC verbs: `--cert-status` (read-only: state, window,
  `renew_at`, attempts, last and next attempt, last failure class) and
  `--renew` (identity-verb peer check; `renew_scheduled`, or refused
  `renewal_not_due`, `identity_expired`, `identity_unknown`, `no_epoch`).
  The published epoch state is withdrawn when its start is refused or its
  session joins at stop or failure, so both verbs then answer `no_epoch`.
  Log event `identity_renewal state:<due|start|issued|pending|not_due|
  failed:<class>|expired|stopped|skipped:auth_backoff> attempt:N [next_s:N]`;
  no certificate, key, path or address is logged.

Deviations from the S23 design: the journal and the enrollment client are
NE copies of binary-private aegis-client code (one library implementation
needs `shared:` changes, listed below); the monitor runs from the drain
timer, not a second NSTimer; `status`/`ping` gained no `identity_state`
field (`--cert-status` carries it and `--status` shows the refusal codes);
`--cert-status` without an epoch is refused `no_epoch`.

Shared changes for the merge (not made here): move the online journal
(`device_identity_online.rs` Renew subset) and `Store::save` into the
library (`ProtectedIdentityStore::save`), with the binary delegating; move
the exchange loop of `device_enrollment::perform` into the library; add
`OnlineProfile::from_snapshot`; add `enrollment_tls::Client::from_pem` in
aegis-core (the NE copies its restricted `secure_channel::provider()`
until then); replace the five copies of the due formula with one helper.
aegis-core `sign_proof` refuses a challenge whose `expires_at` exceeds the
signer's `now + CHALLENGE_SECS`, so an authority clock even one integer
second ahead fails the proof (the Linux client too); a bounded tolerance
there is a shared change (the NE waits at most 3 s for its own clock).

**Executed:** `cargo fmt --check`, clippy `-D warnings` (all targets), the
NE lib tests twice (572 passed, 4 ignored each run; 537 before), the
release build of the bins and the staging Python tests (118). The new tests
run the production step against a loopback enrollment authority
(`test_enrollment.rs`: outer TLS, H2, aegis-core's `enrollment_tls`
authority, a real challenge and proof check): not due, due and renewed on
bound sockets, failure with backoff, busy then receipt and authorize
recovery, rejected, lost response, a cut after each of five durable
writes recovered on the next start, expired with and without a journaled
request, the expired gate and import generation, stop, a busy Store, and
a running session sealed for renewal that rebuilds onto the successor.
Each added check was mutant-checked: 29 mutants, 28 killed. The survivor
disables the post-renewal library expectation check, which no fixture can
fail once the journal's own equivalent checks passed (defense in depth).
A review then fixed seven findings (receipt window bound to the signed
certificate, clock-corrected expired gate, restricted inner TLS policy,
stop probe at start, publication withdrawn with its epoch, clock-skew
margin and waits, per-attempt budget), each with a regression test: 27
further mutants, all killed. The start-path stop probe and the
withdrawal call sites in the ObjC provider are not unit-testable; their
pure helpers are.

**Not executed:** nothing installed was touched and no real relay or
enrollment service was contacted. B-06 remains **NO-GO**.

### B-06 S16j-4 four inner handshakes per pooled connection (source only), 22 October

The S16j-1 deferral is now met: relay-host runs
`admission.max_handshakes_per_peer` 32 (handoff
`capacity.max_handshakes_per_peer`) with R2 (aegis-server c7c4cd4b,
deployed as 83b48386: an inner handshake's timeout or lost transport is no
authentication strike; only MissingCertificate, CertificateRejected and
DeviceNotAllowed count).

**Changes.**
- `flow_pool::H_CONN` 2 -> 4; `ESTABLISH_PERMITS` 11 -> 19
  (`POOL_CONNS * H_CONN + ACK_RESERVE`, `ACK_RESERVE` still 3);
  `RELAY_HANDSHAKES_PER_IP` 16 -> 32; `FLOW_OPENS` 24 -> 32 (every flow
  permit and 16 awaiting a status). The compile-time checks
  `ESTABLISH_PERMITS + 2 * HANDSHAKE_SKEW <= RELAY_HANDSHAKES_PER_IP` (23 <=
  32) and `FLOW_OPENS >= flow permits + 16` stand. Stranded handshakes after
  a re-pin now narrow against 32 less the skew.
- `H_CONN < BAN_STRIKES` and `BAN_STRIKES` are gone; the comments give the
  R2 rationale instead. As with `RELAY_SESSIONS_PER_IP`, a relay without R2
  or still at aegis-core's 16 handshakes per peer would see up to 21
  concurrent handshakes of a session (refusing those past 16 after their
  200, `HandshakeCapped`) and, without R2, up to 4 timeout strikes from one
  frozen connection, past the ban at 3. The S16h-8 strike ledger and stall
  fallback are kept: from one ledger entry every connection runs one
  handshake at a time.
- The multi-stream test relay now defaults to relay-host's 32 handshakes
  per peer (`DEPLOYED_HANDSHAKES_PER_PEER`) beside aegis-core's 128
  sessions; its self-test of aegis-core's 16 sets them explicitly, and its
  strike model still counts a fired accept deadline (pre-R2, the
  conservative reading).

**Tests.** Every test that hard-coded 8 flow permits, 11 permits, 24 Opens,
the relay's 16 or `H_CONN` 2 now derives the same check from the new
geometry (`SIBLINGS = H_CONN + 2` keeps a connection known fresh). New
`burst_90_at_170ms_is_faster_at_four_handshakes_per_connection` runs the
90-flow burst at 170 ms against the 32-per-peer relay twice, at the old
geometry and the new one, and requires at most 85 % of the old time
(measured 3.17 s against 5.09 s, 62 %, alone and in the parallel suite),
at most 30 relay handshakes, at most 4 per connection and no strike.
`deployed_relay_geometry_holds_every_live_flow` runs the deployed relay
(32 handshakes, 1024 sessions per peer, 128 streams) and bounds the relay's
handshakes by 30 and each connection's by 4. The ignored timing tests
measure 1.75 s (24 flows, was 2.14 s) and 3.18 s (90 flows, was 5.3-5.5 s).

**Not executed:** no installed window; nothing installed was touched. B-06
remains **NO-GO**.

### B-06 S16k merged into the flow-pool line, and S16l PolicyAcks over a persistent outer H2 connection (source only), 23 October

**Why.** In the v22 window (2026-10-22 20:52 UTC, relay-host, about
170 ms RTT idle) the 3 s PolicyAck lease (grants of 2.1-3.5 s; aegis-core
`RuntimePolicyAck::validate` refuses more than 3000 ms) was lost 8 times in
90 s under the post-connect flow burst. Every PolicyAck needs its own inner
channel, and each was its own pre-warmed dial (TCP, outer TLS with ECH, H2,
inner mTLS), whose setup averaged 473 ms (at most 1061 ms) under load; one
rebuild's first ACK failed at `outer_h2`. S16k (two requests in flight, an
RTT-adaptive lead) survives a round trip of about 1.23 s at 2.1 s grants, so
the per-ACK setup has to leave the critical path.

**S16k merge.** `degree/b06-ackpipe-20261022` (75c829e8) is merged with the
v22 geometry: `FLOW_PERMITS = POOL_CONNS * H_CONN` = 16, `ACK_RESERVE =
PREWARM_SLOTS + ACK_IN_FLIGHT` = 4, `ESTABLISH_PERMITS` = 20 (was 19),
`ESTABLISH_PERMITS + 2 * HANDSHAKE_SKEW` = 24 <= `RELAY_HANDSHAKES_PER_IP`
32, `FLOW_OPENS` 32 >= 16 + 16, and the live cap from
`RELAY_SESSIONS_PER_IP` 1024 less `ACK_SESSIONS` 4 and `LIVE_MARGIN` 5
(119 against a 128-session relay). Each value is a compile-time assertion;
the tests both branches changed check the merged numbers.

**S16l.** aegis-server answers one request per inner channel but serves
every H2 stream as its own secure session, so the session's ACK path keeps
one outer TLS + H2 connection of its own (`ack_conn::AckLink`, a
`flow_pool::PooledConn` dialed with `PooledConn::dial_ack`: bound to the
pinned interface, the same ECH, ALPN and carrier checks, its driver a
`WorkGate` task, a failure judged by the limiter as an ACK-path
establishment). It is apart from the flow pool, so flow data never queues
ahead of an ACK.
- Every PolicyAck still gets its own inner channel, now a stream of that
  connection: carrier request, 200, inner mTLS, PolicyAck, reply. The first
  ACK, both first pre-warms and every re-ACK ride it.
- A pre-warm is a pre-handshaken stream (carrier and inner mTLS done,
  waiting for its PolicyAck). It ages from its carrier request, or, when the
  connection had no live channel then, from when it last had one
  (`ConnLive::aged_from`): the relay's stream inherits that idle deadline
  and its deadline covers mTLS and the request read. `PREWARM_MAX_AGE` 4 s
  keeps it under the 5 s admission timeout. `PREWARM_SLOTS`,
  `ACK_IN_FLIGHT`, the S16k lead, stagger and lease rules are unchanged.
- The connection is dialed under the ACK-path permit of the establishment
  it serves (the first ACK, a pre-warm, a fresh re-ACK), so the ACK path
  never holds more than `ACK_RESERVE` permits; at most
  `LINK_DIALS_PER_REACK` (1) dial runs between two bound requests.
- It takes new streams only while current: not ended (GOAWAY or transport
  end), dialed under the epoch's present pin (S18) and wake generations,
  under `MAX_CONN_AGE` and `MAX_CONN_STREAMS`, with stream room in the
  relay's SETTINGS, and with a live channel within `ACK_IDLE_REUSE` (1 s).
  Otherwise it is let go (`ack_conn lost|goaway|drained`), its channels
  finish on it (a graceful GOAWAY's covered streams included), and the next
  pre-warm redials it at once: with grants of at most 3 s every free slot is
  due at once, and a lost connection's streams end with it. A stream its
  connection's end failed tries once more on the replacement
  (`LINK_TRIES` 2).
- While it is down the ACK path falls back to its own dials
  (`ack_conn fallback`), never once the gate is closed or the epoch
  re-pinned. A request dispatched while one in flight on it has seen no
  sign of its life for `quiet_after(srtt)` (RTT + 250 ms + 50 ms, capped at
  450 ms, 50 ms inside the 500 ms stagger, on every path: 450 ms at 170 ms)
  goes on another TCP connection; the
  connection's stall watchdog, armed by every stream establishing or
  awaiting its ACK on it, closes a frozen connection. Its stall deaths never
  switch the flow pool's fallback.
- Logs: `ack_conn dialed|lost|goaway|drained|fallback`, each at most once
  per 5 s with `held:<n>`; `reack_ok` now names `prewarm|link|fresh`.
- The S16j-3 stop drains it within the stop budget: its driver is a gate
  task, and every early exit drains the gate.

**Tests (loopback; the multi-stream relay behind the 170 ms `TestLink`).**
`provider_session_link_tests`: 60 s of re-ACKs on one TCP connection
(75 renewals, 81 PolicyAcks, `relay.conns()` 1, no fallback); a 90-flow
burst on the flow pool beside it (median renewal 193 ms, about 1.1 RTT;
the ACK connection alone carries every PolicyAck, never an Open; its
handshakes at most 3 of the reserve's 4; the relay's at most 17 of the
session's 22; no strike); a fresh ACK on the connection (557 ms, about 3.3
RTT) against a fresh dial (728 ms, about 4.3 RTT); the connection dropped
mid-run, and its redial's first stream dropped too (fallback, redial within
3 RTT, renewals on the new connection); a graceful then an error GOAWAY
(each redialed, the error one within 3 RTT); a frozen connection (the next
request off it, renewals on dials of their own, the watchdog closes it, it
is redialed); slow ACKs (700 ms) keeping both requests on it; a wake
(drained, the forced re-ACK on a new connection); a re-pin (sealed, nothing
dialed); a stop with pre-warms and flows (within the 2 s budget, the relay
sees it end); a first ACK whose connection cannot come up (fallback, then
the connection from the first bound request). `ack_conn_tests` cover its
rules (one dial under the caller's permit, budget, auth-class refusal,
loss, GOAWAY, wake, re-pin, idle, age, streams, SETTINGS, quiet, watchdog
close without flow fallback, logs), and `provider_session_body` tests the
pre-warm aging, no fallback once closed, foreign held crypto and the
watchdog ending a frozen request or pre-warm. Sessions on the
first-stream-only test relay (`TestRelay::spawn_each`) run the per-dial path
(a test-only `Steps::ack_link` false); production always keeps the
connection. Every new check was mutated and failed a test.

**Residual.** A connection frozen while no request is in flight on it is
noticed only by the next request on it (its watchdog closes it about 2.5 s
later); the request dispatched at least 500 ms after that one leaves it on
any path, the cap at 450 ms keeping the quiet threshold inside the stagger
(on a healthy path slower than about 150 ms that may send it per-dial
before its predecessor's TCP ACK is sampled: an extra dial, not the lease).
A first request that only began after a fresh dial of its own (later than
its due time) may not yet be quiet when the second is dispatched, so both
may then ride a connection that froze under them. Two requests
dispatched together on a path frozen for every connection fail together,
as they did per-dial.

**Not executed:** no installed window; nothing installed was touched; no
notarization. B-06 remains **NO-GO**.

### B-06 S16m v23 residuals: ACK connection "losses", the two lease losses and the cold first flow (source only), 23 October

**Evidence.** The v23 real-relay window (2026-10-23 ~04:08 UTC, relay-host,
macos-test-2; scratchpad `real-window-r12-v23`: `results.tsv`,
`provider.log`, `window.log`) stayed Connected but lost the lease twice
(06:08:18.626 and 06:08:54.291 local, each rebuilt at attempt 1). The
timeline, reconstructed from `provider.log` (`reack_valid_ms` is the grant
measured from the request's own send; `reack_ok <via>_ms` the bare
PolicyAck exchange, logged for renewals 1-5 and every 20th):

- **`ack_conn lost` x3 / `dialed` x3 are teardown, not losses.** Each
  session dialed its ACK connection once (10.985, 19.609, 55.623). Each
  `lost` sits at the very millisecond its session ended: after the flows'
  `flow_open dropped` of the lapsed lease at 18.626, after `reack
  lease_budget_elapsed` at 54.291, and at the window's disconnect at
  09:07.116. In each, the relay join drained the gate, which aborts the
  connection's driver, while pre-warms and requests on it were still
  polled; their failures (`link_inner_tls`, `ack_after_close`,
  `link_carrier`, `request_failed`, `link_stale`) let it go as `lost`. No
  `pool_stall close` appears anywhere (the stall watchdog closed no
  connection; its four `pool_stall ping`s, on flow connections, were
  answered or overtaken by the teardown), no `ack_conn goaway`, no
  `drained` (idle rule, age, streams, SETTINGS, wake, re-pin). The six
  `pool_conn_lost retry` at 54.291 are the same teardown on the flow pool.
- **Lease loss 1 (18.626): ACK round trips of 1.3-2 s in the post-connect
  burst, and one request wasted on a fresh dial.** Grants stayed 2.0-3.0 s
  throughout (aegis-core: 3 s less the time since the relay's 1 s registry
  refresh), so no grant shrank. Renewals 13.416 (exchange 601 ms), 14.356
  (641), 14.952 (546), 15.206 (184) left the lease at about 17.64. At 13.299
  the request dispatched beside the one in flight found the link quiet (514
  ms without a sampled sign of life) and went to a fresh dial
  (`ack_conn fallback`), although the link answered the first one 117 ms
  later; that dial landed only at 15.492 (`reack_valid_ms 4144`, measured
  from before its outer TLS: about 2.2 s) and was superseded, so 13.4-15.5
  ran with one request in flight. From 15.2 to 17.42 nothing renewed: the
  request that landed at 17.423 (grant 2032) had left by 15.86 and was
  superseded; the one at 17.463 (grant 2681, a 1268 ms bare exchange on a
  pre-warmed stream) had left at about 16.21, so the lease ended at about
  16.21 + 2.681 - 0.25 = 18.64, the observed 18.626. Meanwhile every
  connection to the relay was slow (`hs_inner`, `status_budget`,
  `hs_bound`, `pool_wait`, two `pool_stall ping`s at 16.88-17.89, 45-84
  flows waiting): two requests with 2.0 s grants cover round trips up to
  about 1.2 s, not 1.3-2 s.
- **Lease loss 2 (54.291): a stall of the path or the relay for every
  connection; both requests also rode one connection.** The renewal
  at 52.873 (grant 2380) had left at about 54.291 + 0.25 - 2.38 = 52.16;
  `reack_inflight n:2` at 52.833 is the next request leaving. Under S16l
  any inbound byte after a request left counted as its life, so the answer
  to the earlier request, read 40 ms after this one left, kept it "alive"
  for good, and the request after it (about 53.33) rode the same
  connection: this session logged no `ack_conn fallback` at all, whose
  first occurrence is never held back. Neither was answered by 54.29; two
  flow connections went 1.5 s without an inbound byte or a TCP ACK of a
  new byte (`pool_stall ping` 54.028, 54.166; neither can be the ACK
  connection, which read the 52.873 answer). So the flow pool stalled too:
  the cause is the path or the relay, not the connection choice. Under
  S16m the request of about 53.33 goes off the quiet connection to a dial
  of its own (TCP, outer TLS, H2, inner mTLS and PolicyAck, at least 4-5
  RTT on a path stalled then, against about 0.96 s of lease left; loss 1's
  fresh dial took about 2.2 s), and the request of 52.833 is unchanged, so
  S16m is not shown to avert this lapse and no test reproduces it: it
  stays residual.
- **Cold `tcp_echo_v4` (`0/3824/reset`): a pool wait behind the reconnect
  storm.** It started at about 16.790 - 3.824 = 12.97 and was refused
  `pool_wait` at 16.790 (`flow_open pool_wait ms:le5000`, the first
  `flow_refused class:pool_wait`), when less than its establish floor was
  left of its 5 s budget, queued first come first served behind the 45-84
  flows macOS opened after connect. The session's pre-dial looked 0.12 s
  after Running, found flows already waiting (`pool_prewarm busy` x2), and
  the flows' own dials came up probing: at 13.727 `conns:0-2-0 streams:2
  waiting:45`, one stream per connection until the first inner mTLS
  completed, the first open only at 14.770. It is not `status_refused`:
  those seven are the relay's status 1 for other targets, from 45.25 on.
  `tcp_echo_v4_nohc` (10 s timeout, started about 16.8) spanned the first
  lease loss; `http_by_name` (000) and `dns_txt_via_relay` (timed out) ran
  into the second.

**Changes.**
- **Causal liveness for the quiet verdict** (`ack_conn`, `flow_pool`). A
  request in flight on the ACK connection is alive only once the relay's
  TCP acknowledged a byte the connection wrote after the request left
  (`PooledConn::write_mark` at `AckLink::begin`, then
  `PooledConn::acked_beyond`), read when asked (SO_NWRITE against the
  bytes written) rather than at the stall watchdog's next 250 ms sample,
  whose first look after a quiet treats what it finds as a baseline.
  Inbound bytes are no longer evidence (they may have left the relay
  before the request), so in a case like v23 54.29 s the next request
  goes off the connection (which by itself does not avert that lapse; see
  Residual); acknowledged own bytes keep a healthy slow connection's
  second request on it. The socket is read under
  `Liveness::socket`, which the connection's driver task publishes
  (`SocketHeld`) and clears before it lets the socket go, so no read
  outlives the descriptor. `quiet_after` and its 450 ms cap are unchanged.
- **Back on the link once it revives** (`provider_session_body`). A fresh
  re-ACK sent off a quiet ACK connection races its own TCP connect, outer
  TLS, H2 and inner mTLS (`ReackRequest::observe_or`,
  `PreparedCryptoInputs::observe_ack_or`) against that connection's
  revival (`AckLink::revived`, looked at every 20 ms: still the link's
  current connection, the link not closed, and a byte written after the
  quiet request left acknowledged). On revival the dial is dropped, with
  no PolicyAck written, and the request goes back to the monitor
  (`Outcome::Retry`), which dispatches it onto the connection (logged
  `ack_conn revived`, traced `reack_back_on_link`). Once the dial's inner
  mTLS completed (traced `reack_off_link_established`) its PolicyAck is
  written and answered there whatever the connection does: the answer is
  then at most one exchange away, which going back (a resend, the same
  relay time, and a stream if no pre-warm is ready) cannot beat. The one
  `connect_timeout_ms` deadline still covers both phases. A connection
  that never revives (frozen) is never returned to; the dial continues as
  before.
- **Teardown is `closed`, not `lost`** (`ack_conn`). Once the link is
  closed (its gate closed, or the epoch re-pinned), a connection end its
  next look finds or a failed stream of it lets it go as `closed`
  (`ack_conn closed`, `LinkStats::closed`), so a window's `ack_conn lost`
  counts only real losses.
- **The session's ACK proves the flow pool** (`FlowPool::prove_by_session_ack`).
  The session's first PolicyAck was verified on a channel whose inner mTLS
  the relay authenticated, under the wake generation read before its dial:
  S16j-1's "a stream of the session authenticated" already holds before
  the first flow, so the pool starts proven and its first connections take
  `H_CONN` streams at their first 200 instead of probing alone until a
  flow's inner mTLS completes. A wake since, a strike, the fallback or a
  capacity refusal unproves it exactly as before; only an empty pool is
  marked. The pre-dial trigger (Running) is unchanged.

**Tests (loopback; session tests on the multi-stream relay behind the
170 ms `TestLink`).** `ack_conn_tests`:
`inbound_bytes_already_on_their_way_are_no_sign_of_a_later_requests_life`
(an earlier request's answer arriving after a request left, its TCP ACKs
frozen: quiet), `a_requests_own_acknowledged_bytes_show_its_life_before_any_answer`
(no answer for 2 s, no inbound byte, nothing awaiting so no watchdog
sample: not quiet; frozen before its bytes left: quiet),
`a_quiet_connection_revives_once_a_byte_after_its_request_is_acknowledged`,
`a_closed_link_lets_its_connection_go_as_closed_never_lost` (both paths,
socket released, an open link's loss still `lost`, a re-pin revives
nothing). `flow_pool_tests`:
`a_pool_proven_by_its_sessions_ack_ramps_its_first_connection` (present
wake ramps; older wake or a pool already holding a connection probes
alone). Session, each beside 4 MiB bulk echo flows on the flow pool (`bulk_load`,
every byte checked back): `link_request_sent_off_a_quiet_link_comes_back_once_it_shows_life`
(700 ms ACKs, the link's TCP ACKs hidden until a request goes off it,
then shown: back on the link within 3 RTT, no fresh renewal, no failed
attempt, every ACK on connection 0),
`link_slow_acks_beside_bulk_flows_keep_both_requests_on_the_connection`
(no request off the link, none fresh, ACK connection apart from every
flow's), `link_stop_with_streams_establishing_is_no_ack_connection_loss`
(a pre-warm stalled in its inner handshake, then a stop: `closed`, never
`lost`, no strike); `relay_first_flow_after_running_rides_the_session_predial`
now checks the pool proven at Ready.

Mutants, each killed by a named test: quiet judged on the old inbound or
sampled life; `acked_beyond` always false; `acked_now` reading the
watchdog's sample instead of the socket; the `closed` arm removed from
`refresh` and from `failed`; `revived` ignoring the current connection,
the closed link or the acknowledgement; the revival never firing, or
dropping the request instead of retrying it; the body never proving the
pool; `prove_by_session_ack` ignoring a pool that holds a connection, or
doing nothing; `SocketHeld` never releasing the socket; the request's
write mark taken as 0.

**Review fixes (before commit).** Three findings on the uncommitted
S16m, all confirmed:
- *Revival dropped the dial at any stage*, its PolicyAck already written
  or nearly answered included, so on a slow path the redo on the
  connection could land past the lease the dial would have renewed. Now
  the race ends once the dial's inner mTLS completed
  (`observe_ack_or`): the PolicyAck is written and answered on the dial.
  Test `link_request_off_a_quiet_link_keeps_its_dial_once_its_policy_ack_is_written`
  (700 ms ACKs; the link's TCP ACKs hidden until an off-link dial is
  established, then shown: no request both established and went back,
  no failed attempt, a PolicyAck answered on a connection other than the
  ACK connection). Mutant: the exchange raced against revival as before
  (killed: no PolicyAck answered off connection 0). The relay-strike part
  of the finding is not a defect: a dropped dial closes its TCP
  connection, the macOS relay runs R2 (a lost transport is no strike),
  and the ACK path is outside the flow pool's strike ledger by design.
- *Revival was not looked at during the dial's TCP connect*: a delayed
  SYN kept the request (and its ACK permit) on the connect, and a connect
  timeout or error then dropped the renewal although the connection had
  revived. The connect now races the same revival future
  (`Steps::hold_fresh_connect` holds it in tests only). Test
  `link_request_off_a_quiet_link_comes_back_during_its_dials_tcp_connect`
  (every fresh connect held 1.2 s: back on the link within 3 RTT, no
  dial established, no fresh renewal, every ACK on connection 0). Mutant:
  the connect unraced (killed: back after 1.20 s).
- *Loss 2 was claimed fixed without evidence*: the log shows the flow
  pool stalled too (`pool_stall ping` 54.028, 54.166 on flow
  connections), so the lapse was a stall of the path or the relay for
  every connection, which a dial of its own with about 0.96 s left
  cannot beat. Loss 2 is reclassified as residual above and in
  `ack_conn`; no test reproduces it, and none is claimed.

Standard check: fmt clean, Clippy `-D warnings` clean, NE lib tests twice
637 passed + 4 ignored each (was 627; no flake seen), release bins built,
staging Python 120 OK; NE Cargo.toml and every Cargo.lock unchanged. The
loopback kernel acknowledges whatever a userspace link holds, so the TCP
ACK evidence is exercised by hiding and showing ACKs
(`freeze_acks_for_test`, `thaw_acks_for_test`), not by real queueing.

**Residual.** Lease loss 1's main cause stays: the relay or the path got
slow for every connection during the post-connect burst (ACK round trips
of 1.3-2 s against about 1.2 s that two requests with 2.0 s grants
cover); S16m removes only the self-inflicted part (a request wasted on a
2.2 s dial, both requests on one connection). Lease loss 2 stays whole:
a stall of every connection, the flow pool's included, with about 1 s of
lease left; S16m changes which connection the third request takes, not
whether anything is answered in time. A path frozen for every
connection still lapses a 3 s lease. A post-connect storm larger than the
pool's 16 handshakes at this relay's about 1 s per stream can still queue
a first flow past its 5 s budget; the proven pool only removes the
one-stream probe phase.

**Not executed:** no installed window; nothing installed was touched; no
notarization. B-06 remains **NO-GO**.

### B-06 S16n the NE suite single-threaded (source only), 23 October

CI runs the NE lib tests with `--test-threads=1` inside a 15-minute step
that also builds Clippy and the tests. Measured on this Mac at 8af66c3e
(S16m), `nice -n 10`, `--test-threads=1`, per-test times from libtest's
`--report-time`: 637 passed + 4 ignored in **1065 s** (17.8 min). After
S16n, measured the same way: **866 s** (14.4 min; 636 passed, 11 ignored,
one flake below), and 867 s with all 637 passing one change earlier. The
target of 10 minutes is **not** reached: what remains is waits on
production timers and the 170 ms link (`STATUS_BUDGET` 4 s, `HS_WATCHDOG`
2.5 s, `STALL_QUIET`, the relay's 5 s admission and handshake deadlines,
2.75-3 s leases, re-ACK counts per span) whose bounds the tests assert;
the NE crate's tokio has no `test-util` (paused time), the latency link
and relay are real sockets, and Cargo.toml stays unchanged, so none of it
is shortened here. The executor timing lock appeared during part of both
full measurements (these tests sleep; they barely depend on CPU load).

What changed, every test's single-threaded time before and after:

- `close_all` (flow_pool tests): a test's flows end at once instead of
  one RTT apiece after its last check, each still ended as `close` ends it
  and each result checked. `burst_90_at_170ms_is_faster_at_four_handshakes_per_connection`
  39.7 s to 8.9 s (two bursts of 90, each closed after `last` was taken),
  `burst_24` 6.2 to 2.1, and about 0.85 s each in `a_repin_under_exposed_handshakes_is_one_strike_each`
  (4.6 to 3.8), `a_slot_reserved_before_a_strike_never_shares_its_handshake`
  (7.8 to 6.9), `a_stale_relay_deadline_bounds_the_stream_that_freshens_its_connection`
  (9.7 to 9.6), `an_open_never_completes_after_its_flows_connect_deadline`
  (8.9 to 8.0), `goaway_retry_unprocessed` (5.7 to 4.9),
  `handshake_watchdog_prevents_strike` (5.7 to 4.8),
  `hang_target_not_unanswered` (8.0 to 7.1), `no_client_data_after_server_end`
  (4.8 to 4.0), `stall_fallback` (12.9 to 12.2), `stream_only_end_is_unanswered`
  (4.9 to 4.1), `strike_levels_narrow_the_pool` (9.0 to 8.1) and both
  `a_late_200_never_moves_*` (8.6 to 7.7, 7.1 to 6.3).
  `refuse_after_200_gives_h_conn_1` closes this way too (6.1, unchanged).
  Loops whose order is the scenario (one at a time, echo then close) stay
  sequential.
- `no_ping_on_a_healthy_connection` 63.9 s to 36.9 s: one whole cycle of
  its pattern (21 rounds: every burst of three and every 2 s idle the
  5/4 pattern has, and round 20's burst right after an idle), 31 flows
  counted exactly; the minute-long soak
  `no_ping_on_a_healthy_connection_for_a_minute` stays in the suite too.
- `link_sixty_seconds_of_reacks_ride_one_tcp_connection` (61.0 s) stays in
  the suite as a soak; `link_reacks_ride_one_tcp_connection` (16.0 s) runs the
  same checks over 15 s, which spans the 3 s grants, `PREWARM_MAX_AGE`,
  `LINK_LOG_EVERY` and the relay's `ADMISSION_TIMEOUT` at least twice;
  neither span nears `MAX_CONN_STREAMS` or `MAX_CONN_AGE`. Renewals are
  bounded at 2 per 3 s (40 in 60 s; 10 in 15 s, 19 seen, all pre-warmed).
- S16k's pipelined sessions: `pipelined_reacks_keep_1s_round_trips_on_2_1s_grants_ready_for_12s`
  (12.6 s), `pipelined_reacks_keep_round_trips_rising_to_1_5s_on_2_9s_grants_ready_for_16s`
  (16.7 s; 8 s past the rise at 8 s, more round trips than
  `EXCHANGE_WINDOW` holds) and `pipelined_grants_landing_out_of_order_never_move_the_lease_back`
  (30.6 s to 16.7 s), each with S16k's counts in proportion to the span
  (20 packets, 2/3 of a renewal and 1/3 of a pipelined request a second;
  the lease at least the span less 2 s ahead); the three 30 s runs stay
  in the suite as soaks (`..._ready_for_30s`, `..._never_move_the_lease_back_for_30s`).
  Out of order, 12 s left 9 renewals against 8, so it keeps 16 s.
- Bulk flows (`link_request_sent_off_a_quiet_link_comes_back_once_it_shows_life`
  27.5 s to 13.8 s, `link_slow_acks_beside_bulk_flows_keep_both_requests_on_the_connection`
  26.0 s to 12.7 s, `link_stop_with_streams_establishing_is_no_ack_connection_loss`
  4.8 s, unchanged): each flow uploads until the test's window ends (and at
  least 1 MiB), at most four of the relay's 128 KiB stream windows on their
  way, and every byte must come back; S16m's fixed 4 MiB outlasted every
  window by 10 s or more, and without the bound megabytes queued in the
  application's socket drained for 13 s.
- `reack_continuous_packets_for_6s_renew_without_refusal` (6.2 s) and
  `prewarm_keeps_an_installed_like_relay_ready_on_overlapped_channels`
  (12.5 s to 8.5 s, 6 s served) assert their S16 counts in proportion (a
  renewal every 2 s and 25 packets a second; 0.6 renewals and 20 packets a
  second; the lease the span less 3 s ahead); the 12 s and 10 s runs are
  ignored soaks (`reack_continuous_packets_for_12s_renew_without_refusal`,
  `..._on_overlapped_channels_for_10s`). Seen: 7 and 8 renewals against 3.
- `fixture_relay_serves_a_provider_session_end_to_end_until_its_lifetime`
  8.1 s to 4.1 s: a 4 s lifetime; every flow is done at 0.2 s and the
  first re-ACK at 0.9 s on loopback.

Soaks, ignored by default, run alone under `~/.aegis-lab/locks/timing-reviewer_b`:
`cargo test --locked --manifest-path tools/macos/aegis-network-extension/Cargo.toml --target aarch64-apple-darwin --all-features --lib -- --ignored --exact --test-threads=1`
followed by the seven names above (with `burst_24_timing` and
`flow_pool_burst_90_at_170ms`, the two timing tests). They were not run
for S16n.

Mutants, each killed: `close` refusing a clean end (`burst_24` fails in
`close_all`); a bulk upload counting one byte more per chunk (bytes back
differ) or a floor of 64 MiB; the pacing wait without its end-of-echo exit
(`link_stop_with_streams_establishing_is_no_ack_connection_loss` hung, seen
before the fix); a 20-round cycle (28 flows, not 31); `MAX_CONN_STREAMS` 16
(`link_reacks_ride_one_tcp_connection`: the ACK path dialed again within
15 s); 1.9 s round trips on 2.1 s grants (`..._ready_for_12s` lapses); the
proportional counts raised (the 6 s tests, the pipelined lease bound); a
0.5 s fixture lifetime (no re-ACK before it).

Standard check: fmt clean, Clippy `-D warnings` clean, NE lib tests twice
637 passed + 11 ignored each (`--test-threads=2` under the executor lock,
then the default), release bins built, staging Python 120 OK; NE
Cargo.toml and every Cargo.lock unchanged. One flake: the final
single-threaded measurement failed `stall_watchdog_spares_a_connection_whose_uplink_is_backlogged`
once (a PING, `conn.pings()` 1), a test S16n does not touch, with the
The executor timing lock present; it passed alone 5 of 5 and in the flow_pool
module, and in the two other single-threaded full runs.

**Not executed:** no installed window; nothing installed was touched; no
notarization; the soaks. B-06 remains **NO-GO**.

Orchestrator decision (23 Oct): the soaks are not `#[ignore]`d. CI keeps every
test; the macOS CI step's timeout is raised instead (requested from the executor,
45 min). Single-threaded on this Mac the suite measured ~14.4 min without the
soaks; the time with them single-threaded was not measured (with two threads
the whole suite took 558 s).

### B-06 S20a leak attribution after the v24 capture window (source only), 23 October

The v24 `LEAK_CAPTURE=1` window (08:45:25-08:46:03 UTC) failed `leak_proof`
with 180 leaks: 150 `host`, 29 `foreign`, 1 `igmp`. Two header-only reviews
of the retained capture agree: no packet of a connection begun after
Connected left en0. Every Mac-originated TCP/UDP host leak belongs to a socket
that existed before Connected. The last outbound payload to a non-relay peer
was at -2.17 s. Inside the interval, the Mac sent only zero-length TCP
keepalive/ACK segments, two ICMPv6 port-unreachable errors (for a closed QUIC
socket) and two ICMPv6 echo replies to the LAN gateway's own pings. The other
116 host packets are inbound: peer retransmissions, FINs and RSTs that the
Mac no longer answers.

**Product: no change, and why.** The saved profile is already the strictest
Apple allows: `includeAllNetworks=true`, with every exclusion false and
`enforceRoutes` ignored under it. The tunnel routes 0/0 and ::/0. Apple
documents no NEVPNProtocol or NEPacketTunnelProvider call that tears down or
moves other processes' existing sockets. The capture shows that macOS blocks
the data on those sockets, but kernel keepalive timers and ICMP generation
still put packets on en0. A longer wait before Connected would not remove
them: single probes were still seen at +28 s.

Stopping that residue needs a packet-level enforcement layer below the
socket layer. The candidates are an NEFilterPacketProvider (Developer ID
`content-filter-provider-systemextension`) and a root pf anchor. Either one
needs owner action first:
- a new entitlement in both provisioning profiles, with the NEFilterManager
  approval;
- or a privileged helper.

Neither can be proven without an installed `LEAK_CAPTURE` window, and it is
not established that kernel keepalive and ICMP-error output passes through
the filter hook. So this batch changes no Rust source, entitlement or
packaging. `leak_proof` stays a failure for this residue.

**Analyzer (`harness/leak_review.py`).** It now classifies more precisely,
and `pass` is unchanged: it still needs zero leaks and at least one relay
packet, so every packet of this Mac to a non-relay peer while Connected
still fails.
- **Flow table.** A table over the whole capture (before connect, the guards
  and after disconnect) attributes each host leak in `leak_origins`.
  `leak_origins` holds the host origins together with the other classes, so
  the counts sum to `leak_count`. The host origins are:
  - `host_preexisting`: the flow has a packet before `connected_at`.
  - `host_preexisting_inferred`: TCP first seen afterwards in mid-stream,
    with no SYN since the capture began.
  - `host_new_outbound`: a SYN or SYN-ACK at or after `connected_at` (also
    on a reused 5-tuple), or a UDP or ICMP echo flow whose first packet is
    the Mac's.
  - `host_new_inbound`: a peer's SYN or first UDP/echo packet.
  - `host_unattributed`: no flow identity, untimed, or an ICMP error whose
    quote is unreadable or names no captured flow.
- **ICMP errors** take the origin of the flow named in their quoted header.
- **New counts.**
  - `leak_flows` counts distinct flows per origin.
  - `new_outbound_flows` is the fail-loud count of new Mac-initiated flows.
  - `host_outbound` counts the Mac's own host leaks by kind: `tcp_syn`,
    `tcp_data` (an unknown length counts as data), `tcp_keepalive` (zero
    length, later acknowledged by the peer with ack = seq + 1), `tcp_control`,
    `udp`, `dns`, `icmp_error`, `icmp_echo_reply`, `icmp_echo_request`,
    `icmp_other` and `other`.
- **Direction** also uses the tunnel source address and the Mac's Ethernet
  address.
- **Payload lengths** come from the IP/TCP/UDP length fields only. No payload
  byte is read into or written to `leak-review.json`.
- **Summary line.** It adds `new_outbound_flows=`, `preexisting=` and
  `foreign=` after the fields the window already parses.

**v24 re-review (read-only, the capture was not copied).** The
pass/leak/class/family/relay/control counts are identical to the retained
`leak-review.json` (pass=false, 180 leaks):
- `leak_origins`: `host_preexisting` 81, `host_preexisting_inferred` 64,
  `host_new_inbound` 5 (the gateway's three pings and the Mac's two IPv6
  replies), `foreign` 29, `igmp` 1.
- `leak_flows`: 10 preexisting (9 TCP + 1 UDP), 15 inferred, 3 inbound echo
  flows.
- `new_outbound_flows` = 0.
- `host_outbound`: `tcp_keepalive` 27, `tcp_control` 3 (the three port-5228
  probes answered by RST), `icmp_error` 2, `icmp_echo_reply` 2.

**Tests.** Nine new LeakReviewTests on synthetic captures:
- preexisting flows (still failing);
- a SYN inside the interval, at `connected_at` exactly, in the guard, on a
  reused 5-tuple, a SYN-ACK without a SYN, and a peer's SYN;
- mid-stream inference;
- keepalive versus control versus data, including a wrapping sequence
  number, the Mac's own ack field, FIN, and an IPv4 total length of 0;
- UDP and DNS first-packet attribution;
- ICMPv4/ICMPv6 errors by quoted flow, and unreadable quotes;
- gateway echo versus the Mac's own echo, and echo ids;
- Ethernet/tunnel-address direction, and ICMPv6 carried in IPv4;
- the other classes, an untimed record, and a payload marker that never
  reaches the JSON.

The review helper also asserts, for every review, that the origins partition
`leak_count`, that any leak fails `pass`, and that the summary fields are
present. 39 mutants of the new rules were each killed, including a `pass`
that ignores everything but `host_new_outbound`.

Standard check (Rust source unchanged):
- fmt clean; Clippy `-D warnings` clean.
- NE lib tests 644 passed + 4 ignored in runs 1, 3 and 4. Run 2 failed two
  flow_pool timing windows (`handshake_watchdog_prevents_strike`,
  `pooled_writes_wait_while_more_than_notsent_lowat_is_unsent`) with no
  timing lock present; that failure is retained here.
- Release bins built.
- Staging Python 155 OK.
- NE Cargo.toml and every Cargo.lock unchanged.

**Not executed:** no installed window, no sudo, no tcpdump; the real
identity was not touched. B-06 remains **NO-GO**.

### B-06 S20c and S16o: the burst tail, its input drain, and the cold first flow (source only), 23 October

**S20c, the burst tail.** Installed v24 lost the tail of the post-connect
bursts with no flow refusal logged: r15 lost 5 of 24 and 12 of 90 flows, r13
lost 8 of 24. The shared engine keeps four listening sockets per destination
port and tops them up only after its poll, and it answers any further SYN of
the same poll with a RST. The device (`NePacketDevice`) now hands the engine
at most `SYNS_PER_PORT_PER_POLL` (4) SYNs per port per batch. A batch ends at
an empty read or after `ENGINE_BATCH` (256) reads.

**S16o, the input drain under pacing.** The first S20c version held one SYN
and ended the batch on it. That cut the bridge input's drain to about four
SYNs per poll. Meanwhile each admitted SYN queued two more frames behind the
held ones, because the macOS client answers a SYN-ACK with a pure ACK and
then a separate request. About 70 SYNs to one port overflowed the 128-frame
input queue. `WouldBlock` seals the session (`packet_io_failed`), which
drops every flow of the epoch. Now:
- Held SYNs wait in a device-local queue of at most `MAX_HELD_SYNS` (256).
  Past that, a SYN is dropped and the app retransmits it.
- Holding a SYN never ends the batch. Every other packet behind it joins the
  same batch: a held SYN's connection has no later packet yet.
- Each batch first releases up to four held SYNs per port, oldest first.

**S16o, the cold first flow (r13).** r13 lost its session 1.1 s into a cold
pool ramp (`capture_lease_expired`, with the last grant at 28.891 and
`ack_conn fallback` at 29.704). The lost engine had already acknowledged
tcp_echo_v4's request while that flow waited for a pool stream. The app had
nothing left to retransmit, so the rebuilt engine never saw the connection
and the probe hung for its whole 10 s. A lost engine cannot reset its own
flows: its lease has lapsed and its bridge is sealed. So:
- Each device records the TCP flows its engine answered (`Flows`). A RST in
  either direction, or a FIN in both, ends a flow.
- When the device ends, it hands the open ones to the epoch's `FlowLedger`,
  which `EpochPins` holds for every session of the epoch.
- The next session's device resets each orphan towards the app. It sends
  RST|ACK at the sequence number the app expects next, so the app's
  connection fails at once.
- It sends at most `RESETS_PER_BATCH` (8) per batch, and only while its
  output queue holds fewer than `RESET_OUTPUT_ROOM` (32) frames: a full
  output queue seals the bridge. A rebuilt session's output is written only
  after it is swapped in.
- It drops, and does not reset, an orphan whose connection it already serves.
- `flow_orphans_reset n:<sent> left:<pending>` logs counts only. Addresses
  stay in memory.

**S16o, where a stalled re-ACK was.** When the lease runs out under re-ACKs
in flight, each one is now reported once. The report comes from its own
lease-elapsed arm, or from the monitor exit, whichever sees the lapse first:
- `reack_stalled <stage>_ms:<n> bound_ms:<n>` for an attempt, where the
  stage is one of:
  - `permit`: waiting for an ACK-path permit.
  - `link_conn`: waiting for the ACK connection.
  - `link_request`: on a fresh stream of it; the carrier 200, the inner mTLS
    and the PolicyAck.
  - `dial`: its own dial's TCP connect.
  - `dial_exchange`: on its own dial; the outer TLS, H2, the carrier, the
    inner mTLS and the PolicyAck.
  - `prewarm_request`: on a pre-warmed channel.
- `reack_stalled waiting_ms:<n>` for a request held for a channel still
  opening.

**Tests (NE lib).**
- Burst, split replies: `split_replies_to_a_burst_of_{90,120}_never_overflow_the_bridge_input`
  (every refusal of the bridge input counted, never sealed, all echoed).
- Device pacing: `device_holds_the_fifth_syn_of_a_port_for_the_next_batch_in_order`
  (rewritten for the new order) and
  `held_syns_are_released_per_port_per_batch_and_bounded`.
- Orphans, end to end through two real engines on one ledger:
  `a_lost_engines_answered_flows_are_reset_by_the_next_session`. Two answered
  flows are reset at the exact sequence and ack numbers, with valid
  checksums. The flow the app reset is not.
- Orphans, unit tests:
  - `tracked_flows_follow_sequence_numbers_and_end_on_reset_or_both_fins`,
    including a wrapping sequence number;
  - `an_ipv6_orphan_reset_is_a_valid_segment_to_the_app`;
  - `orphan_resets_are_paced_per_batch_and_by_output_room`;
  - `an_orphan_the_next_engine_serves_is_not_reset`.
- Stalled re-ACKs:
  - `reack_stage_reports_once_on_a_stable_line`;
  - `reack_stalled_requests_name_their_stage_when_the_lease_runs_out`: every
    re-ACK held, so the request on a pre-warmed channel is reported, once.
- At 170 ms: `link_lease_is_renewed_through_a_cold_pool_ramp_burst_and_ack_connection_loss`.
  90 flows start right after Ready on a cold pool, and the ACK connection is
  dropped 300 ms into the ramp. The lease always has time left, at least
  five renewals land, nothing seals and nothing is reported stalled.

**Mutants.** Each was killed:
- the old end-the-batch hold (both split-reply tests failed with input
  refusals);
- the ledger not handed to the engine, or not filled on drop;
- an app RST that does not end the flow;
- the engine sequence number not advanced;
- no output-room check, or no per-batch bound;
- an orphan the engine serves still reset;
- unbounded held SYNs;
- the stage report removed, or not once;
- the pre-warm stage never entered;
- renewals stopped after two (the 170 ms test);
- the IPv4 header-length guard.

The monitor-exit report alone, removed, failed its test in 3 of 4 runs; in
the rest the attempt's own arm reported first. Before the monitor exits
reported, the stalled test failed in 3 of 6 runs with nothing reported: the
packet path sealed on the lapsed lease before either arm ran. That is why
the monitor exits now report too.

Standard check, with the executor timing lock present (`-j 2`,
`--test-threads=2`):
- fmt clean; Clippy `-D warnings` clean.
- NE lib tests 662 passed + 4 ignored, twice. The baseline was 644 at
  43512388, and 651 with the first S20c version.
- Release bins built.
- Staging Python 155 OK.
- NE Cargo.toml and every Cargo.lock unchanged.

**Not executed:** no installed window, no sudo, no tcpdump, and the real
identity was not touched. The S16o resets, the drain and the stage lines
are proven on loopback only. B-06 remains **NO-GO**.

### B-06 S20b leak guard: a packet filter beside the tunnel (source only), 23 October

The S20 window failed on kernel residue of sockets opened before Connected
(keepalives, ICMPv6 errors and echo replies, peer retransmissions). No
tunnel API closes other processes' sockets, so the owner chose option A: an
`NEFilterPacketProvider` in the existing system extension
`dev.aegis.macos.PacketTunnel`, next to the packet tunnel provider.

**Developer portal: nothing to change.** Both installed r2 profiles ("AEGIS
macOS Developer ID 20261013 r2" and "AEGIS PacketTunnel Developer ID
20261013 r2", valid until 2044-10-08) already list
`content-filter-provider-systemextension` beside
`packet-tunnel-provider-systemextension` (decoded with `security cms -D`).
Do not regenerate them and do not add an App ID: TN3134 allows a packet
filter only as a system extension, Developer ID included. To look anyway:
developer.apple.com/account, Certificates, IDs & Profiles, Identifiers,
`dev.aegis.macos` and `dev.aegis.macos.PacketTunnel`: the Network Extensions
capability is ticked. The only hands-on step is one click on **Allow** in
macOS's "AEGIS would like to filter network content" alert at the first
`aegis-ne-host --enable-filter`. What changes on the signing side is in Git:
both committed entitlement files gain the content-filter value, and the
Info.plist change needs a new bundle version (v25), installed through the
S11 replacement path.

**Provider process (`src/leak_guard.rs`, `src/filter_provider.rs`).**
- Both providers run in one process (Apple DTS), so the filter reads a
  process-global gate of atomics only: a seqlock over the arm token, the
  relay endpoint, the enrollment authority endpoint and the UDP flag. The
  gate issues a new token at every arm (process-unique, never repeated),
  and only that token opens it: every provider instance restarts its epoch
  generations at 1, so a generation cannot key a process-wide gate.
  A read that stays torn for three attempts is Guarding with nothing
  allowed but link control. The process starts Open.
- `sessionChanged` arms the gate for epoch `g` just before
  `setTunnelNetworkSettings`, so Applying, Running and Reasserting are all
  guarded. `complete_stop` opens it only once that epoch has joined and
  stopped; a failed running epoch stays guarded until Apple's stop joins,
  and the late join of an older epoch, of this instance or of an earlier
  provider instance, never opens a newer arm. A start refused before its
  settings never arms.
- The endpoints come from the session itself: `run_prepared` records the
  one pinned relay `SocketAddr` and the held profile's numeric
  `enrollment.authority_server` (`renewal_exchange::authority_address`) in
  the epoch pins before its first dial. UDP to the relay stays refused: the
  carrier is TCP only.
- `AegisFilterPacketProvider` sets `packetHandler` with `msg_send!` (the
  binding is missing from objc2-network-extension 0.3.2) and reads the
  interface name with `nw_interface_get_name`. The block captures nothing;
  a panic drops the packet. No allocation, lock, log or Objective-C message
  happens per packet (a counting-allocator test checks it).
- Rules on a physical (Guarded) interface; `utun<n>`, `ipsec<n>` and
  `lo<n>` are allowed, every other name and a missing one are guarded:
  - framing: Ethernet (one 802.1Q tag) when consistent, else raw IP of
    exact length, else drop; plausible ARP and EAPOL are link control;
    plausible ARP or EAPOL that is also an exact raw IP packet (a raw
    source address such as 136.142.1.5 reads as the EAPOL ethertype and
    header) is judged as that IP packet, never as link control;
  - TCP only to or from the relay or authority `IP:port`;
  - DHCPv4 68->67 out and 67->68 in, DHCPv6 546->547 out and 547->546 in;
  - IPv6 ND (133-137) with hop limit 255, MLD (130-132, 143) with hop limit
    1 from `fe80::/10` or `::`;
  - inbound ICMPv4 3/11 and ICMPv6 1-4 only when they quote our relay or
    authority flow (PMTU discovery keeps working);
  - non-first fragments only for the relay or authority address pair;
  - everything else drops by reason: `tcp_out`, `tcp_in`, `udp`, `mdns`,
    `icmp4_out`, `icmp4_in`, `icmp6_echo`, `icmp6_error`, `icmp6_other`,
    `igmp`, `other_proto`, `fragment`, `non_ip`, `malformed`.
  Direction Any allows when either orientation would.
- Counters per reason sit on their own cache lines. The drain timer logs
  `filter_counters_state` and `filter_counters` lines at most every 10 s
  and only when they changed, plus once when an epoch's guard opens. The
  lines carry stable tokens and counts only, never an address.

**XPC and host.**
- New read-only verb `filter-status`: attached, pid match, mode, arm
  token (`armed_token`), which endpoints are armed, and every counter.
- `aegis-ne-host --filter-status | --enable-filter | --disable-filter |
  --remove-filter` (`src/filter_manager.rs`, outcomes in `host_lifecycle`):
  - enable saves the reviewed configuration (`filterPackets=true`,
    `filterSockets=false`, packet provider `dev.aegis.macos.PacketTunnel`,
    no data provider, server or organization, grade Firewall, description
    "AEGIS leak guard", enabled), reloads it and checks every field;
  - status reads the configuration and, only when it is exact and enabled,
    the provider's `filter-status`;
  - each prints one `filter_result=NAME exit_code=N ...` line (and
    `--filter-status`, when the provider answers, the provider's JSON
    reply on a second line). Exits: 0 ok,
    30 not configured, 31 disabled, 32 field mismatch, 33 not attached, 34
    failed, 35 permission denied (the Allow was declined), 36 timeout, 37
    removal incomplete, 69 provider unavailable, 2 usage. Any operand is
    `filter_operand_refused`. Enable is bounded at 120 s (the owner's
    Allow), the others at 30 s.
- Tunnel start does not depend on the filter: with the filter disabled in
  System Settings the tunnel works without the guard, and `--filter-status`
  says so (31 disabled, 30 removed; 33 not attached and 69 provider
  unavailable only for an enabled filter).

**Packaging and scripts.**
- `assemble-unsigned.py`: `NEProviderClasses` gains
  `com.apple.networkextension.filter-packet: AegisFilterPacketProvider`;
  the usage description mentions the guard; review entitlements list both
  values. `pipeline.py` expects exactly
  `[content-filter-provider-systemextension,
  packet-tunnel-provider-systemextension]` for both roles, and the profile
  must authorize both. New `filter-outcome` maps the host's exit and line.
- `install-app.sh --enable-filter` (with `--activate` or
  `--activate-installed`) runs the bounded host `--enable-filter` after a
  completed activation and records the `enable-filter` stage. When the
  activation is still pending (reboot or approval), the printed follow-up
  command keeps `--enable-filter` (with a receipt) or names the host's
  `--enable-filter` as the second step (without one).
- `uninstall-app.sh`: new `remove-filter` and `verify-filter-absent` stages
  after `remove-profile` and before the forget and the deactivation. A
  parse-only probe (`--remove-filter capability-probe`) separates the S20b
  parser (`filter_operand_refused`) from an older host (`unknown_command`,
  recorded as `filter_removal=unsupported_by_host`, accepted only below
  CFBundleVersion 25). A failed removal or a filter still configured stops
  the run before anything is forgotten.
- `harness/real-relay-window.sh`: reads `--filter-status` before anything
  connects (kept in `filter-status-before.txt`) and records a
  `filter_preflight` row; after the disconnect it records
  `filter_counters_after`. With `FILTER_REQUIRED=1`, the default when
  `LEAK_CAPTURE=1`, a filter that is not configured, enabled and attached
  refuses the window before the capture or the connect.

**Open owner decisions (nothing weakened silently).**
- The S20 criterion counts inbound peer packets and foreign LAN frames as
  leaks. If the en0 BPF tap sits before the filter, no host mechanism can
  keep those out of the capture. Judging outbound emission with a planted
  positive control (proposed in the design) needs the owner's approval;
  `leak_review.py` is unchanged here.
- Apple guarantees TCP and UDP to packet filters; ICMP presentation is
  unproven. The counters (`drop_icmp6_echo` with a gateway ping) settle it.
- Filter permanently enabled (simple; per-packet cost with the VPN off and
  the Thunderbolt-bridge issue FB21256925) versus only around Connect.
- Relay traffic is allowed on any guarded interface, not only the pinned
  one, so the S18 re-pin needs no coordination; awdl, llw and bridge
  interfaces are dropped while guarding.
- Known: captive-portal sign-in needs a disconnect while guarding.

**Tests.**
- `leak_guard_tests.rs`, 26 tests on synthetic frames: Open allows
  everything uncounted; tunnel and loopback names; non-relay TCP (SYN,
  data, keepalive, RST, FIN) both ways, IPv4 and IPv6; relay and authority
  endpoint, port and orientation; UDP gated by the carrier; DHCPv4/v6
  directions; ND and MLD hop limits and sources; ICMP errors quoting the
  relay versus echo, other flows and the wrong IP version; fragments;
  the bounded extension walk; Ethernet, 802.1Q and exact raw IP framing;
  ARP/EAPOL plausibility; direction Any; generation-bound arm and disarm;
  readers under two concurrent writers never see a mixed endpoint and a
  torn read fails closed; counters; no allocation per packet; 20 000
  random frames and every prefix and single-byte change never panic.
- 98 mutants of the verdict rules and the gate were run on a standalone
  build of the module: 96 killed (one of them by failing to build). The
  Open fast path in `filter_packet` survives as an equivalent mutant (the
  verdict is the same uncounted Allow), and one no longer applies (disarm
  stopped clearing the endpoints, which an Open snapshot never reads). The
  first pass left 13 more survivors; each got a test and was then killed.
- apple.rs: both classes registered before system-extension mode, the
  gate armed with the recorded endpoints (fail closed without them), opened
  only at its own stopped epoch's join, counter log throttle. path_watch: a
  real session records its relay and the profile's authority. XPC
  `filter-status` codec and refusals. host_lifecycle: parsing, exit codes,
  readback mismatches, status and error outcomes. 22 mutants of these were
  each killed in the crate.
- Python: product Info.plist classes, both NE values in committed and
  review entitlements, check-committed/diff-signed refusals for a missing,
  extra or reordered value, a profile without the content filter refused,
  `filter-outcome` bound to the Rust exit codes, install `--enable-filter`
  (after a completed or late activation, refused without one, each failure
  recorded), uninstall filter removal and verification ordering, failures
  and the old-host path, and the window's filter preflight and refusal.
  23 mutants of the shell and pipeline gates were each killed (6 only
  after the tests they exposed were added).

Standard check (HEAD 43512388 plus this uncommitted change; a
`timing-reviewer_a` lock was present, so builds ran with `-j 2` and tests with
`--test-threads=2`):
- fmt clean; Clippy `-D warnings` clean.
- NE lib tests 682 passed + 4 ignored, twice. An earlier run of the same
  batch (before one more test was added) failed the known timing-flaky
  `flow_pool::tests::handshake_watchdog_prevents_strike` once (680 passed,
  1 failed) and passed on the next run; that failure is retained here.
- Release bins built: `aegis-ne-host` sha256
  39cf28a4ab0b1af7e954493fcdef57c13b0dbd14e15529d71ad907fb8b9322b0,
  `aegis-ne-provider` sha256
  92b51a78c536f2a8724422126bbe68b75307ceab4a1ba4777281fa98543b7dbd.
- Staging Python 165 OK.
- NE Cargo.toml and every Cargo.lock unchanged; no new crate or feature.

**Not executed:** no installed app, no filter or VPN configuration saved,
no sudo, tcpdump or notarytool; the real identity was not touched. The
planted keepalive positive control and the outbound/inbound criterion in
`leak_review.py` wait for the owner's decision. B-06 remains **NO-GO**.

### B-06 v25 merge integration: S16o, owner modes and docs on the S20b line (source only), 23 October

The flow-pool line (S20b, 7edb7014) merged, in this order,
`degree/b06-burst-20261023` (S20c/S16o, a27fe11e),
`degree/b06-owner-20261023` (SLEEP=1 and IFSWITCH=1 window modes,
3dc83d2c) and `degree/b06-docs-20261023` (macOS docs, f07c9df0).

- `provider_session_body.rs`: the epoch pins keep both the S20b `guard`
  endpoints and the S16o `flows` ledger.
- `harness/real-relay-window.sh`: the S20b `--filter-status` preflight
  (refusal with `FILTER_REQUIRED=1`) runs before every mode's preflight,
  so `SLEEP=1` and `IFSWITCH=1` keep it; after the disconnect the owner
  modes' `disconnect_v6_route` (switched or no IPv6 default accepted) is
  followed by the S20b `filter_counters_after` row.
- The S16o RST|ACK resets go to the app on the utun, which the S20b verdict
  always allows (R1, tunnel interface). New test
  `orphan_resets_to_the_app_pass_the_armed_leak_guard_on_the_tunnel`: with
  the gate armed, IPv4 and IPv6 orphan resets are allowed on `utun0` and
  `utun4` in every direction and dropped on `en0`.
- `docs/platforms/macos/`: install-and-enable documents the S20b Allow
  prompt, `--enable-filter`, `--filter-status`, `--disable-filter`,
  `--remove-filter`, their exit codes and `install-app.sh --enable-filter`;
  known-limits gains the filter's conditions and open decisions.

Standard check (`timing-reviewer_a` lock present: `-j 2`, `--test-threads=2`):
fmt clean; Clippy `-D warnings` clean; NE lib tests 705 passed + 4 ignored,
twice (S20b 686 + 4, S16o adds 18, this merge 1); release bins built,
`aegis-ne-host` sha256
eee0503d5c95d3c9674fdbf775aae37e32651b1ff6cc88c71c55cd5194b44c6f,
`aegis-ne-provider` sha256
c02e78dbb7a804674429375db5080b0fe2a30faa64f4819ced4cc6d66d78a84f; staging
Python 183 OK (S20b 166, owner modes add 17). NE Cargo.toml and every
Cargo.lock unchanged.

**Not executed:** no installed app, window, sudo or notarytool. B-06
remains **NO-GO**.

### B-06 v25 merge review findings: filter docs bound to the host outcomes (source only), 23 October

Four confirmed low-severity documentation findings on 1ec3f4b0, fixed:

- known-limits said a disabled or removed filter makes `--filter-status`
  exit "31 or 33". A removed (or never saved) configuration reads back
  `configured=false` and exits 30 `not_configured`, as `uninstall-app.sh`
  expects; a disabled one always exits 31 `disabled`, because the host asks
  the provider only about an exact, enabled configuration. 33
  `not_attached` (not attached, or refused) and 69 `provider_unavailable`
  (no XPC reply) arise only with an enabled filter. known-limits,
  install-and-enable (now a per-state table) and this guide's S20b section
  say so.
- install-and-enable said every filter verb prints one line. When the
  provider answers, `--filter-status` prints a second line, the provider's
  JSON `filter-status` reply (armed flags and every per-reason counter,
  plus the non-verdict `torn_snapshot`, never an address); the first line's
  `dropped=`/`allowed=` are the sums of the `drop_*`/`allow_*` counters.
- The entrypoint notes (`src/bin/README.md`) that install-and-enable points
  to for exit codes had no S20b entry: it now lists the four filter verbs,
  their 120 s / 30 s bounds and codes 0, 2, 30-37 and 69.

New test `host_lifecycle::tests::filter_docs_match_the_host_filter_outcomes_per_state`
derives each state's outcome from `enable_outcome`/`status_outcome`, the
reply keys from `encode_reply` and the codes from `FilterOutcome`, and
requires the docs to state them. Mutants killed (each restored): the old
"31 or 33" wording; a wrong code in the removed row; the second-line
sentence removed; a reply key omitted; the S20b entry renamed; code 33
missing from it; `EXIT_FILTER_NOT_CONFIGURED` changed to 38;
`FILTER_ENABLE_SECS` changed to 90.

Standard check (`timing-reviewer_a` lock present: `-j 2`, `--test-threads=2`):
fmt clean; Clippy `-D warnings` clean; NE lib tests 706 passed + 4 ignored,
twice (merge 705 + this test); release bins unchanged (`aegis-ne-host`
eee0503d…b44c6f, `aegis-ne-provider` c02e78db…a84f); staging Python 183
OK. NE Cargo.toml and every Cargo.lock unchanged.

**Not executed:** no installed app, window, sudo or notarytool. B-06
remains **NO-GO**.

### B-06 security audit fixes (source only), 23 October

Three confirmed findings of the B-06 security audit are fixed in source.
Nothing was installed, notarized or run against the installed app, and no
real identity was touched. B-06 remains **NO-GO**.

**1. Identity changes need an administrator at the prompt (high).** Before
this change, `import`, `forget-identity` and `renew` were authorized only by
the XPC peer requirement and the peer euid (console user, admin group). Any
process running as the console admin could exec the signed host. It could
then commit a self-consistent tree pointing at its own relay, CA and DNS, or
silently destroy the identity. These verbs now also carry an
`AuthorizationExternalForm` under the XPC key `authorization`
(`identity_import::authorization`, module file
`src/identity_authorization.rs`).

- Host: a fresh `AuthorizationRef` per run. The host registers the right
  `dev.aegis.macos.identity-import` when it is absent (`config.add.` allows
  that without a prompt). It then calls `AuthorizationCopyRights` with
  interaction allowed for that right, which shows the system administrator
  prompt (password or Touch ID). The prompt is bounded at 120 s (watchdog
  exit 67). The reference stays alive until the reply arrives, and its rights
  are destroyed afterwards.
- Registered rule: `class=user`, `group=admin`, `shared=false`,
  `authenticate-user=true`, `allow-root=false`, `session-owner=false`,
  `timeout=30`.
  - The credential lives only in this one reference and is never shared, so
    every host run prompts again.
  - The timeout is 30 s, not the 0 the audit suggested. authd judges a
    credential's age on every evaluation, so with 0 the provider's check
    would always find the host's fresh credential expired. Re-prompting
    comes from the non-shared rule and the fresh reference, not from the
    timeout.
- Provider: the euid check runs first (unchanged). Then
  `AuthorizationGate::admit`:
  - a missing form is refused (`identity_authorization_missing`);
  - a malformed or all-zero form is refused
    (`identity_authorization_malformed`);
  - a form presented before is refused (`identity_authorization_replayed`).
    The gate remembers up to 1024 SHA-256 digests, never the forms
    themselves. A form is spent by its first presentation, whether or not it
    is admitted.
  - `NativeVerifier` then checks that the registered rule is at least as
    strict as the one above (`right_admissible`). A shared, allow-root,
    session-owner, delegating (`rule`, `k-of-n`, `mechanisms`, `entitled*`)
    or long-lived rule is refused. Because anyone may add a missing right,
    the root provider rewrites an absent or weakened rule (root needs no
    authentication for `config.modify.`) and refuses that one request with
    `identity_authorization_right_repaired`.
  - It then runs `AuthorizationCreateFromExternalForm` and
    `AuthorizationCopyRights` for the same right without interaction, and
    destroys the rights. A form with no live credential is refused as
    `identity_authorization_expired`; any other failure is
    `identity_authorization_denied` or `identity_authorization_invalid`.
  - Only then is the payload read or anything changed.
- Wire shapes:
  - `forget-identity` and `renew`: exactly `frame` and `authorization`.
  - `import`: `frame`, `authorization`, `manifest` and the files (`3 + n`
    keys).
  - Read-only verbs (`ping`, `status`, `profile-terms`, `cert-status`) still
    accept only `frame`, and an `authorization` key on them is
    `envelope_shape`.
  - `query_provider` refuses the identity verbs
    (`identity_authorization_required`); the host uses
    `query_provider_authorized` / `query_provider_import`.
  - The XPC peer code-signing requirements are unchanged.
- Installed use: `--import`, `--forget-identity` and `--renew` now prompt
  for an administrator password every time. New host exit 67
  (`EXIT_AUTHORIZATION_REFUSED`) means the prompt was cancelled, denied or
  unanswered, or Authorization Services was unavailable. In that case
  nothing was sent. For `--import`, the line is
  `import_result=not_sent ... source=kept`.
- Harness changes:
  - `packaging/uninstall-app.sh` gives the forget a 150 s watchdog and
    announces each prompt. Every `session_live` retry prompts again. Exit 67
    stops the uninstall before deactivation.
  - `harness/uninstall-reinstall-window.sh` gives the import 150 s and the
    uninstall 1200 s, and states that both runs are owner-attended.
  - Neither script answers, skips or works around the prompt.
- Residual (not fixed here):
  - The audit's optional bundle anchoring is not implemented: an
    administrator who approves can still import any self-consistent tree.
    That would mean a signature over `bundle.json` and the CA PEMs against a
    key compiled into the provider.
  - Whether the sandboxed system extension may reach authd is not yet
    verified on an installed build. If it cannot, every identity verb is
    refused (fail-closed), and an owner-attended installed window must
    check this. (v29, 26 October: it cannot obtain an AEGIS right at all,
    so every identity verb is refused; see S21j (v30) below.)
  - A same-user process can still show the genuine prompt and hope the
    owner approves it.

**2. A full packet queue is backpressure (medium).**
- `PacketBridge::engine_send` now returns `WouldBlock` on a full output
  queue without stopping the bridge. The shared engine already drops and
  counts that packet.
- `LeasedPacketBridge::from_native` drops a packet that meets a full input
  queue (`Ok(false)`), so `with_live_session` no longer seals the session
  with `packet_io_failed`.
- Both directions are counted (`dropped_inbound`, `dropped_outbound`). A
  drop is logged as `packet_queue_full_drop <direction> dropped:<n>` at the
  1st, 2nd, 4th, 8th ... drop only.
- An expired or revoked lease, an owner stop and an invalid packet still
  seal.
- The old test that sealed on outbound saturation now seals on an invalid
  outbound packet.
- `reack_queue_overflow_burst_drops_packets_and_stays_ready` overflows both
  queues of a Ready session (8 × 128 packets each way). The excess is
  dropped and counted, and the session stays Ready, unsealed and unrevoked
  for 400 ms; a genuine stop still ends it.

**3. `profile-terms` cannot hold off import or forget (low).**
- The unauthenticated terms capture (`capture_terms_claim`) now takes a
  transient read lease of the provider tree gate instead of a session
  lease.
- Import and forget still refuse at once while a session or renewal capture
  holds the gate (`session_live`).
- For read leases they now wait. New readers wait behind them
  (writer-preferring), so a flood of readers cannot keep the gate busy. The
  wait is bounded at `READER_DRAIN` (2 s); a reader still held after that
  is refused as `tree_busy`, never `session_live`.
- `provider_xpc_profile_terms_flood_cannot_hold_off_import_or_forget` runs
  four looping terms peers. Import and forget both succeed within the
  drain bound plus 1 s.

**Tests and mutants.**
- 18 new lib tests (gate, rule admission, CF round trip, read-only
  system-rule parsing, non-interactive native refusal, XPC envelope and
  replay, host request shape, bridge backpressure, the session burst, the
  tree gate and the flood) and one new uninstall Python case (host exit
  67).
- The native authorization tests talk to authd without interaction. They
  never prompt and never write the authorization database. authd answers
  `errAuthorizationInternal` to a test binary below `~/Documents`, a
  TCC-protected folder, so there those tests report it and skip. They were
  also run from a copy of the test binary outside the protected folder.
- 23 Rust mutants of the new checks were each killed. The native
  "no credential admitted" mutant was killed from the copy outside
  `~/Documents`. The Python mutant that drops the uninstall exit-67 stop
  was also killed. One gap remains: the native `capture_terms_claim` lease
  kind needs a signed claim, so it is covered only through its test twin.

**Review follow-up (two low findings, both fixed).**
- The host writes `administrator approval required for this identity
  change; ...` as the first stderr line of every `--import`,
  `--forget-identity` and `--renew` run. `uninstall-app.sh` and
  `uninstall-reinstall-window.sh` built failure details from the first
  stderr line, so a 65 or 69 after approval (for example `provider_refused
  identity_authorization_right_repaired`, or `xpc_connection_invalid`) was
  reported as the banner. Both scripts' `first_err` now skips that banner
  line (`APPROVAL_BANNER`), and the fake hosts write it first on every
  forget and import path, as the real host does. New checks: the 69
  failure detail, the `--identity-unverified` stage detail, the window's
  `identity_import` row naming the refusal and not the banner, and a
  sync test binding both scripts' prefix to the banner literal in
  `src/bin/host.rs` (and `PROMPT_TIMEOUT_SECS`) and to the fake host.
  Six mutants were each killed: either script back to `head -n 1`, either
  prefix changed, the host banner changed, `tail -n 1` in place of the
  filter.
- The `LeasedPacketBridge::lease_elapsed` doc comment still listed outbound
  saturation as a mid-lease seal cause. It now names an invalid outbound
  packet and says a full queue is backpressure and never seals. Comment
  only; `outbound_saturation_drops_and_counts_without_sealing` and
  `lease_elapsed_is_judged_on_time_and_revocation_grants_nothing` already
  assert the behaviour.

**Standard check** (no timing lock was present for these runs):
- fmt clean; Clippy `-D warnings` clean.
- NE lib tests 662 passed + 4 ignored, twice (baseline 644 + 4).
- Release bins built.
- Staging Python 155 OK; the new exit-67 case is a subtest.
- NE Cargo.toml and every Cargo.lock unchanged.

**Review follow-up Standard check** (the executor's `timing-reviewer_a` lock was
present, so `-j 2` and `--test-threads=2`):
- fmt clean; Clippy `-D warnings` clean; release bins built.
- NE lib tests 662 passed + 4 ignored, twice (baseline 662 + 4, twice).
  Three earlier full runs failed one test each,
  `pooled_relay_self_test_idles_out_only_after_the_last_authenticated_stream`
  (idle close 5.24 s against its 4.9-5.1 s bound); two of them ran beside
  two full Python suites and the executor's timing run. That test and the relay
  pool are unchanged here (the only Rust change is a doc comment); it
  passed three times alone and in both accepted full runs.
- Staging Python 156 OK (baseline 155; one new test, the rest subtests
  and assertions).
- NE Cargo.toml and every Cargo.lock unchanged.

**Not executed:** no installed window, no prompt, no notarization, no
sudo, no write to the authorization database; the real identity was not
touched.

### B-06 v26: the v25 line merged into the audit fixes (source only), 23 October

`degree/b06-flowpool-20261021` (v25: S20b packet filter, S16o SYN pacing
and orphan resets, SLEEP/IFSWITCH harness modes, docs) is merged into the
audit branch (merge `14e8dbdb`). Both sides are kept. Nothing was
installed, notarized or run against the installed app; no prompt was
answered and nothing was written to the authorization database.

**Integration fixes.**
- **Orphan resets on a full output queue.** S16o wrote its resets with
  `engine_send(&reset)?`. Since the audit a full output queue returns
  `WouldBlock` (dropped and counted) instead of sealing. The `?` would
  carry that `WouldBlock` out of the device's `receive`, and the shared
  engine ends its session on any `receive` error. `send_resets` now treats
  a reset that meets a full queue like any engine packet: dropped, counted
  in `dropped_outbound`, never a seal and never a `receive` error. A
  sealed, stopped or expired bridge still fails. The `RESET_OUTPUT_ROOM`
  check before it makes this rare. New test:
  `an_orphan_reset_on_a_full_output_is_dropped_and_counted_never_sealing`.
  The `output_len`, `RESET_OUTPUT_ROOM` and test comments no longer say a
  full output seals.
- **`filter-status` is read-only.** It joins the verbs that refuse an
  `authorization` key and never require one. It is answered without the
  identity gate; `renew` keeps the audit's administrator approval.
- **Disabling or removing the filter now needs an administrator.**
  `--disable-filter` and `--remove-filter` weaken the leak guard, and any
  process of the console user can exec the signed host (the audit's
  finding for the identity verbs). From v26 they ask for an administrator
  at the system prompt before NEFilterManager is touched and before their
  30 s bound starts. The prompt is bounded at 120 s and every run prompts
  again. They use their own right, `dev.aegis.macos.leak-guard-weaken`,
  whose prompt reads "... is trying to turn off or remove the AEGIS leak
  guard". There is no provider in this path to re-check a form, so the
  host checks the rule itself (`host_right_admitted`). It registers the
  rule when it is absent, and it refuses a rule that is absent after
  registration or weaker than the one it registers (the same
  `right_admissible` as the provider). A weak rule someone added first can
  only refuse the change. Refused: stdout
  `filter_result=authorization_refused exit_code=67 filter_changed=false`,
  stderr `filter_authorization_{cancelled,denied,timeout,unavailable,
  right_unregistered,right_inadmissible}`, exit 67 (the identity verbs'
  `EXIT_AUTHORIZATION_REFUSED`). `--filter-status` and `--enable-filter`
  never prompt. The prompt wait is shared with the identity verbs
  (`prompt_or_exit`). Their banner, stdout lines and codes are unchanged.
- **Scripts.** `uninstall-app.sh` gives `--remove-filter` a 180 s watchdog
  (prompt plus operation). It stops at `remove-filter` on exit 67 with
  "administrator approval not given". Nothing is forgotten or deactivated
  then. Both scripts' `APPROVAL_BANNER` (`grep -Ev`) now skip the identity
  banner and the new leak-guard banner. `uninstall-reinstall-window.sh`
  raises its uninstall bound to 1500 s. `pipeline.py filter-outcome` maps
  67 to `authorization-refused`, bound to the host's own line.
- **A merge-order test.** The audit's
  `test_an_inactive_extension_without_a_marker_needs_the_explicit_flag`
  read the forget stage by index 3. The S20b filter stages now come before
  the forget, so it reads that stage by name.
- **Docs.** `docs/platforms/macos/install-and-enable.md` lists the
  administrator prompt as the fourth approval, for import, forget and
  renew (identity) and for disabling or removing the filter (v26). It also
  covers the filter table's prompt and exit 67, and the identity-verb
  paragraph. `troubleshooting.md` has an exit-67 row. `packaging/README.md`
  has the remove-filter and verify-filter-absent stages. `src/bin/README.md`
  has exit 67 in its S20b entry and a v26 paragraph.

**Mutants (all killed).** Reset `WouldBlock` returned as an error; remove
or disable needing no administrator; an inadmissible or unregistered rule
admitted; the filter prompt naming the identity; refusal exit 34 or no
refusal detail; `filter-status` accepting an authorization key;
`uninstall-app.sh` without the exit-67 stop; the identity-only banner
pattern; `grep -v` in the window harness; `pipeline.py` without 67; the
host without the filter prompt call.

**Standard check** (the executor's `timing-reviewer_a` lock was present, so `-j 2`
and `--test-threads=2`):
- fmt clean; Clippy `-D warnings` clean.
- NE lib tests: the first full run had 727 passed, 1 failed, 4 ignored.
  The failure was `pooled_writes_wait_while_more_than_notsent_lowat_is_unsent`
  (flow pool, unchanged here), and that failure is retained here. The test
  then passed three times alone. A second full run had 728 passed + 4
  ignored. 728 = v25's 706 + the audit's 18 + 4 new.
- Release bins built (`aegis-ne-host` a5c7acbf…062ecd, `aegis-ne-provider`
  b0c8cbd7…b49742).
- Staging Python 184 OK. That is v25's 183 plus the audit's 1; the new
  cases are subtests and assertions. The run before the merge-order test
  fix failed that one test.
- NE Cargo.toml and every Cargo.lock unchanged.

**Not executed:** no installed app, window, prompt, sudo or notarytool.
B-06 remains **NO-GO**.

### B-06 v26 merge review findings: provider-side filter enforcement, v25 copies, exit-67 advice and filter restore (source only), 23 October

The review of the v26 merge confirmed four findings. Each fix has a
mutant-checked regression test.

- **The filter gate could be bypassed through an older host (medium).**
  The v26 administrator prompt on `--disable-filter` and `--remove-filter`
  runs only in the host, and nothing outside the host checks it. A signed
  v25 host (the filter verbs without the prompt) kept as
  `$STATE/backups/AEGIS.app.replaced-25-*` after an upgrade could disable
  the filter under a Connected tunnel with no prompt. Fixes:
  - Provider: `leak_guard::Attachment` now counts filter stops
    (`stopFilter` -> `detach`). An epoch reads the count just before it
    arms the guard (`filter_stops_at_arm`). If the count has changed on a
    drain tick (`filter_stopped_since_arm`), the epoch fails closed with
    log `leak_guard filter_stopped_while_guarding` and
    `session_failed leak_guard_filter_stopped`, and the tunnel cancels.
    (0.3.52 replaced the cancel, which opened the direct route, with a
    hold: `src/epoch_hold.rs`. The test below became
    `a_filter_stop_counts_for_its_own_epoch_only_and_never_before_the_arm`.)
    This holds whatever changed the configuration: any host build or
    System Settings. A stop before the arm never counts. A stop after it
    counts even if the filter starts again. The filter's own `stopped` log
    line adds `stops:` and `guarding:`. Test:
    `a_filter_stop_after_the_arm_fails_only_that_epoch_closed`.
  - Packaging: `install-app.sh` refuses to install a host above
    `FILTER_MIN_PRIOR=24` and below `WEAKEN_PROMPT_MIN=26`. After a
    verified install it runs `pipeline.py disarm-weak-host` on every kept
    copy under `backups/` and `uninstalled/`. A v25 copy loses
    `aegis-ne-host`, and its SHA-256 is kept in `aegis-ne-host.removed`.
    It never runs before verification, because the replaced app is the
    rollback of a failed install. `uninstall-app.sh` does the same for the
    copy it moves. The receipts record `weak_hosts_disarmed` and
    `uninstalled_host_disarm`.
  - Remaining limit (known-limits.md): a v25 stapled ZIP in an artifacts
    directory can still be unpacked and run. With the tunnel disconnected,
    a change like that shows only in `--filter-status`.
- **Exit 67 always said "approve the prompt" (low).** `uninstall-app.sh`
  now chooses its advice by the refusal code (`authorization_advice`, for
  the remove-filter and forget stages). Only cancelled, denied and timeout
  say to run again. `*_right_inadmissible` names
  `sudo security authorizationdb remove <right>`. `*_right_unregistered`
  and `*_unavailable` name `security authorizationdb read <right>`. Each
  of those three says that a rerun will not help. The forget message now
  quotes `first_err` (the code) instead of the last stderr line.
- **The uninstall/reinstall cycle dropped the filter and still passed
  (medium).** The baseline now records `--filter-status`
  (`baseline_filter`). Exit 0, 33 or 69 (configured and enabled) is to be
  restored, and `filter.txt` records it before the uninstall, so a re-run
  after an interrupted cycle restores it too. After the profile,
  `host --enable-filter` runs (`filter_enable`, 150 s, the owner's Allow),
  and `--filter-status` must exit 0 (`filter_restored`). Otherwise the
  outcome fails. `app_moved` accepts a disarmed v25 copy.
- **The troubleshooting row for exit 67 had no remedy for codes no prompt
  can fix (low).** It now gives the cause and remedy for each code. A new
  row covers `leak_guard_filter_stopped`.

**Mutants (all killed).** Rust: the stop count not incremented; `==` for
`!=`; any epoch's record accepted. `pipeline.py`: either version bound
inclusive; the host not removed. `install-app.sh`: no disarm; the disarm
before verification (the rollback test); the v25 refusal removed.
`uninstall-app.sh`: inadmissible advised to rerun; unavailable without its
remedy; no disarm of the moved copy. Window: restore only on exit 0; the
`filter.txt` record ignored; no `--enable-filter`; `filter_restored` always
passing.

**Standard check** (the executor's `timing-reviewer_a` lock was present, so `-j 2`
and `--test-threads=2`):
- fmt clean; Clippy `-D warnings` clean.
- NE lib tests: two full runs, each 729 passed + 4 ignored, with no flaky
  failure. 729 is the merge's 728 plus 1 new test.
- Release bins built (`aegis-ne-host` 43862e70…ce4ac0c,
  `aegis-ne-provider` baee8f1f…5274b7).
- Staging Python 191 OK. That is the merge's 184 plus 7 new tests.
- NE Cargo.toml and every Cargo.lock unchanged.

**Not executed:** no installed app, window, prompt, sudo or notarytool.
The provider fail-closed path (a real `stopFilter` under a Connected
tunnel) has not been observed. B-06 remains **NO-GO**.

### B-06 S20d: a Mac-sent leak criterion and every active interface captured (source only), 23 October

**The v26 S20 window.** The installed v26 window with `LEAK_CAPTURE=1`
captured `en7` and **failed** `leak_proof`:

- `leak_review pass=false leaks=186 relay=16059 control=39 total=17900
  new_outbound_flows=0`, `host_outbound={}`.
- By class: `host` 147, `foreign` 32, `igmp` 6, `link_control` 1. All 147
  host frames were arrivals to the Mac: TCP of connections opened before
  Connected, new inbound UDP, and ICMP.
- tcpdump: 17900 captured, 19052 received by filter, 0 dropped by kernel.
  The filter's drop counter rose from 454 to 719 between the readings
  before and after the window.
- Wi-Fi `en0` was up on the same subnet and was not captured.

`leak_proof` counts arrivals and other devices' frames, which no client
can prevent. It stays the recorded S20 result. S20d adds a separate
criterion that is stricter on the Mac's own frames. Choosing between the
two is the owner's decision.

**`harness/leak_review.py`.** It adds `mac_sent_leaks`,
`mac_sent_classes`, `mac_sent_origins`, `mac_sent_frames`,
`mac_sent_guard`, `mac_sent_pass` and `mac_sent_error`. They are computed
in a separate pass over the same records and interval. The strict loop is
untouched.

- A frame is Mac-sent when its Ethernet source is `--local-mac`, or its IP
  source is a local address or the tunnel address.
- Only these are excluded: relay transport (`is_relay`), ARP, DHCPv4/v6,
  ND/RS/RA, MLD and EAPOL. mDNS, LAN broadcast and IGMP count.
- An unparsed or untimed frame counts unless its raw Ethernet source is
  present and is another device's.
- Without `--local-mac`, `mac_sent_pass` is false and `mac_sent_error`
  says why.
- `mac_sent_pass` needs `mac_sent_leaks == 0`, a relay packet and no
  `mac_sent_error`.
- `--relay-optional` drops the relay term from `mac_sent_pass` only. It is
  for an interface that carries no relay traffic.
- The classes are the task's list plus `tcp_syn`, kept apart from
  `tcp_control` because a new connection matters most.
- The summary line ends with `mac_sent_leaks=N mac_sent_pass=...`, after
  any `error=`.

`pass`, `leak_count`, the classes, origins, families, every other existing
field and the exit code are unchanged for every input.

**`harness/real-relay-window.sh`.** With `LEAK_CAPTURE=1` the window
captures every active physical interface before connect, not only PHYS.

- Active means up with `status: active` and an IPv4 or non-link-local
  IPv6 address, or `awdl0`/`llw0`. `lo`, `utun`, `gif`, `stf`, `bridge`,
  `ap` and `anpi` are never captured.
- Each capture is `physical-<if>.pcap`, with PHYS's tcpdump argv (and
  IFSWITCH's root alarm), and its own leaf-pid stop.
- The detached rollback gets every leaf pid.
- One capture that does not start stops all of them and refuses the window.
- IFSWITCH's target keeps its own capture and is never captured twice.
- New rows: `leak_capture_ifaces`, `capture_started_<if>`,
  `capture_stopped_<if>`, `leak_review_<if>`, `leak_capture_sha256_<if>`,
  `leak_proof_all_ifaces` and `no_mac_sent_leak_physical`.
- `leak_proof`, `no_v6_leak_physical` and `ifswitch_leak_proof` read
  exactly as before: `strict_line` strips the suffix from the line they
  embed.

The rows are described in the
[harness README](harness/README.md#mac-sent-criterion-and-every-active-interface-b-06-s20d).

**Re-review of the retained captures** (read-only, with each window's own
relay, MAC, address, broadcast and interval arguments):

| Capture | `pass` | `leak_count` | `mac_sent_leaks` | `mac_sent_guard` | `mac_sent_pass` |
|---|---|---|---|---|---|
| v26 `en7` (filter armed) | false | 186 | 0 | 0 | true |
| v24 (no filter, negative control) | false | 180 | 34 | 2 | false |

v24's 34 frames were 27 TCP keepalives, 3 other zero-length TCP segments,
2 ICMPv6 errors and 2 echo replies. 32 of them were on flows that began
before Connected (22 seen, 10 inferred mid-stream). The 2 echo replies
answered pings that peers started after Connected. On both captures the
new review reproduces the window's own strict fields. v26 matches every
field and the whole leak list. v24 matches every field its older review
wrote. The v26 result covers `en7` only; with `en0` uncaptured it is not
a `no_mac_sent_leak_physical` pass.

**Tests** (`tests/test_assemble_observe_staging.py`):

- `LeakReviewTests`: 7 new tests. They cover:
  - a keepalive on an old socket;
  - arrivals and foreign frames passing the criterion while `pass` stays
    false;
  - Mac-sent mDNS, broadcast and IGMP, and every class;
  - unparsed and untimed frames;
  - no `--local-mac`, no relay, `--relay-optional`, and an unreadable
    file;
  - EAPOL, ARP, DHCP, ND and MLD;
  - the guard.
- `LeakReviewInvariantTests` reruns every `LeakReviewTests` fixture. It
  also reviews each with `--relay-optional` and requires every pre-S20d
  field, the exit code and the summary start to match. It checks that the
  Mac-sent count covers every listed own leak except EAPOL.
- `RealRelayWindowLeakCaptureTests`: 8 new tests. They cover:
  - two active interfaces;
  - a capture that does not start;
  - a leak on the second interface;
  - arrivals only;
  - an interface that comes up mid-window;
  - drops, no MAC and an early end;
  - enumeration exclusions;
  - the rollback stopping every capture.
- `RealRelayWindowOwnerModeTests`: 2 new tests, an unplug with
  `LEAK_CAPTURE=1` and a Mac-sent leak on the switched-to interface.

The fakes gained environment-gated options only, and no existing test
changed.

**Mutants (30, all killed).**

- `leak_review.py`:
  - mDNS, LAN broadcast or IGMP excluded;
  - the MAC check or the IP-source check dropped;
  - arrivals counted;
  - fail-closed dropped;
  - EAPOL or ND/MLD not excluded;
  - the guard counted into `mac_sent_pass` or into the leaks;
  - a missing `--local-mac` allowed;
  - the relay term ignored;
  - `--relay-optional` changing `pass`;
  - untimed frames skipped.
- The window:
  - an uncaptured active interface ignored;
  - a failed capture not refusing;
  - drops or an early end ignored;
  - `--relay-optional` dropped from the extras or given to PHYS;
  - the rollback without the extra pids;
  - the suffix left in `leak_proof` or `ifswitch_leak_proof`;
  - `awdl0`/`llw0` skipped;
  - `status: active` not required;
  - excluded names captured;
  - the IFSWITCH target left out or captured twice;
  - a Mac-sent leak on an extra interface ignored.

Outside the suite, a differential run of the old and new `leak_review.py`
on 3000 random synthetic captures found 0 differences in any pre-S20d
field, exit code or summary start. A property run on 3000 more found every
own non-EAPOL leak counted. It found 350 violations against a mutant.

**Standard check** (Python and shell only; no cargo):
- Staging Python 242 OK. That is 192 before plus 50 new: 7, 33 invariant
  reruns, 8 and 2.
- `tests/test_installed_run_harness.py` 43 OK.
- `bash -n` clean on `real-relay-window.sh` and `owner-modes.sh`.
- `LeakReviewTests` also pass under `/usr/bin/python3` 3.9.

**Not executed:** no window, live tcpdump, sudo, installed app or
notarytool. B-06 remains **NO-GO**.

### B-06 S20e: the S20d review findings fixed (source only), 24 October

A review of S20d (`919f3db1`) confirmed four findings. All four are fixed
in source. `pass`, `leak_count` and every other strict field of
`leak_review.py`, its exit code and the start of its summary line are
unchanged. So are the `leak_proof`, `no_v6_leak_physical` and
`ifswitch_leak_proof` rows and PHYS's own tcpdump argv. No leak check is
weaker: every change adds captures, identities or a refusal.

**1. A quiet interface's capture had no wall-clock bound (medium).**
Without `IFSWITCH=1` the other interfaces' captures had only tcpdump's
`-G`/`-W 1` bound. tcpdump checks that bound only when a packet arrives,
and `awdl0`, `llw0` or a port on an idle LAN may see none for hours. If
the window shell was SIGKILLed, only the detached rollback was left to
stop them. Its `sudo -n /bin/kill` normally fails, because it runs in a
new session without the terminal's cached sudo credential. A root tcpdump
could then outlive the window by hours.

- Every capture other than PHYS's now runs under owner-modes.sh's root
  alarm, `sudo -n /usr/bin/perl -e 'alarm shift; exec @ARGV; exit 127'
  <bound+30> /usr/sbin/tcpdump ...`, with or without `IFSWITCH=1`.
- `LEAK_CAPTURE=1` refuses (exit 3) before any capture without
  `/usr/bin/perl` or `sudo -n -l /usr/bin/perl`.
- `capture_started_<if>` names the alarm. The comments and the harness
  README no longer say that the window and the rollback stop such a
  capture by pid.

**2 and 3. Ports without an address of their own were neither captured
nor flagged (low, two findings).** S20d captured an interface only when it
was up, `status: active` and held an IPv4 or non-link-local IPv6 address
of its own. It skipped `bridge*`, `ap*` and `anpi*` by name. So these were
neither captured nor named in `uncaptured_active`, and
`no_mac_sent_leak_physical` could pass without them:

- the member ports of a Thunderbolt Bridge, which carry the Mac's frames
  with the bridge's MAC and address;
- an Ethernet port with only `fe80::`;
- Internet Sharing's `ap*`;
- an interface whose link came up and went down between the two
  snapshots.

The new rule covers every interface that is up and is `status: active`, an
Ethernet port (`ether`) or a radio (`awdl*`, `llw*`), whatever its
addresses and whether its link is up. Never captured: loopback, the
tunnels (`utun`, `gif`, `stf`, `ipsec`), a VM's host-side port (`vmenet`,
`vmnet`, `vnic`) and a bridge whose members are all VM ports. A port
present before connect is therefore captured whether or not its link
comes up later. The end-of-window check uses the same rule, so an
interface that appeared during the window still fails both rows. Their
token is now `uncaptured=` (S20d wrote `uncaptured_active=`). On this Mac
the rule names 15 interfaces, PHYS included, where S20d named 3.

**4. The Mac was identified only by its MAC and addresses after the window
(low).** A frame was the Mac's only when its Ethernet source was the
single `--local-mac`, read after the disconnect. Otherwise its IP source
had to be in `--local-addr`, which for PHYS were also post-window only.
After a rejoin under a new private MAC and lease, such as SLEEP=1 on Wi-Fi,
frames the Mac sent under the old identity were counted by the strict loop
as `foreign`. The Mac-sent criterion never counted them.

- `leak_review.py` takes `--mac-sent-mac` and `--mac-sent-addr` (each
  repeatable), for the Mac-sent criterion only.
- With `--local-mac`, an unparsed or untimed frame counts unless its
  Ethernet source is none of the Mac's MACs. So more identities only ever
  add Mac-sent frames.
- The window passes every MAC and address of every interface of the new
  rule to every review. It reads them before connect, right before the
  disconnect and after the window. They stay in memory and in the reviews'
  arguments, and are never written to a row or a log.
- `mac_sent_identity` counts them and names none. An unreadable address
  sets `mac_sent_error` (`bad_identity`) and fails only `mac_sent_pass`.
- `--local-mac` alone still decides `no_local_mac`. The strict
  `--local-mac` and `--local-addr` arguments are unchanged.

**Tests** (`tests/test_assemble_observe_staging.py`). Each new test failed
against the `919f3db1` harness, run with the new test file:

- `LeakReviewTests`: frames from an earlier MAC or address count only with
  identities, and never move a strict field. An unreadable identity fails
  only the criterion, and `no_local_mac` is unchanged. The test failed
  before the fix with an unknown argument.
- `LeakReviewInvariantTests` reruns every fixture with other devices'
  MACs and addresses as identities. It requires every strict field, the
  exit code and the summary start to be unchanged, and the Mac-sent count
  never to fall.
- `RealRelayWindowLeakCaptureTests`, failing before the fix as noted:
  - the perl preflight refusal (before: the window ran, rc 0);
  - a quiet `en5` capture after a SIGKILLed window and a refused rollback
    kill, which ends by its alarm (before: it outlived both);
  - the alarm argv in the two-interface test;
  - a port whose link comes up mid-window, captured from the start, with
    its leak counted by the address read right before the disconnect
    (before: `en0` only);
  - every port of a fixture with link-local-only, linkless, bridge, ap and
    anpi interfaces captured, and a VM port and its bridge skipped
    (before: `en0,awdl0`);
  - a Thunderbolt Bridge, where the Mac's mDNS from the bridge's address
    on a member port fails the row (before: `en0` only);
  - a rejoin under a new MAC and lease, after the window or right at the
    connect, by the old address and by the old MAC alone (before:
    `mac_sent_leaks=0`).
- An interface that appears mid-window still fails as `uncaptured=en5`.

The fakes gained environment-gated options only: a quiet interface, the
leak's shape and Ethernet source, a shortened alarm, MAC rotation, a
Thunderbolt Bridge, a VM port and an interface that appears. Existing
tests changed only for the new rule: the `uncaptured=` token, the alarm
argv, and the two S20d tests whose premise the fix removes.

**Mutants (14, all killed).** Each was a copy of the fixed harness with
one change, run against the new tests:

- the window: the Mac-sent identities dropped from PHYS's review or from
  the other reviews; the identities before connect or right before the
  disconnect not read; the Ethernet-port rule dropped; VM ports or a
  VM-only bridge captured; the alarm dropped; the perl preflight dropped;
  the end-of-window check dropped;
- `leak_review.py`: the identities given to the strict review; the
  fail-closed rule cleared by identities without `--local-mac`; the extra
  MACs ignored; an unreadable address failing the whole review.

The identities-before-connect mutant first survived: in the first rejoin
fixture the reading right before the disconnect still saw the old
identity. A rejoin at the connect, which only the earlier reading sees,
now kills it.

**Standard check** (Python and shell only; no cargo):
- Staging Python 249 OK. That is 242 before plus 7: the review test and
  its invariant rerun (2), and 7 window tests that replace 2 S20d ones
  (5).
- `tests/test_installed_run_harness.py` 43 OK.
- `bash -n` clean on `real-relay-window.sh` and `owner-modes.sh`.
- `LeakReviewTests` also pass under `/usr/bin/python3` 3.9.

**Not executed:** no window, live tcpdump, sudo, installed app or
notarytool. Whether tcpdump opens `anpi*`, `ap1` and `bridge0` without a
link is not yet observed. Such an interface refuses the window before
connect, and the refusal names it. B-06 remains **NO-GO**.

### B-06 S20f: v27 filter observability, armed span and two controls (source only), 24 October

The v26 S20 window armed the S20b leak guard and the filter dropped 265
packets. A header-only review of the `en7` capture found 0 Mac-sent frames
outside the tunnel, but Wi-Fi `en0`, AWDL and `llw0` were active and not
captured, and the filter counted 21 outbound TCP drops that never appear on
`en7`. Either those drops were on another interface, or the macOS BPF tap
sees an outbound frame only after the packet filter (Apple documents
neither). S20d/S20e made the window capture every interface the Mac could
send on. v27 adds what tells the two apart, and a trace of any transient
disarm. No verdict of the filter changes for any packet, and no leak check
is weaker: `pass`, `leak_proof`, `no_v6_leak_physical` and the S20d/S20e
`mac_sent_*` fields keep their meaning for every input.

**Provider (`src/leak_guard.rs`, `src/filter_provider.rs`, `src/apple.rs`,
`src/path_watch.rs`).**
- Every drop is also counted by the class of the interface it was
  presented on and by direction (in, out, any), in a fixed
  `[class][direction]` array of relaxed atomics on their own cache lines.
  Classes, from the name: `primary` (the epoch's pinned relay interface,
  set at the arm and followed across an S18 re-pin), `en_other`,
  `awdl_llw`, `bridge_ap_anpi`, `other` (any other name, or none). Every
  existing counter keeps its meaning.
- A ring of the last 64 drops (`DropRing`): milliseconds since the arm
  (awake time), the arm sequence, class, an interface code (a macOS driver
  name with its unit such as `en7`, `awdl0`, `bridge100`; any other name a
  31-bit FNV-1a hash of at most 32 bytes and the length), direction, IP
  family, protocol, TCP flag class (`syn`, `syn_ack`, `ack_only`, `data`,
  `fin`, `rst`, `other`, `none`) and reason. No address, port or payload
  byte. A write is wait free: a `fetch_add` index, one compare-exchange that
  claims the slot's seqlock (`2i+1` while written, `2i+2` once written),
  two stores and a release. A writer that finds its slot busy or holding a
  newer record skips (counted in `skipped`), never waits. A reader retries
  a slot three times; a slot that stays torn, or does not decode, is left
  out and counted in `torn`.
- The drop path reads the clock (`Instant`, never initializing it: lock
  free), re-frames the packet once for the summary (bounded like the
  verdict), and stays allocation free (a counting-allocator test).
- Arm accounting in the gate: the arm sequence (the token, already
  monotonic), disarms that opened it, guarded milliseconds (ended spans
  plus the current one; a re-arm while guarding continues the span), the
  current arm's age, epochs noted applied, and `open_while_applied`: an
  Open interval that began while an epoch's settings may be applied (a
  disarm while one is still noted applied, or an epoch noted applied while
  the gate is Open). `arm_leak_guard` notes the epoch applied right after
  the arm; its own join withdraws it right before the disarm. No extra
  write section: a packet reader never retries for the accounting.
- Log lines (address-free): `leak_guard_span armed seq:N wall:T` with the
  wall time read right after the arm, and `leak_guard_span disarmed seq:N
  wall:T` with the wall time read right before the disarm. So the logged
  span always lies inside the guarded time. The existing `leak_guard
  armed|disarmed gen:` lines are unchanged.

**XPC and host (`src/provider_xpc.rs`, `src/host_lifecycle.rs`).**
`filter-status` gains one key, `observability` (schema `aegis-ne-xpc-v1`
unchanged; nothing renamed): `arm_seq`, `disarms`, `armed_ms_total`,
`armed_for_ms`, `open_while_applied`, `applied_epochs`, `primary_iface`,
`drops` (every class with `in`, `out`, `any`) and `ring` (`next`,
`skipped`, `torn`, `entries`). The decoder accepts exactly the old keys or
the old keys plus `observability`, and inside it only exact keys, at most
64 entries in increasing index order, and known tokens (an interface token
must be a known driver name, `h:` plus 8 hex digits or `none`), so no
address can ride in it. A v26 host refuses a v27 reply as
`reply_malformed` (exit 33); host and provider ship in one app. The
largest possible reply stays under the 32 KiB frame bound (tested).
`--filter-status` appends a compact summary to its first line:
`arm_seq= disarms= open_while_applied= applied_epochs= armed_ms_total=
armed_for_ms= primary_if= in_drops= out_drops= any_drops=
ring=next:,skipped:,torn: recent=` (the last four records as
`iface:dir:tcp:reason@ms`). Without `observability` the line is unchanged.

**Harness** (details in the
[harness README](harness/README.md#filter-observability-armed-span-and-controls-b-06-s20f)).
- The window reads the provider log once after the disconnect (bounded,
  before the reviews) and records `filter_armed_span`: pass when the
  window's arm came before the connect, its disarm after the disconnect,
  and no other arm between; otherwise `reason=no_arm_before_connect`,
  `no_disarm`, `disarmed_before_disconnect` or `rearms`; `unavailable`
  before v27.
- `leak_review.py --armed-at T --disarmed-at T` reviews the Mac-sent
  criterion again over exactly [arm, disarm], with no guard seconds
  (`mac_sent_armed_*`). The summary line, `pass`, `mac_sent_pass` and the
  exit code are unchanged. `no_mac_sent_leak_physical` fails when either
  span has a Mac-sent frame (`<if>:mac_sent_armed_leaks=N`); without a span
  it reads exactly as before.
- `POSITIVE_CONTROL=1` (owner-attended, never S20 evidence): marked TCP
  probes bound with `IP_BOUND_IF` to each captured interface that has an
  IPv4 address, to that interface's on-link LAN gateway on port 9 (never a
  third-party host, never the relay port). Rows `probe_failed_<if>`,
  `filter_drop_delta_<if>` and `bpf_order_<if>` (`pre_filter`,
  `post_filter` or `unknown`). `net_probe.py boundsyn` sends them and
  `leak_review.py probe-syns` finds them, neither printing an address.
- `NEGATIVE_CONTROL=1` (owner-attended, never S20 evidence): the same
  window with the filter disabled through `--disable-filter` (the owner's
  administrator prompt) before any capture, under a detached filter
  rollback that re-enables it as soon as the window is gone, and enabled
  again after the disconnect and from the EXIT trap. A filter not restored
  and verified attached fails the window (exit 1).
- Every leak row of a control window carries the control's prefix
  (`positive_control_leak_proof`, `negative_control_no_mac_sent_leak_physical`,
  ...), after an `evidence_scope` row.

**Docs.** `docs/platforms/macos/install-and-enable.md` (the
`observability` keys and the summary), `known-limits.md` (what the
counters and controls show and do not show, BPF order still unknown) and
`troubleshooting.md` (seven new rows).

**Tests.**
- Rust: `leak_guard_observe_tests.rs` (15): class and direction counters
  and their sum against the drop reasons, the `primary` class following the
  pin, interface codes and tokens, ring wrap, torn and undecodable slots,
  busy and stale writers, four concurrent writers against a reader (no
  mixed record), record packing, ms since the arm and the header classes
  of eleven frame shapes, TCP classes, arm accounting with an injected
  clock, `open_while_applied`, verdicts unchanged by the observability path
  (also with a full ring), no allocation on the drop path, wall tokens.
  `provider_xpc_tests.rs` (2): round trip without addresses, a v26 reply
  still decoding, 21 refused shapes, the fullest reply under the bound.
  `host_lifecycle.rs` (2): the summary line, and every observability key
  named in the install guide. `apple.rs` (1): the accounting across two
  provider instances. Existing tests changed only by one added field in
  one report literal.
- Python (`tests/test_assemble_observe_staging.py`, 16 new, no existing
  test changed): `RealRelayWindowControlTests` (positive control on two
  interfaces with `pre_filter` and `post_filter`, a filter that misses the
  probes, a probe that connects, no observability, an off-link gateway
  never probed, the refusals, the negative control's disable and restore,
  a refused disable, a disable that does not take, a filter not restored
  failing the window with the rollback restoring it afterwards, the
  rollback after a SIGKILLed window, a Mac-sent frame in the armed span
  failing the row, a transient disarm and a re-arm failing
  `filter_armed_span`, and a v26 provider log), `LeakReviewArmedSpanTests`
  (4) and `NetProbeBoundSynTests` (2, loopback only).

**Mutants (27, all killed).** Each was one change, run against the new
tests.
- Rust (11, applied to the crate and restored byte for byte): a stale
  ring writer overwriting a newer record; a slot held odd read as
  consistent; class and direction slots swapped; the span not added at the
  disarm; an epoch applied while Open not counted; `primary` never
  matched; SYN-ACK classed as SYN; the 64-entry bound of the decoder
  dropped; the join never withdrawing its epoch; allowed packets written
  to the ring; the hash reading the whole name (it first survived; a
  test of names differing only past byte 32 now kills it).
- Harness (16, each on a copy of the package): the armed pass skipping
  untimed frames; the armed pass with the guard seconds; the window's row
  ignoring `mac_sent_armed`; PHYS's review without the armed span; a
  transient disarm passing; a re-arm ignored; the probe count not required
  of the drop delta; `pre_filter` and `post_filter` inverted; control rows
  unprefixed; an unrestored filter reporting success; the filter rollback
  ignoring a gone window; the disable not read back as 31; a connected
  probe counted as failed; an off-link gateway probed; `probe-syns`
  counting SYN-ACKs; the window's restore after the disconnect skipped.

**Standard check** (no `timing-reviewer_a` lock was present during the cargo
runs, so `-j 4` and `--test-threads=4`; 43 GB free):
- `cargo fmt --check` clean; Clippy `-D warnings` (all targets) clean.
- NE lib tests: 749 passed + 4 ignored, twice (the second run after the
  mutants), with no flaky failure. 749 is v26's 729 plus 20 new.
- Release bins built: `aegis-ne-host` sha256
  466a4a4027b9647fdd50255eb195c211846dc222223712d9e584659df2f64a20,
  `aegis-ne-provider` sha256
  ebf32906e4be3e67f4b9493d77b199b7a1a4b576d87abd8ad30e3f23e9a56a85.
- Staging Python 265 OK (249 plus 16 new). The existing 83
  `RealRelayWindow*` tests also passed alone against the new window first.
  Two new tests were strengthened for mutants afterwards and rerun alone
  (OK). `LeakReviewArmedSpanTests` and `NetProbeBoundSynTests` also pass
  under `/usr/bin/python3` 3.9.
- `tests/test_installed_run_harness.py` 43 OK.
- `bash -n` clean on `real-relay-window.sh`, `owner-modes.sh`,
  `controls.sh` and `netloss.sh`.
- NE Cargo.toml and every Cargo.lock unchanged; no new crate or feature.

**Not executed:** no installed app, window, prompt, filter change, sudo,
live tcpdump or notarytool; `net_probe.py boundsyn` ran on loopback only.
Open for the owner: run `POSITIVE_CONTROL=1` (it settles the BPF order per
interface), then `NEGATIVE_CONTROL=1` (it needs the administrator prompt),
each in its own window and never as S20 evidence, and then a v27 S20
window. B-06 remains **NO-GO**.

### B-06 S20f review findings: the controls' classification, the armed span across provider processes and the negative control's exits (source only), 24 October

Eight confirmed review findings against the S20f harness, fixed in the
harness only. No Rust source changed: the per-packet verdict path, its
counters and every verdict are as in S20f, and `leak_review.py` is
untouched, so `pass`, `leak_proof`, `no_v6_leak_physical` and the
S20d/S20e `mac_sent_*` rows keep their semantics for every input.

**Positive control** (`harness/controls.sh`, `harness/net_probe.py`).
- `bpf_order_<if>` said `pre_filter` whenever the capture held the marked
  SYNs, even with `filter_drop_delta=fail`: SYNs the filter never counted
  (an interface it does not see) went out unfiltered, and the row could be
  read as "the capture cannot tell" against real armed-span leaks. It is
  now `pre_filter` or `post_filter` only when `filter_drop_delta_<if>`
  and `probe_failed_<if>` both passed, and `unknown` otherwise
  (`filter_drop_delta=fail: the filter did not count the probes` or
  `probe_failed=<verdict>: not every probe went unanswered`).
- `net_probe.py boundsyn` exited 0 on `refused` (the gateway's RST to its
  closed port 9, which needs the SYN out and the RST in through the filter)
  and on errors before sending (`eaddrinuse`). Exit 0 now means every probe
  timed out; 1 means one was answered (`connected`, `refused`, `reset`;
  `ETIMEDOUT` counts as a timeout); 3 means none was answered but not
  every probe timed out. `probe_failed_<if>` is pass, fail or
  `unavailable` (exit 3) accordingly.
- `filter_drop_delta_<if>` compared the class-wide out-drop counter, which
  mDNS, IGMP or another `en<n>` can grow past the probe count. It now also
  needs both readings `mode=guarding` under one arm (`arm_seq`, `disarms`
  unchanged; else `rearmed`) and at least `PC_PROBES` new drop-ring records
  (index at or past the first reading's `ring.next`) of an outbound IPv4
  TCP SYN dropped as `drop_tcp_out` on that very interface (the provider's
  interface token rule, hashed names included). The detail adds
  `syn_drops=` and `ring_lost=` (new records no longer in the 64-entry
  ring).

**Armed span** (`harness/real-relay-window.sh`). Arm tokens restart at 1 in
every provider process, and the window paired the disarm and counted
re-arms by `seq` alone, so a provider restarted while Connected (its new
`armed seq:1`, then its disarm) passed with `rearms=0`. An arm is now its
`seq` and the `[pid:tid]` of its compact log line; its disarm is the first
of that `seq` and pid at or after it (by `seq` alone when a line has no
pid), and any other arm line between them is a re-arm whatever its `seq`.
The restart case fails `no_disarm,rearms` (`rearms` without pids). One
process's own span reads exactly as before.

**Negative control** (`harness/controls.sh`, `harness/real-relay-window.sh`).
- Refusals after the disable exited 3 ("nothing connected") even when
  the EXIT trap could not restore the filter. The trap's restore now
  decides: a filter still not restored exits 1 with `FAILED: negative
  control: ...`; only a verified restore leaves exit 3.
- `nc_restore` started its attach wait before `--enable-filter`, so an
  enable slower than `NC_ATTACH_WAIT_S` (the owner's Allow) never read the
  status and reported FAILED. The wait now starts when the enable returns
  and reads at least once; `waited=` still counts from before the enable.
- A reboot, logout or power loss stops the EXIT trap and the rollback, and
  the disabled filter setting survives a restart. Before the rollback the
  window writes `~/.aegis-lab/negative-control-filter-disabled`
  (`start=`, `pid=`, `out=`; no address), removed only after a verified
  restore (the window's, or the rollback's for that window). Every window
  reads it right after its first `--filter-status`: while the filter is
  not attached it refuses (exit 3, `FILTER_REQUIRED=0` too) and names
  `--enable-filter`; once attached it removes the marker of a window that
  is gone. Tunnels outside the harness do not read it: the docs tell the
  owner to check `--filter-status` after an interrupted control.

**Docs.** The harness README (controls and armed span),
`docs/platforms/macos/troubleshooting.md` (rows changed for the armed
span, `pre_filter`/`unknown`, `probe_failed`, `filter_drop_delta` and the
negative control's exits; new rows for `probe_failed unavailable` and the
marker refusal) and `known-limits.md` (the ring tie has no port, the
per-process arm numbers, an interrupted negative control).

**Tests** (`tests/test_assemble_observe_staging.py`, 8 new; 5 existing
tests changed: the refused probe now exits 1, the delta detail carries
`syn_drops= ring_lost=`, the connected probe's `bpf_order` is `unknown`,
and two negative-control tests assert the marker). New:
`RealRelayWindowControlTests` (SYNs the filter did not count are never
`pre_filter`; class noise, probes that never left, a ring overflow and a
re-arm never pass the delta; a provider restart repeating `seq:1` fails
the span, with and without pids; refusals after the disable exit 1 while
the filter stays off and 3 once it is back; a 7 s enable against a 5 s
attach wait restores; the marker refuses windows until the filter is back,
then is removed or kept) and `NetProbeBoundSynTests` (a taken source port
is inconclusive on loopback; every kind's exit through an in-process fake
socket). The fakes gained the drop ring, the arm number, a restarted
provider's log, a slow enable, a disabled-status exit, a capture that does
not start and the marker check.

Each new or changed test was run against the S20f harness first (the
three harness files at `989a8b05`, tests and fakes new): 12 of the 13
selected tests failed there, each on its finding (`pre_filter ...
filter_drop_delta=fail`, a delta `pass` from class noise, `rc 0` for
`kinds=refused:3` and `eaddrinuse:1`, the restart span `pass`, exit 3
instead of 1, exit 1 instead of 0 for the slow enable, a window that
connected past the marker, no marker written or removed); the 13th, the
unchanged bad-arguments test, passed.

**Standard check** (no `timing-reviewer_a` lock during fmt, Clippy and the lib
tests, so `-j 4` and `--test-threads=4`; it appeared before the release
build, which ran `nice -n 10 ... -j 2`; 38 GB free):
- `cargo fmt --check` clean; Clippy `-D warnings` (all targets) clean.
- NE lib tests: 749 passed + 4 ignored (unchanged: no Rust change).
- Release bins built, byte-identical to S20f: `aegis-ne-host` sha256
  466a4a4027b9647fdd50255eb195c211846dc222223712d9e584659df2f64a20,
  `aegis-ne-provider` sha256
  ebf32906e4be3e67f4b9493d77b199b7a1a4b576d87abd8ad30e3f23e9a56a85.
- Staging Python 273 OK (265 plus 8 new). `NetProbeBoundSynTests` also
  passes under `/usr/bin/python3` 3.9.
- `tests/test_installed_run_harness.py` 43 OK.
- `bash -n` clean on `real-relay-window.sh`, `owner-modes.sh`,
  `controls.sh`, `netloss.sh`, `installed-run.sh` and
  `uninstall-reinstall-window.sh`.
- NE Cargo.toml and every Cargo.lock unchanged.
- One flake seen before the changes: a first run of the 12 S20f control
  and `boundsyn` tests at `989a8b05` had one failure that did not repeat
  in the next run; its name was not captured. Every later run of these
  tests passed.

**Not executed:** no installed app, window, prompt, filter change, sudo,
live tcpdump or notarytool; `net_probe.py boundsyn` ran on loopback and
against a fake socket only. The change-and-incident log
(`docs/operations/`) is outside this batch's paths and was not edited.
Open for the owner as before: `POSITIVE_CONTROL=1`, then
`NEGATIVE_CONTROL=1`, each in its own window and never as S20 evidence,
then a v27 S20 window. B-06 remains **NO-GO**.

### B-06 S20g (v28): the positive control on pre-existing sockets, and tunnel-routed fresh probes (source only), 24 October

**What the v27 owner session showed** (24 October, 15 interfaces
captured, 0 kernel drops each; addresses stay in the window directories):

- `POSITIVE_CONTROL=1` was inconclusive. Three fresh TCP connects per
  interface, bound with `IP_BOUND_IF` to `en7` and `en0`, to the LAN
  gateway's port 9, made while Connected and armed, all `connected` in 6-7
  ms; no marked SYN in any of the 15 captures; the filter counted no drop
  (`filter_drop_delta` `delta=0 syn_drops=0` on both; `probe_failed` and
  `filter_drop_delta` failed, `bpf_order` `unknown`). With
  `includeAllNetworks` the system routed the bound fresh sockets into the
  tunnel, where the provider's userspace TCP engine answers every SYN. The
  provider log could not confirm it: during the probe interval it holds a
  single `flow_open ok` line for six probes, because `flow_open` is
  sampled after the epoch's first 5 s (one flow in 16 and slow ones).
- `NEGATIVE_CONTROL=1` (filter off) failed its Mac-sent row with frames
  of pre-existing sockets on `en7`, and the filter was restored.
- The S20 window passed the Mac-sent row on all 15 interfaces. The filter
  dropped 18 outbound bare-ACK TCP packets on `en7` (drop ring:
  `drop_tcp_out`, `tcp=ack_only`) that the `en7` capture does not show: for
  that driver an outbound drop happens before the BPF tap.

The leak vector the filter exists for is the kernel traffic of sockets
connected before the tunnel. A fresh socket cannot exercise it.

**Harness** (`harness/controls.sh`, `harness/net_probe.py`,
`harness/leak_review.py`; see the
[harness README](harness/README.md#pre-existing-sockets-and-tunnel-routed-fresh-probes-b-06-s20g-v28)):

- `net_probe.py presock`, a helper per probed interface (IPv4 address and
  on-link gateway), started before the connect in both controls: the first
  of the gateway's ports 80, 443, 53, 8080 that accepts (in that order,
  never the relay port, never from the environment), then `PRESOCK_N` (2)
  connections bound with `IP_BOUND_IF`, `SO_KEEPALIVE` and
  `TCP_KEEPALIVE`/`TCP_KEEPINTVL`/`TCP_KEEPCNT` 4/4/60. Its state file
  (mode 0600, not for retained evidence) holds the port and the local
  ports; no row or log names a port. While Connected it writes a few marked
  bytes per socket and reads `TCP_CONNECTION_INFO` (`struct
  tcp_connection_info` of the SDK's `netinet/tcp.h`, 112 bytes;
  `tcpi_snd_sbbytes` shows whether an ACK covered the bytes) for up to
  `PRESOCK_WAIT_S` (5); it closes them after the disconnect, when its
  parent is gone, or at its lifetime.
- Positive rows: `presock_open_<if>`, `presock_unacked_<if>` (fail on any
  answer: acked, reset, or the gateway's data), `presock_drop_delta_<if>`
  (one arm; the class out-drop counter grew by the written segments; at
  least that many new `drop_tcp_out` data records on that interface timed
  at or after the write; bare ACKs never count), `presock_bpf_order_<if>`
  (`pre_filter`/`post_filter` from the helper's source ports in that
  capture during the armed span, `leak_review.py presock-frames`) and
  `positive_control_verdict` (pass only with the three rows passing on the
  primary interface; fail on any answered write; unavailable otherwise).
  Negative rows: `presock_acked_<if>` (every written byte acknowledged with
  the filter off) and `presock_frames_<if>`.
- The fresh probes: when every probe of an interface connected, its
  `probe_failed` and `filter_drop_delta` rows are decided after the
  captures and the provider log. No marked SYN in any capture and at least
  `PC_PROBES` `engine_flow_open class:discard` lines within the probes'
  time read `info tunnel_enforced` (and `bound_fresh_<if>`); otherwise the
  fail stands. `bound_fresh_<if>` classifies every interface (`unanswered`,
  `answered`, `not_sent`, `tunnel_enforced`).

**Provider** (`src/packet_engine.rs`, `src/packet_engine_flows.rs`): the
device logs the engine's first SYN-ACK of each tracked flow as
`engine_flow_open class:<c> n:<k> wall:<T>`: the destination port's class
(`discard` = 9, `dns` = 53, `web` = 80/443/8080, `low`, `high`), the
device's count of that class, and the wall time (`leak_guard::wall_token`).
Every `discard` open is logged (the first 64 per device), other classes at
most once a second. No address, no port. `Flows::engine_sent` now returns
whether the segment was that first SYN-ACK; nothing else in the engine,
the filter or any verdict changed.

**Not weakened.** `leak_review.py`'s review, `pass`, `leak_proof`,
`no_v6_leak_physical`, the S20d/S20e/S20f Mac-sent rows and every filter
verdict are unchanged for every input (`presock-frames` is a separate
subcommand). Every new row of a control window carries its prefix
(`presock_*` and `bound_fresh_*` were added to the prefixed set) and is
never S20 evidence. A `tunnel_enforced` reading needs both the engine's
lines and no marked SYN in any capture; without either the probes fail as
before.

**Docs.** The harness README (new S20g section), `operate.md`
(`engine_flow_open`), `troubleshooting.md` (the `probe_failed` row
amended; new rows for `tunnel_enforced`, `positive_control_verdict fail`
and `unavailable`, and `negative_control_presock_acked`) and
`known-limits.md` (the v27 controls and S20 window, the owner's S20
criterion, a new "Pre-existing sockets in the positive control (S20g)"
section and its limits, the "not yet proven" bullet).

**Tests.** `tests/test_assemble_observe_staging.py`, 17 new, 1 changed
(the positive control's summary line now carries `presock=2 wait=1s`):
- `NetProbePresockTests` (9, the real helper under `/usr/bin/python3`
  3.9 on loopback, or in process): the struct layout field by field, and
  compiled against the SDK header (offsets, size, option values, TCP
  states); a live loopback socket's `TCP_CONNECTION_INFO` and keepalive
  options; the first accepting port in order (a refused one skipped, a
  later one untouched); `unavailable` when none accepts (exit 3); the
  write and close commands with loopback acknowledging every byte, the
  state file 0600 and no port in any line; each outcome (`unacked` only
  after the wait, `acked` on any acknowledged byte, `reset`, `timed_out`,
  `closed`, `rx`, CLOSE_WAIT written, `not_written`) through fake
  readings; the orphaned and expired exits; bad arguments.
- `LeakReviewPresockFramesTests` (2): only the helper's frames to the
  gateway's port count, by kind and span; an unreadable capture.
- `RealRelayWindowControlTests` (6, fake host, sudo, tcpdump, log and
  probe stand-in; the real helper through a shim that maps the interface
  and gateway to lo0 and `FakeGateway` and stands in for the filter): the
  passing verdict with the ports `80,53,8080` (the fake relay's port left
  out) and `post_filter`/`pre_filter`; bytes acknowledged while armed fail the
  verdict; bare-ACK and pre-write drops never pass the delta;
  `unavailable` when the gateway accepts no port; the negative control's
  acknowledged bytes and frames, and its fail when they stay
  unacknowledged; `tunnel_enforced`, and its fail without engine lines,
  with marked SYNs in a capture, or with engine opens outside the probes'
  time. Every window test checks that no address or port reaches a row or
  log. The fakes gained data frames, ring records timed from the arm, the
  engine's provider lines and the presock shim.
- Rust (`src/packet_engine_burst_tests.rs`, 4): only the first SYN-ACK of
  a tracked flow is an answered open; the port classes; every discard open
  logged up to 64 and other classes once a second, with stable fields and
  wall times; the device logs one discard open for an engine's answer.

Mutants, each killed by the tests named in the scratch script and
restored: 16 in the harness (the struct layout; `<=` for acked; ECONNRESET
not mapped; the port order reversed; CLOSE_WAIT not writable; no parent
watch; an answer threshold of 10; no write-time threshold; bare ACKs
counted as data; marked SYNs ignored for `tunnel_enforced`; engine opens
outside the probes' time; the relay port tried; a verdict without the
delta; the negative control passing on any write; `presock-frames`
ignoring its span; unprefixed presock rows) and 4 in Rust (a retransmitted
SYN-ACK counted; port 9 not `discard`; discard lines rate limited; the
device never logging).

**Standard check** (36-38 GB free throughout):
- `cargo fmt --check` clean (two of the new Rust files needed `cargo fmt`
  first); Clippy `-D warnings` (all targets) clean.
- NE lib tests: 753 passed + 4 ignored (749 plus 4 new), with `-j 2` and
  `--test-threads=2` (the `timing-reviewer_a` lock was present).
- Staging Python 290 OK (273 plus 17 new, 34.6 min).
  `tests/test_installed_run_harness.py` 43 OK.
- `bash -n` clean on `real-relay-window.sh`, `owner-modes.sh`,
  `controls.sh`, `netloss.sh`, `installed-run.sh` and
  `uninstall-reinstall-window.sh`.
- NE Cargo.toml and every Cargo.lock unchanged. Release bins not built.

**Incidents.**
- The `timing-reviewer_a` lock was absent when this batch started and appeared
  before its first cargo command, which still ran with `-j 4` and
  `--test-threads=4` (an incremental build of about 35 s and five tests):
  a breach of the lane rule. Every later cargo command went through a
  wrapper that reads the lock at call time (`-j 2`, `--test-threads=2`
  while it exists) and refuses below 30 GB free.
- The mutant scripts restored each file with its original modification
  time, so the first cargo run after the Rust mutants reused the last
  mutant's build and failed the device test. Touching the restored files
  rebuilt them; the five flow tests then passed. The source never differed
  from the committed one.

**Not executed:** no installed app, window, prompt, filter change, sudo,
live tcpdump, notarytool or network change; the helper ran only against
loopback gateways. The change-and-incident log (`docs/operations/`) is
outside this batch's paths and was not edited. Open for the owner: build,
notarize and install v28, then `POSITIVE_CONTROL=1` (now on pre-existing
sockets), `NEGATIVE_CONTROL=1` and a v28 S20 window. B-06 remains
**NO-GO**.

### B-06 S20g review findings: the positive verdict from the captures, answered fresh probes and every transmission (source only), 24 October

Four confirmed review findings against S20g (`682b92b7`), fixed in the
harness and its tests. No Rust source, `net_probe.py` or `leak_review.py`
changed: `pass`, `leak_proof`, `no_v6_leak_physical`, the S20d/S20e/S20f
Mac-sent rows and every filter verdict keep their semantics for every
input, and every control row keeps its prefix and is never S20 evidence.
Only `positive_control_verdict`, `presock_drop_delta_<if>` and
`presock_bpf_order_<if>` changed, each in the stricter direction.

**The positive verdict** (`harness/controls.sh`).
- While armed the leak guard also drops the gateway's answers inbound
  (TCP from neither the relay nor the authority, `drop_tcp_in`), so the
  gateway's ACK, RST or data never reaches a pre-existing socket.
  `presock_unacked` therefore passed whether or not the written bytes left
  the Mac, and its `answered` fail, the verdict's only fail, needed a
  filter blind in both directions. A filter that let one interface's
  segments out (its capture holding the helper's data frames,
  `presock_drop_delta` failing with `data_drops=0`) read `pass` when that
  interface was not the primary one and `unavailable` when it was. The
  verdict now fails on any interface whose capture holds the helper's data
  frames during the armed span while its `presock_drop_delta` did not pass
  (`uncounted_data_frames=<ifs>`). It passes only when, besides the
  primary interface's three rows, no frame of any helper is in any capture
  during the armed span and every helper's capture was counted
  (`frames_while_armed=0 frames_checked=<ifs>`); otherwise it is
  `unavailable` (`frames_seen=<ifs>`, `frames_unchecked=<ifs>`: no armed
  span, an unreadable capture).
- The verdict read only the pre-existing sockets, so a fresh probe bound
  to an interface and answered while armed (`probe_failed_<if> fail`,
  which the docs call a real leak) still ended in `pass`. Any
  `probe_failed_<if>` still `fail` at the end of the window, a deferred
  all-connected one included, now fails it (`fresh_probe_answered=<ifs>`);
  `tunnel_enforced` and `unavailable` do not.
- `presock_drop_delta` needed one data drop per written socket, but the
  written sockets retransmit for the whole wait and the ring keeps no
  port, so any two data drops on the interface after the write, another
  socket's included, passed it; `presock_bpf_order` then called the
  helper's frames in the capture `pre_filter` on the strength of that
  delta, which contradicts the post-filter order v27 measured on `en7`.
  `need` is now every data segment the written sockets sent by the end of
  the wait, retransmissions included (the `tx=` of `presock_unacked`,
  `tcpi_txpackets`), and never fewer than the sockets. `presock_bpf_order`
  is never `pre_filter`: with the delta passing and the helper's frames in
  the capture it reads `unknown ... the drop count has no ports, so it
  cannot tell frames the filter dropped after the tap from frames that
  left`, and the verdict stays `unavailable` (`frames_seen`). The window
  has no independent measure of the tap order (the fresh probes'
  `bpf_order` rests on the same kind of count and on answers the filter
  drops inbound), so it never treats one as known. `post_filter` (delta
  passed, no helper frame) is unchanged.

**Test flake.** `NetProbePresockTests.test_the_helper_writes_on_command_and_loopback_acknowledges_every_byte`
compared the state file's raw `t_write` with the value parsed back from
`presock-read times`, which prints six decimals. About a third of
`time.time()` values do not survive that (3389 of 10000 here); the
verifier saw 3 of 5 runs fail under `/usr/bin/python3`. The test now
checks that `times` is the state's raw floats printed with six decimals,
and that a second write command leaves the state's `write` record and
`times` unchanged. 8 of 8 runs passed under `/usr/bin/python3` 3.9.

**Docs.** The `controls.sh` header, the harness README (S20g rows: what
`presock_unacked` cannot show, `need`, `presock_bpf_order` never
`pre_filter`, the verdict's three outcomes, answered fresh probes),
`troubleshooting.md` (the verdict's `fail` and `unavailable` rows, the
`probe_failed` and armed-span rows) and `known-limits.md` (S20g limits:
the inbound drop, `need`, no independent tap order, no armed span).

**Tests** (`tests/test_assemble_observe_staging.py`, 5 new, 6 changed).
New `RealRelayWindowControlTests`: uncounted data frames fail the verdict
on a secondary and on the primary interface while `presock_unacked`
passes; the helper's frames beside a passing delta are never `pre_filter`
nor a pass, on either interface (the fresh probes' `pre_filter` on `en0`
does not settle it); `need` follows ten transmissions (four drops fail,
ten pass); an answered fresh probe fails the verdict and a probe that
never left does not; a window without span lines never passes. Changed:
the passing verdict (no helper frame in either capture, `need=4`, the new
detail), the answered-write fail (it also names `uncounted_data_frames`),
the bare-ACK and early-drop delta (`need=4`), the no-port `unavailable`
detail, the `tunnel_enforced` test (a deferred probe that keeps its fail
fails the verdict) and the flaky helper test. The presock shim gained
`FAKE_FILTER_OUT_BLIND`, `FAKE_PRESOCK_RETX` (default 1: each held
socket's segment and one retransmission in `tcpi_txpackets`, matching its
two drops) and `FAKE_PRESOCK_DROPS`; the fake log gained
`FAKE_LOG_NOSPAN`.

Each new or changed window test was first run against the S20g harness
(`controls.sh` at `682b92b7`, tests and fakes new). All ten failed. The
new ones failed on their findings: verdict `pass` for uncounted frames on
`en5`, for an answered fresh probe, for a deferred probe that kept its
fail, for four drops against ten transmissions and for a window without
span lines; `unavailable` instead of `fail` for uncounted frames on
`en0`; `pre_filter` for frames beside a passing delta. The changed ones
failed on their new details. Six mutants of the new code were each killed
by the named tests and then restored: frames beside a passing delta
ignored; uncounted captures ignored; an uncounted-frames threshold of 5;
`tunnel_enforced` not recorded; `need` back to the socket count;
`pre_filter` restored.

**Standard check** (no Rust change, so no cargo command ran; the
`timing-reviewer_a` lock appeared during the batch and was gone at its end):
- Staging Python: 295 run (290 plus 5 new) in 40.3 min under `nice -n 10`,
  294 OK and 1 failure: `test_a_mac_sent_frame_in_the_armed_span_fails_the_mac_sent_row`
  read `mac_sent_armed_leaks=0` instead of 1. That S20f window runs no
  control, so none of the changed code runs in it (every control hook
  returns at once without `CTL_PREFIX`). Its fake tcpdump writes its one
  Mac-sent SYN only if it polls (every 0.1 s) within the 1.5 s between the
  arm and Connected, and it failed while free space fell by about 10 GB
  in minutes from work outside this batch. It was not rerun (see
  Incidents).
- The ten changed or new window tests and the helper test passed together
  before the full run; the six mutants were killed.
- `tests/test_installed_run_harness.py`: not run (see Incidents).
- `bash -n` clean on `real-relay-window.sh`, `owner-modes.sh`,
  `controls.sh`, `netloss.sh`, `installed-run.sh` and
  `uninstall-reinstall-window.sh`; `git diff --check` clean.
- NE Cargo.toml and every Cargo.lock unchanged.

**Incidents.**
- Free space on the data volume fell from 37 GB at the start to 20.4 GB
  near the end of the full staging run, from about 30.4 GB within ten
  minutes. This batch's temporary files stayed under 0.3 GB. Below the
  30 GB floor the batch stopped running tests: the installed-run suite
  and a rerun of the failed armed-span test did not run. The commit holds
  the source; the checks above are all that ran.
- The `timing-reviewer_a` lock was absent when the batch started and present
  before its second run of the selected tests (11 tests, 288 s, Python
  only), which still ran without `nice`. Every later Python run used
  `nice -n 10`.

**Not executed:** no installed app, window, prompt, filter change, sudo,
live tcpdump, notarytool or network change; the helper ran only against
loopback gateways. The change-and-incident log (`docs/operations/`) is
outside this batch's paths and was not edited. Open: run
`tests/test_installed_run_harness.py` and rerun the failed armed-span test
once 30 GB are free. Open for the owner as before: build, notarize and
install v28, then `POSITIVE_CONTROL=1`, `NEGATIVE_CONTROL=1` and a v28 S20
window. B-06 remains **NO-GO**.

### B-06 S20h (v29): filter attribution under an inbound flood, the keepalive positive control and the early negative write (source only), 24 October

(The marker below, TTL 77, was replaced before v29 was built: XNU's
keepalives never carry a socket's TTL. See "B-06 S20h review findings"
after this section.)

**What the v28 owner session showed** (24 October, Wi-Fi `en0`, 14
interfaces captured, 0 kernel drops; the change log entry "v28 owner
session on Wi-Fi"; three header-only analyses of the windows, their
scripts in the session scratchpad):

- With `includeAllNetworks` the system holds a pre-existing socket's own
  output before the `NEFilterPacketProvider`, with the filter or without
  it: `tcp_output` data and pure ACKs and UDP sends never reach it, while
  kernel keepalives (`tcp_respond`) and ICMPv6 errors and echo replies do.
  The positive control's 11 data transmissions never reached the filter;
  the 2 drops counted between its reads were the helper's own keepalives
  (one per socket, on the predicted tick). Keepalives were due every 4 s
  from the handshake, because the armed filter dropped every inbound
  frame. The S20g criterion (data drops at least `tx`) could never pass.
- In the filter-off negative control the Mac never answered the
  gateway's keepalive probes (the ACK is ordinary socket output), so the
  gateway reset both sockets about 15 s after their handshake, 22.7 s
  before the late write: `not_written=2`.
- A pre-existing two-flow LAN UDP stream to the Mac (about 1300 packets a
  second, 11.8 Mbit/s) was dropped inbound for the whole armed span; the
  64-slot drop ring lasted about 50 ms and kept one outbound record in all
  v28 snapshots (`ring_lost=6169`).
- The outbound BPF tap comes after the filter (counted out-drops, none in
  the capture: v27 en7 24/0, v28 64/0 and 93/0) and the inbound tap
  before it (about 62.9k dropped inbound frames in the capture).
- Bursts failed only in the two Wi-Fi windows with the filter attached.
  The filter's load does not separate failing from passing windows (the
  same rate passed on cable), it adds tens of microseconds to relay
  packets and drops none; the refusals were relay handshakes that overran
  their bound on one pooled connection with a collapsed download window
  (head-of-line blocking, inferred from the wire).

**Provider** (`src/leak_guard.rs`, `src/provider_xpc.rs`,
`src/host_lifecycle.rs`, `src/apple.rs`; no verdict changes):

- Every outbound drop is also counted by interface class and kind
  (`OutKind`: `syn`, `syn_ack`, `ack_only`, `data`, `fin`, `rst`,
  `other`, `non_tcp`; a later fragment of a TCP packet is `other`), once
  more in a marked table when its IPv4 TTL or IPv6 hop limit is
  `MARK_HOP_LIMIT` (77), and written to a second `DropRing` of 64 slots
  that holds outbound drops only, so inbound drops never evict them. The
  second ring is the first ring's type (one `fetch_add`, one
  compare-exchange, skip when busy or newer; torn slots detected and left
  out); the marked bit is bit 15 of the packed word, which `unpack`
  ignores, so the v27 ring and its records are unchanged. Inbound and
  `Any` drops reach neither. The per-packet path stays O(1), allocation
  free, lock free and panic free: a drop reads the TTL already parsed and
  adds two relaxed increments and, outbound, one ring write.
- `filter-status` adds one key, `observability.outbound`
  (`mark_hop_limit`, `kinds`, `marked`, `ring` with `marked` per entry,
  `dir` always `out`). No key was renamed. A v29 host decodes v27 and v28
  replies; a v28 or older host refuses a v29 reply as `reply_malformed`
  (exact-key decoders; host and provider ship in one app). The fullest
  v29 reply (both rings full, every count at `u64::MAX`) still fits the
  32 KiB reply frame. `--filter-status` appends `out_kinds= out_marked=
  mark= out_ring= out_recent=` when the provider has them.
- Burst analysis, item 4 (filter hygiene only; expected effect
  negligible): tunnel and loopback packets, which R1 allows in both modes,
  read only the gate's guarding bit (to count them while guarding)
  instead of the whole seqlocked snapshot, so they never retry or count a
  torn snapshot; their verdict stays Allow. The 2 ms drain tick reads the
  26 padded counters only when a `filter_counters` line may be due
  (`counters_may_be_due`), with every logging decision unchanged. The
  relay-side and pool mitigations the analysis points to
  (`TCP_NOTSENT_LOWAT`, choosing connections by downlink health, hedged
  carrier requests) are outside this lane and batch; known-limits records
  the finding.

**Harness** (`harness/net_probe.py`, `harness/leak_review.py`,
`harness/controls.sh`, `harness/real-relay-window.sh`; see the
[harness README](harness/README.md#keepalive-positive-control-and-early-negative-write-b-06-s20h-v29)):

- `net_probe.py presock`: an optional ninth argument, the keepalive
  (`PRESOCK_KEEPALIVE`, default `4/4/60`); `IP_TTL` 77 on every socket;
  each socket's connect time and the marker in the state file; a socket
  closed before the write names why (`not_written_causes=reset:N`).
- Positive control: the write stays after the standard checks; the second
  `--filter-status` comes at least 2 x intvl + 2 s after the first. After
  the captures `leak_review.py presock-review` writes
  `presock_keepalive_drops_<if>` (pass: one arm, a v29 provider with the
  helper's marker, at least two due keepalives per socket between the
  reads from the capture's last receive before the arm, at least that
  many marked bare-ACK drops on the interface's class, the outbound ring
  lossless between the reads, and the interface's marked records on
  every due time; marked data drops, when any, must cover `tx`),
  `presock_counted_<if>` (info: `tx`, `data_counted`,
  `blocked_before_filter`, keepalives due and counted) and
  `presock_bpf_order_<if>` (now with `uncounted=`). The verdict fails on
  `answered_while_armed`, `fresh_probe_answered` or `uncounted_frames`
  (helper frames in a capture beyond the marked drops of their kind) and
  passes only with `presock_open`, `presock_unacked` and
  `presock_keepalive_drops` passing on the primary interface and no
  helper frame in any capture while armed. `presock_drop_delta` is gone.
- Negative control: the write comes right after Connected
  (`ctl_connected`), with no `--filter-status` read; `presock_acked`
  passes only when every written byte is acknowledged;
  `presock_frames_<if>` reads `unknown nothing_written` when nothing was
  written; new `presock_wire_<if>` (info) counts the helper's frames on
  the wire over the Connected interval.
- A window that never reaches Connected writes `presock_unacked_<if>` /
  `presock_acked_<if>` `unavailable not_connected`, and its unrun fresh
  probes read `bound_fresh_<if> not_run` instead of failing the verdict
  as answered (an S20g defect found by the new test).

**Not weakened.** Every filter verdict is unchanged (the tests compare
`filter_packet` with the pure `verdict` over a corpus in every gate state;
tunnel and loopback packets stay Allow). `leak_review.py`'s review,
`pass`, `leak_proof`, `no_v6_leak_physical` and the S20d/S20e/S20f
Mac-sent rows are unchanged for every input (`presock-review` is a
separate subcommand). Control rows keep their prefixes and are never S20
evidence. The positive verdict still fails on any answer while armed and
on any helper frame the filter did not count, and a pass now needs the
helper's own marked drops on the predicted ticks instead of a port-free
count.

**Docs.** The harness README (new S20h section; the S20g section marks
what S20h replaced), `install-and-enable.md` (the `outbound` keys and the
host line's `out_*` fields, which a new Rust test checks),
`known-limits.md` (the v28 results, a new "Keepalive positive control
(S20h)" section and its limits, the burst finding, the "not yet proven"
bullet) and `troubleshooting.md` (seven v29 rows).

**Tests.**
- Rust, 16 new (15 run, 1 ignored measurement), no existing test changed
  except one struct literal in `host_lifecycle.rs` that gained
  `outbound: None`: `src/leak_guard_outbound_tests.rs` (outbound drops by
  class and kind and marked by the hop limit, inbound and Any never among
  them; 65,000 inbound drops never evict ten outbound records; the
  outbound ring wraps at 64 with its marks; a marked slot reads as the
  same record and `unpack` ignores the mark; torn and undecodable outbound
  slots and a busy slot skipped; four concurrent ring writers never mix a
  record or a mark; four filter threads, two outbound and two flooding
  inbound, counted exactly; every verdict equal to the pure `verdict`
  over a corpus, names and directions, with no allocation; tunnel and
  loopback packets counted only while guarding and never as torn; the
  helper's `PRESOCK_MARK_TTL` equals `MARK_HOP_LIMIT`; the ignored
  measurement harness), `provider_xpc_tests.rs` (the outbound part round
  trips without an address, a v28 observability decodes and encodes to
  the same bytes, 19 malformed outbound shapes and a null are refused; the
  fullest v29 reply fits one frame), `host_lifecycle.rs` (the host line's
  outbound fields; the install guide names every outbound key and the
  marker) and `apple.rs` (the counter read is skipped only where no line
  can be due).
- Python (`tests/test_assemble_observe_staging.py`): new
  `LeakReviewPresockReviewTests` (7: a pass from the capture's receive
  times and from the helper's; a receive just before the arm moves every
  due time; `wait_short`, `uncounted`, `ring_lost`, `ticks` off by 2 s and
  on another interface; `pass_inferred` and `unattributed`; marked data
  that covers `tx` or not; reads not armed, re-armed, unparsed, before v29
  or with another marker; no armed span; frames beyond the marked drops of
  their kind, with and without v29 counts; no state, an unreadable
  capture), 3 new `NetProbePresockTests` (the marker TTL, the keepalive
  argument and the connect times on live loopback sockets; bad keepalive
  arguments; a closed socket names `reset` or `timed_out`), and in
  `RealRelayWindowControlTests` 4 new (the pass when the written segments
  never reach the filter, `blocked_before_filter=4`; the negative write
  right after Connected with its keepalives on the wire; the negative's
  `not_written_causes=reset:2`; a window that never connects, both
  controls) and 10 changed: every S20g positive-control test, because the
  criterion they checked (`presock_drop_delta`) is the one the v28 session
  showed can never pass. Each keeps its scenario: the pass (now with the
  shim's keepalives, `PRESOCK_KEEPALIVE=1/1/60`), answered bytes failing,
  bare-ACK and early drops replaced by uncounted, unattributed, pre-v29
  and mismatched-marker keepalives (all `unavailable`), every
  transmission (now marked data covering `tx`), uncounted frames failing
  on either interface, frames beside a passing count never `pre_filter`
  nor a pass, no armed span, no accepting port, an answered fresh probe
  and `tunnel_enforced` (its `filter_drop_delta` counts now include the
  keepalive drops, so they are matched by pattern). The S20g negative test
  and every other existing test run unchanged. The fakes gained: the
  presock shim's keepalives within the fake provider's armed span (judged
  at each segment's own time), marked drop lines and a lock; the fake
  tcpdump's keepalive frames stamped at their time; the fake host's v29
  `outbound` (`FAKE_NO_OUTBOUND`, `FAKE_MARK`) and `FAKE_NO_CONNECT`.

Mutants, each killed by its named tests and then restored with a fresh
modification time (so cargo rebuilt): 11 in Rust (outbound ring for every
direction; the mark inverted; a TCP fragment as `non_tcp`; the ring's mark
bit dropped; marked drops counted into `kinds`; the fast path counting
while Open; the fast path never counting; an inbound outbound-ring entry
accepted; the counter-log interval made strict; the host line's `:m`
dropped; the outbound ring's marks lost in `filter-status`) and 14 in the
harness (no `uncounted` check; `wait_short` at one keepalive; no
`data_partial`; receives after the arm counted; ticks matched on unmarked
drops; `ring_lost` ignored; frames attributed by all drops instead of
marked ones; the marker not compared; the helper's TTL not set;
ECONNRESET not mapped; intvl 11 accepted; the verdict ignoring uncounted
frames; the negative write back after the standard checks; the verdict
without the keepalive row).

**Measurement** (`measure_the_tunnel_fast_path`, ignored, release, one
thread, 2,000,000 tunnel packets of 1254 bytes, three runs while another
lane's timing lock was held, so the numbers are noisy): the fast path
2.2-4.8 ns a packet against 6.2-12.1 ns for the snapshot and verdict it
replaces. The wire showed the filter adding 30-55 microseconds to a relay
round trip (about 190 ms): the saving is hygiene, not a burst fix.

**Standard check** (the `timing-reviewer_a` lock was present for every cargo
command after the first, so `-j 2` and `--test-threads=2` through a
wrapper that reads the lock at call time and refuses below 30 GB free;
144-146 GB free throughout; Python under `nice -n 10`):
- `cargo fmt --check` clean; Clippy `-D warnings` (all features, all
  targets) clean. `FilterAttachment` carries
  `#[allow(clippy::large_enum_variant)]`: the boxed outbound part took it
  8 bytes past the variant-size threshold.
- NE lib tests: 768 passed + 5 ignored (753 + 4 at v28, plus 15 + 1).
  The first full run had one failure,
  `flow_pool::tests::predial_probe_goes_to_the_oldest_waiter` (grant
  order `(1, 0)` instead of `(0, 1)`), while the window tests ran beside
  it; `flow_pool` is untouched, the test passed alone three times and in
  the second full run.
- Release bins built: `aegis-ne-host` sha256
  70653cd969b8942c8c2928bac5230fad12ae00d8a5cf0c144e26edb95eb35c52,
  `aegis-ne-provider` sha256
  e78566ddf932989548cf15ab0dc2bc70e5e03a4c9201b1d6804442f2c6b97933.
- Staging Python: 309 OK (295 plus 14 new) in 39.8 min;
  `RealRelayWindowControlTests` again after an unused shell variable was
  removed from `controls.sh`: 31 OK in 13.3 min.
  `tests/test_installed_run_harness.py` 43 OK.
- `bash -n` clean on `real-relay-window.sh`, `owner-modes.sh`,
  `controls.sh`, `netloss.sh`, `installed-run.sh` and
  `uninstall-reinstall-window.sh`; `git diff --check` clean.
- NE `Cargo.toml` and every `Cargo.lock` unchanged.

**Not executed:** no installed app, window, prompt, filter change, sudo,
live tcpdump, notarytool or network change; the helper ran only against
loopback gateways, and the v28 captures were read headers only. The
change-and-incident log and the beta-exit register (`docs/operations/`)
are outside this batch's paths and were not edited. Open for the owner:
build, notarize and install v29, then `POSITIVE_CONTROL=1` (the keepalive
criterion), `NEGATIVE_CONTROL=1` and a v29 S20 window; pausing LAN
streaming before the control windows keeps the outbound ring quiet but is
not required. B-06 remains **NO-GO**.

### B-06 S20h review findings: the keepalive marker, complete captures and the tap evidence (source only), 26 October

Five review reports against S20h (`16d3431c`, docs `df84f74a`), three
distinct confirmed findings, fixed before v29 was ever built. A first fix
attempt was cut off by a usage limit and left uncommitted changes; they
were reviewed, kept where correct, and the tap evidence and the probes'
preflight bound were redone. Every allow/drop verdict of the filter is
unchanged and the per-packet path stays O(1), allocation free, lock free
and panic free. `pass`, `leak_proof`, `no_v6_leak_physical`, the Mac-sent
rows and every S20 row keep their semantics; control rows keep their
prefix and are never S20 evidence. `positive_control_verdict` and
`presock_bpf_order_<if>` changed in the stricter direction only, and
`presock_keepalive_drops_<if>` keeps its criterion with a marker that can
reach a keepalive.

**1. The marker TTL never reached a keepalive** (three of the reports,
high). The helper set `IP_TTL` 77 on its IPv4 sockets and the provider
counted an outbound drop as marked when its TTL was 77. XNU does not copy
that TTL into keepalives: the TCPT_KEEP timer calls
`tcp_send_keep_alive`, which builds a bare ACK (`seq = snd_una - 1`) from
the connection's template and sends it through `tcp_respond`, whose IPv4
branch sets `ip_ttl` to `ip_defttl` (`net.inet.ip.ttl`, 64); only the
IPv6 branch (`in6_selecthlim`) honours a socket's hop limit, and only
`tcp_output` segments carry `IP_TTL`, which `includeAllNetworks` holds
before the filter (the v28 session). Every helper keepalive the filter
dropped would have read unmarked, so `presock_keepalive_drops` could only
ever read `unattributed` (at best `pass_inferred`) and the verdict could
never pass, the S20g defect again. Secondary effect: on an interface
whose tap comes before the filter the unmarked keepalives in its capture
would have read `uncounted_frames` (a false fail).
- Fix: the marker is the TCP source port, which every segment and
  keepalive carries from the connection's template. `leak_guard` keeps
  the dropped segment's source port in its summary (TCP, first fragment,
  a header of at least 20 bytes) and marks a TCP drop from
  `MARK_SPORT_FIRST` 47000 to 47031 (`MARK_SPORT_COUNT` 32; below the
  ephemeral range and the fresh probes' default base 47100) whatever its
  TTL; `MARK_HOP_LIMIT` is gone. `observability.outbound` carries
  `mark_sport_first` and `mark_sport_count` instead of `mark_hop_limit`
  (no build carried it), and the host line says `mark=sport`, never a
  port. `net_probe.py presock` binds each kept socket to the first free
  port of the range (`eaddrinuse` when none is), closes it with
  `SO_LINGER` 0 so no `TIME_WAIT` holds a marker port, sets no TTL, and
  records `mark_sport`; its port probe stays ephemeral. `leak_review.py
  presock-review` reads `mark_mismatch` when the provider's range is not
  the helper's or a socket is bound outside it; `presock-frames` adds
  `ack_only_marked=` (the negative control's `presock_wire`). An IPv6
  socket with `IPV6_UNICAST_HOPS` would also have reached keepalives, but
  only on a LAN with IPv6 to the gateway; the source port needs neither.
- The preflight refuses a `PC_SPORT_BASE` whose fresh probes reach into
  the range on any interface present: interface k probes from
  `PC_SPORT_BASE + k * PC_PROBES`, and the first attempt checked only the
  first interface.
- No capture yet shows a marker-port keepalive reaching the filter; the
  existing captures predate the marker. That waits for the owner session,
  negative control first (`presock_wire_<if>` `ack_only_marked=`).

**2. A positive pass did not need complete captures** (medium). v29
accepts `data_counted=0` and reports the rest as
`blocked_before_filter`, so the proof that the written segments did not
leave rests on no helper frame in any capture while armed. Nothing checked
that the capture was complete: a tcpdump that lost frames (`packets
dropped by kernel`) or died before the write could hide a transmission
that left, and the verdict still read `pass`. Fix (`controls.sh`
`ps_capture_state`): every checked capture must have been alive at the
disconnect (`CAP_ALIVE`, `XC_ALIVE`), stopped by the window
(`CAP_STOPPED`, `XC_STOPPED`), report `0 packets dropped by kernel`, and
hold at least one frame after the disarm (`after_disarm=` of
`presock-review`). Otherwise `presock_bpf_order_<if>` reads `unknown ...
capture_incomplete=<if>:<reason>` and the verdict `unavailable ...
captures_incomplete=`.

**3. Data frames that left beside more counted drops read only
`frames_seen`** (low). `uncounted` subtracts the class's marked drops of
a kind from the helper's frames of that kind, so tx=6 with four counted
data drops and two data frames that left on `en0` read `unavailable
data_partial` and `frames_seen`, where v28 failed. Fix: tap evidence. A
tap before the filter records every frame the filter drops, so when the
outbound ring holds more marked drops of one kind (`data`, `ack_only`,
`other`) on an interface between the two reads than that capture holds
frames of that kind from a port of the marker range while armed (anyone's,
to any host), the tap comes after the filter (`tap_evidence=post_filter`).
On a complete capture under a passing `filter_armed_span` (the reads then
lie inside the reviewed span; `armed_span` now exports `SPAN_VERDICT`),
every helper frame in it while armed left the Mac: `frames_left=<ifs>`
fails the verdict, whatever the keepalive row read. Without that
evidence the counts stay a lower bound. The evidence assumes one tap
order per interface for every TCP segment and that the filter and the
capture classify a segment alike (both read the IP and TCP lengths and
flags); the first attempt's rule (marked bare-ACK drops and no helper
bare ACK in the capture) missed data-only evidence and counted only the
helper's frames.

**Tests.** Rust, 1 new: `an_xnu_keepalive_of_a_marked_socket_is_a_marked_drop`
(`src/leak_guard_outbound_tests.rs`: an XNU keepalive, TTL 64, from
marker ports is a marked drop; the same bare ACK with TTL 77 from other
ports is not). Changed: the outbound counting test marks by source port
(TTL 77 from another port unmarked, the range's edges, later fragments,
short headers, UDP and ICMP never marked), the other outbound tests' frames
(marker or plain ports instead of TTLs),
`the_helpers_marker_ports_are_the_providers` (the range in `net_probe.py`,
`leak_review.py` and `controls.sh`, and the probes' default base), the
`provider_xpc_tests` round trip (no marker port in the reply, refused
out-of-range keys) and two `host_lifecycle` tests (`mark=sport`, no port
in the line, the documented keys). Python (`tests/test_assemble_observe_staging.py`, 4
new, 15 changed): new `RealRelayWindowControlTests` for frames that left
through a tap after the filter (both interfaces, the review's tx=6 case,
data evidence alone with the keepalives held, a failing armed span that
keeps `frames_seen`, a capture with kernel drops) and for incomplete
captures (kernel drops on `en0` or `en5`, nothing recorded after the
disarm); `LeakReviewPresockReviewTests` for the evidence rule and
`LeakReviewPresockFramesTests` for `ack_only_marked`. Changed: the
preflight refusals (a base in the range, and 46996 with two interfaces),
the passing verdicts (`captures=complete`), the helper test (bound in the
range, `SO_LINGER` 0, ephemeral port probe, `eaddrinuse`), the
mark-mismatch cases, and the frame lines (`after_disarm=`,
`tap_evidence=`). The fakes now mark as XNU and the provider do (by
source port, never by TTL); a `FAKE_BPF_PRE` capture holds every segment
the filter dropped, the retransmission too; new `FAKE_PRESOCK_DATA_LEAK`,
`FAKE_TCPDUMP_DROPS`, `FAKE_TCPDUMP_QUIET_AT_DISARM` and
`FAKE_MARK_FIRST`.

**Before the fix.** In a scratch `git archive` of `df84f74a` with the new
Rust test appended, the test failed (`47001/64`: 0 marked, 1 expected).
The new Python test file against the HEAD harness: 9 failures and 1 error
in the 12 changed unit tests. With HEAD's fake marker (every helper drop
marked, `mark_hop_limit` 77, so the TTL marker works in the fake world),
three HEAD windows reproduced findings 2 and 3: kernel drops on `en0`
read verdict `pass`, a capture that recorded nothing after the disarm
read `pass`, and tx=6 with four counted and two left read `unavailable
frames_seen`; this source reads `unavailable captures_incomplete`,
`unavailable captures_incomplete` and `fail frames_left`.

**Mutants**, each killed by the named tests and restored: in
`leak_review.py` (review unit tests) the evidence at `>=`, marker frames
only to the gateway, `ack_only` evidence only, unmarked drops counted,
drops on any interface, frames outside the armed span, sockets outside the
range accepted; in `controls.sh` (window tests) incomplete captures
ignored by the verdict, kernel drops ignored, `after_disarm` ignored, the
preflight's one-interface bound, `frames_left` never raised, evidence
without a passing armed span; in `leak_guard.rs` (outbound tests, in a
scratch copy) the range's end off by one and every IP drop marked.

**Standard check** (the `timing-reviewer_a` lock, read right before each cargo
call, was present for the first Clippy and lib-test run, so `-j 2` and
`--test-threads=2`, and absent for the later ones, so `-j 4`; everything
under `nice -n 10`):
- `cargo fmt --check` clean; Clippy `-D warnings` (all features, all
  targets) clean.
- NE lib tests: 769 passed + 5 ignored (768 + 5 at `df84f74a`, plus the
  new test), under the lock and again on the final tree.
- Release bins built (`--features apple`, toolchain 1.97.1,
  `MACOSX_DEPLOYMENT_TARGET=14.4`): `aegis-ne-host` sha256
  1f7fb2a08e8cfa998816be5616d9d00f640e72b102d142f2e25756f55f8a3010,
  `aegis-ne-provider` sha256
  75c96bc333c015c1bbdfa94236ee9672d8455218857ee0e588ceafbea25e8895.
- Staging Python: 313 OK (309 plus 4 new) in 44.8 min. An earlier
  `RealRelayWindowControlTests` run (33 tests) had one failure, the
  keepalives-held case expecting `unknown` where the data drops now give
  `post_filter`; the expectation was corrected and the test passed alone
  and in the full run. `tests/test_installed_run_harness.py` 43 OK.
- `bash -n` clean on `real-relay-window.sh`, `owner-modes.sh`,
  `controls.sh`, `netloss.sh`, `installed-run.sh` and
  `uninstall-reinstall-window.sh`; `git diff --check` clean.
- NE `Cargo.toml` and every `Cargo.lock` unchanged.

**Incidents.** Free space on the data volume moved with work outside this
batch (39 GB at the start, 32 GB during the Rust checks, 29 GB at the end
of the full staging run, 80 GB afterwards); this batch's scratch stayed
under 0.5 GB and its build outputs were removed. The installed-run suite
(Python only, no build) started while 29 GB were free, below the 30 GB
floor.

**Not executed:** no installed app, window, prompt, filter change, sudo,
live tcpdump, notarytool or network change; the helper ran only against
loopback gateways and no pcap was read. The change-and-incident log and
the beta-exit register (`docs/operations/`) are outside this batch's paths
and were not edited. Open for the owner: build, notarize and install v29,
then `NEGATIVE_CONTROL=1` (the helper's keepalives on the wire from marker
ports, `ack_only_marked=`), `POSITIVE_CONTROL=1` (the keepalive criterion,
complete captures) and a v29 S20 window. B-06 remains **NO-GO**.

### B-06 S21j (v30): the identity gate under the provider sandbox, the sleep guard's evidence and the adapter wait (source only), 26 October

Three failures of the v29 owner windows (26 October; the newest [B-06]
entry of the archived change-and-incident log), fixed in source.
Nothing was built for signing, notarized, installed or run against the
installed app; no prompt, sudo, live capture, `security authorizationdb`
write or network change. Every allow/drop verdict of the leak guard and
every leak criterion is unchanged. B-06 remains **NO-GO**.

**1. Installed `--import`, `--forget-identity` and `--renew` can never
succeed on v26 to v29** (high). `uninstall-app.sh` emergency-stopped,
removed the profile and the filter and then stopped at
`forget-identity: provider_refused identity_authorization_denied`. authd
granted `dev.aegis.macos.identity-import` to the host, then logged
`Sandbox denied authorizing right 'dev.aegis.macos.identity-import' by
client .../dev.aegis.macos.PacketTunnel.systemextension`. Cause (Apple's
authd source, `engine.m`): `engine_authorize` runs `_verify_sandbox` on the
caller for every right before it looks up the rule or any credential, and
the App Sandbox profile (`/System/Library/Sandbox/Profiles/application.sb`)
allows a network extension to obtain only `system.preferences` and
`system.services.systemconfiguration.network`, never an AEGIS right. The
v26 design's provider-side `AuthorizationCopyRights` (and its repair
through `AuthorizationRightSet`, which takes the same path) was therefore
always refused; `AuthorizationRightGet` and
`AuthorizationCreateFromExternalForm` have no sandbox check, which is why
the form was accepted first. The lib tests never ran in that sandbox.

Fix (`src/identity_authorization.rs`, `src/provider_xpc.rs`,
`src/bin/host.rs`, `src/identity_import.rs`): the provider still checks
the administrator's approval itself, for the Apple right its sandbox
allows.
- **Host.** A fresh `AuthorizationRef`; the right
  `dev.aegis.macos.identity-change` is registered when absent with
  `password-only` (the dialog offers no Touch ID: in window-v29-reinstall-r1
  a finger still resting from the leak-guard prompt matched 0.34 s into the
  identity dialog and one touch approved both rights) and admitted read-only
  (`aegis_right_admissible`: the v26 non-shared `admin` rule with a 30 s
  timeout, plus `password-only` and exactly AEGIS's prompt; language
  copies are admitted only when each is byte-equal to that prompt);
  Apple's
  `system.services.systemconfiguration.network` is admitted read-only
  (`proof_rule_admitted`, below). Only then the one interactive
  `AuthorizationCopyRights`, with a `kAuthorizationEnvironmentPrompt` that
  names the change (`IdentityChange`: forget, import with the source
  folder's plain name, renew), then the proof right on the same reference
  without interaction (`identity_authorization_unprovable` and nothing sent
  when it fails), then the external form. `IdentityApproval` (private
  fields) exists only after both, and `query_provider_authorized` /
  `query_provider_import` take it by value and destroy its rights after the
  reply. All of it is behind `HostAuthority`, so the order is tested with a
  fake.
- **Proof rule.** Apple's rule is k-of-n 1 over `is-root`, `entitled`,
  `_mbsetupuser-nonshared` and `authenticate-admin-nonshared` (macOS 26.5,
  25F84, read with `security authorizationdb read`). For a reference the
  non-root, unentitled host created, outside Setup Assistant, only the last
  can pass: a non-shared administrator credential held by that reference
  and at most 30 s old (`_evaluate_user_credential_for_rule`; authd keeps
  credentials per user, so the one the identity prompt stored satisfies
  it). The pin requires class `rule`, k-of-n 1, only those delegates and
  among them `authenticate-admin-nonshared`, no top-level `mechanisms` or
  entitlement keys, `authenticate-admin-nonshared` admissible as above,
  `is-root` with `allow-root`, no authentication, no group and no session
  owner, `_mbsetupuser-nonshared` of group `_mbsetupuser` without
  authentication or root, and `entitled` exactly
  `builtin:entitled,privileged`. Anything else refuses
  (`identity_authorization_proof_rule_unexpected`), on the host before the
  prompt and on the provider.
- **Provider.** `AuthorizationGate::admit` is unchanged (digest spent
  first). `ProofVerifier` reads the identity rule and the proof rule
  (read-only), re-creates the reference from the form and copies
  `PROVIDER_COPY_RIGHTS` (only the proof right) with extend-rights and no
  interaction, then destroys the rights. `-60007` is
  `identity_authorization_expired`, `-60005` `identity_authorization_denied`
  (its raw status logged as `identity_proof_refused status:<n>`), anything
  else `identity_authorization_invalid`. The provider never writes the
  authorization database any more (`write_right` and
  `ensure_provider_right` are gone from its path; the release
  `aegis-ne-provider` imports no `_AuthorizationRightSet`). The peer check
  also refuses a member of `_mbsetupuser` (gid 248,
  `peer_in_setup_group`), whose session satisfies that branch without a
  password.
- **Wire floor.** The form travels under `identity-approval`. A message
  with the v26 to v29 key `authorization` is refused
  `identity_authorization_host_outdated` before the peer, shape, form and
  payload checks (with both keys: `envelope_shape`); a host before v26
  sends none (`identity_authorization_missing`). Signed, hardened host code
  cannot be made to send another key, so this is a per-verb floor that
  leaves the old hosts' read-only verbs working; revoking v30 hosts later
  means renaming the key (`LEGACY_AUTHORIZATION_KEYS`). No per-message
  code-signing or `info[]` floor was added: its evaluation inside the
  sandbox is unverified and a failure would close the identity verbs
  again.
- **Probe and gate.** Once per process the provider copies the proof right
  for its own root reference (`is-root`, no credential, no prompt, freed
  without destroying the session's credentials) and logs
  `identity_proof_probe allowed status:0` or `denied status:-60005`: the
  installed evidence that its sandbox allows the right, never a proof of a
  host's request. The new read-only verb `identity-gate` (host
  `--identity-gate`) reports the peer check, the identity rule
  (`admitted`, `unregistered`, `inadmissible`, `unavailable`), the proof
  rule and the probe, with no form and no change; it exits 0 only when
  open (`IdentityGateReport::blocker`).
- **Leak guard.** `--disable-filter` and `--remove-filter` ask for the new
  password-only right `dev.aegis.macos.leak-guard-change` (still host-only,
  with the v26 provider's stop check behind it).
- **Scripts.** `uninstall-app.sh` runs `--identity-gate` right after
  `verify`, before anything has an effect: open or provider unavailable
  passes; a closed gate, a v30 host whose active provider answers
  `unknown_verb`, or a v26 to v29 host whose provider answers (its forget
  can never be approved) stops with "nothing was stopped, removed or
  forgotten"; a host before v26 has no gate to pass. A provider's exit 65
  `identity_authorization_*` at the forget now names the way out (install
  and activate v30), and exit 67 has advice for the two new codes. Both
  scripts tell the owner to type an administrator password.

Threat model: a console-user process that runs the signed v30 host must
still get an administrator to type a password into a system dialog that
names the change, and the provider proves inside its own sandbox that this
very reference holds that fresh, non-shared credential; replays are spent;
v25 and earlier and v26 to v29 hosts are refused for identity verbs; a weak
rule someone registered first can only refuse; an edited Apple rule fails
closed. Residual risks (the sandbox clause not yet observed installed, the
borrowed Apple right, password-only not yet seen, what the provider cannot
see, old app copies that can re-activate older extensions, the installed
v29) are in [known limits](../../../docs/platforms/macos/known-limits.md#identity-changes-under-the-provider-sandbox-v30).
The owner's relayed "ничего не было" ("there was nothing") is read here as
"no identity dialog was visibly answered", which the authd log explains
(one Touch ID touch); that reading is not confirmed with the owner.

**2. The sleep window never slept** (`window-v29-sleep-r3`, medium). The
guard's `sudo -n /usr/bin/pmset sleepnow` returned 71 and the log kept no
output. 71 is pmset's own exit for any `IOPMSleepSystem` error other than
not-privileged (its `otool` disassembly; it prints the error on stdout),
and the kernel logged `System sleep prevented by kPMUserDisabledAllSleep`
14 ms after the call: `pmset -g` shows `SleepDisabled 1` (the `pmset
disablesleep 1` setting, in `/Library/Preferences/com.apple.PowerManagement.plist`
since about 8 October). sudo ran pmset as root. Fix
(`harness/sleep_guard.py`, `harness/owner-modes.sh`):
- the preflight reads the unprivileged `pmset -g` (`sleep_guard.py
  disabled`) and refuses `SleepDisabled=1` or an unreadable value before
  the lock, the rollback, the captures and any connect; `sleep_preflight`
  names `sleep_disabled=`. The harness never changes the setting;
- right after `armed` the detached guard runs the read-only `sudo -n -l
  /usr/bin/pmset` itself and reads `pmset -g`, and the window schedules no
  wake unless the guard logs `credential sudo=ok sleep_disabled=0`;
- right before the request the guard reads SleepDisabled again and refuses
  with no privileged call when it is set;
- the one request is bounded (`SLEEP_GUARD_CALL_S`, 20, 1..60) and never
  retried; `sleep_requested` carries `cause=` (`ok`,
  `pmset_not_permitted`, `pmset_not_root`, `sudo_no_credential`,
  `timeout`, `other`), pmset's `error=0x...` and the bounded stdout and
  stderr (`out=[...] err=[...]`: one printable line of at most 200
  characters each, IPv4, IPv6 and MAC masked; a timeout keeps the partial
  output); the schedule and cancel calls' output is kept in
  `sleep-pmset.out` and `sleep-cancel.out` and named in their rows.

**3. The interface switch refused a just-plugged adapter**
(`window-v29-ifswitch-r3`, low). The window refused `IFSWITCH_TO=en7 is no
hardware port` at 11:14:15Z; the kernel attached en7 at 11:14:26.9Z (the
adapter touched the port 10 s after the refusal, not before as first
recorded). Fix (`harness/owner-modes.sh`, `harness/real-relay-window.sh`):
in the plug direction with an explicit `IFSWITCH_TO` the preflight waits up
to `IFSWITCH_ATTACH_WAIT_S` (30, 0..180) for it to be a hardware port and
an interface for `IFSWITCH_ATTACH_SETTLE_S` (6, 2..30) in a row, then reads
the ports again (so `om_primary` counts the new interface), repeats the
primary and `timing-reviewer_a` checks (exit 4) and runs every earlier check
unchanged. Without an attach the usual refusal gets `(not attached within
<N>s)` and any new port's name. A target with a link but no address yet
is refused too (`take the cable out of the adapter before the window`),
since DHCP would move the primary before the owner's action. All of it is
before the lock, the rollback, the captures and any connect.

**Tests.** Rust (`src/identity_authorization_tests.rs`, rewritten around
the gate tests it kept): the AEGIS rules need password-only and their own
prompt, the v26 shape refused; the registered CF definitions round-trip;
the parser reads `rule` lists and single names, `k-of-n`, `mechanisms`,
`password-only` and `default-prompt` (a language copy that differs, and a
non-string copy) and marks
wrong types malformed; Apple's proof rule passes and 22 edits of it fail;
the identity-rule states; the proof statuses and probe names; the
provider verifier's order (identity rule, proof rule, one copy of the proof
right; each refusal before the copy and the form spent); the host's order
with a fake authority (one interactive call, then the non-interactive
proof, then the form; inadmissible rule, failed registration and unexpected
proof rule refuse before any prompt; cancelled, denied and unprovable send
nothing; the filter right keeps its codes and makes no form); the prompts
name the change and never a path; source pins (the provider part never
writes the database or allows interaction, `provider_xpc.rs` never
approves, S23 `identity_renewal.rs` never touches Authorization Services);
the shipped `application.sb` allows every `PROVIDER_COPY_RIGHTS` right to
network-extension holders and no `dev.aegis` right (the pin v26 lacked);
native and read-only: this Mac's proof rule passes the pin, and an
uncredentialed real form for the proof right is `expired` (-60007), never a
sandbox denial, for this unsandboxed creator. `src/provider_xpc_tests.rs`:
an outdated host (v29 import, forget and renew messages) is refused first,
for an unauthorized or unidentified peer too, with a broken payload unread
and no form spent, both keys are a shape (forget and import), a host
without a form is `missing`, the genuine v30 message commits; a call log
shows that no refusal reaches `import`, `forget` or `renew`; the
`identity-gate` verb, its codec and its exits; a spent `IdentityApproval`;
real libxpc on an anonymous listener serves the test binary under its own
designated requirement and refuses it under the host requirement and its
wrong-team and wrong-identifier variants. Changed: the read-only verbs
refuse either key; `identity_import` refuses a `_mbsetupuser` peer and
checks `SETUP_GID` and `ADMIN_GID` against this Mac's groups;
`host_lifecycle` exits and `--identity-gate`; the S23 renew test sends the
current key and sees the legacy one refused. One pre-existing race in
`identity_gate_admits_no_new_reader_while_an_import_waits_or_runs` (the
reader could report before the writer's `released`) failed once under load
and was made deterministic. Python (`tests/test_assemble_observe_staging.py`):
the uninstall identity gate (six closed or refused answers, v26 and v29
refused while the provider answers, v29 with the provider gone, v25,
provider unavailable, open recorded) and the exit-65 advice; the sleep
preflight refusals, SleepDisabled set after the go, exits 71 and 77 with
cause and output, a guard that cannot use the credential, a hanging request
bounded and masked, and the helpers; the attach wait (attach during the
wait and a passing switch, port and interface at different times, a flap
within the settle, a return after a gap that restarts the settle, a link
or an active address, the primary moving, no attach with a new port named,
the wait off, the executor lock and a SIGTERM during the wait). Changed: the uninstall call orders and stage lists (the
gate), the exit-67 right names, the owner fakes (`pmset -g`, a `link` state,
an unlisted en7) and the expectations that grew a `pmset -g` call or a
credential line.

**Mutants**, each applied alone, killed by the named tests and restored
byte for byte. Rust (lib tests): the legacy key admitted; k-of-n ignored;
`is-root` with a group; password-only not required; a localized prompt
accepted; the provider skipping the identity rule; `expired` read as a
proof; the host sending without the post-prompt proof; the host ignoring an
unexpected proof rule; a Setup Assistant peer admitted; the gate open with
a denied probe; the admin delegate allowed missing; the parser never seeing
a localization; both keys admitted (survived the first run: forget's shape
check caught it, the import case was added). Harness (window and uninstall
tests): the guard skipping its SleepDisabled re-read; exit 71 unclassified;
MACs unmasked; the window ignoring the guard's credential; SleepDisabled=1
accepted; the ports not re-read after the attach; the settle not
restarted; a link accepted; no executor check after the wait; a v26 to v29
host passing the gate; any `sudo -l` answer trusted; a closed gate read as
open. Two harness mutants needed a second run: the settle not restarted
survived (a target gone for good times out either way) until the
re-attach case was added, and the first "link accepted" mutant was
mis-written (it refused every target); written as intended it was killed.
All 14 Rust and 12 harness mutants are killed.

**Standard check** (the `timing-reviewer_a` lock, read right before each cargo
call, was absent every time, so `nice -n 10` with `-j 4` and
`--test-threads=4`; free space 44 to 52 GB):
- `cargo fmt --check` clean; Clippy `-D warnings` (all features, all
  targets) clean.
- NE lib tests: 784 passed + 5 ignored (769 + 5 before). The native
  authorization tests skip below `~/Documents` (authd refuses that test
  binary); a copy of the same test binary run from the scratch directory
  ran them: 23 passed (the identity-authorization, peer and libxpc tests),
  including this Mac's proof rule passing the pin and an uncredentialed
  form reading `expired`.
- Release bins (`--all-features`, toolchain 1.97.1,
  `MACOSX_DEPLOYMENT_TARGET=14.4`): `aegis-ne-host` sha256
  c3a3b48c75ccc5f1620021c1f65fe45dac97128ad176f7f153b8558661e0eec5,
  `aegis-ne-provider` sha256
  23010e7792279a58c61090e97281882af2b21d5cccb297cc1705f82ce09720ba.
  `dyld_info -imports`: the provider imports `AuthorizationCopyRights`,
  `Create`, `CreateFromExternalForm`, `Free` and `RightGet` and no
  `AuthorizationRightSet`; the host imports `AuthorizationRightSet`.
- Staging Python: 325 OK (313 plus 12 new) in 47.1 min;
  `tests/test_installed_run_harness.py` 43 OK. The owner-mode class (29
  tests) and the uninstall class (21) also passed alone first.
- `bash -n` clean on every `harness/*.sh`, `packaging/*.sh` and
  `build-observe-helper.sh`; `harness/sleep_guard.py` compiles under the
  system Python 3.9; `git diff --check` clean.
- NE `Cargo.toml`, every `Cargo.lock` and the workflows unchanged.

**Not executed:** no installed app, window, prompt, sudo, `security
authorizationdb` write, notarytool, live capture or network change; the
native authorization tests only read rules and checked an uncredentialed
form, from a copy of the test binary outside `~/Documents` (authd refuses
a test binary below a TCC-protected folder, where they are skipped). The
change-and-incident log and the beta-exit register (`docs/operations/`)
are outside this batch's paths and were not edited. Open for the owner, on
v30 with the timing lock and the detached rollback: (A) the provider log
shows `identity_proof_probe allowed status:0` and authd no `Sandbox denied`
line, and `--identity-gate` is open; (B) `--forget-identity` shows a
password-only AEGIS dialog that names the change, then `--import` of the
kept source commits and `--ping` shows the identity; (C) a cancelled
prompt exits 67 and the provider logs no request; (D) a finger on Touch ID
during the prompt approves nothing; (E) a kept v29 host gets exit 65
`identity_authorization_host_outdated` and a kept v25 host
`identity_authorization_missing`, both still answer `--ping`; (F) S23
renewal state is normal afterwards; then `SLEEP=1` once the owner has
cleared `SleepDisabled`, and `IFSWITCH=1 IFSWITCH_TO=en7` with the adapter
plugged in during the wait. Not coverable installed without a second
account or a debug build (unit tests only): a form older than 30 s, a
replayed form, a non-admin console user and a root host.

### B-06 v30 review findings: kept v26 to v29 hosts, the proof probe's cache, the sleep guard's claim and verdict wait, and address masking (source only), 26 October

Six confirmed findings of the review of the v30 source (`7d35fd76`), fixed
in source on top of it. Nothing was signed, notarized, installed or run
against the installed app; no prompt, sudo, live capture, `security
authorizationdb` write or network change. No leak-guard verdict, leak
criterion or security gate was weakened. B-06 remains **NO-GO**.

**1. A kept v26 to v29 host bypasses v30's password-only leak-guard right**
(medium). v30 moved `--disable-filter` and `--remove-filter` to the
password-only `dev.aegis.macos.leak-guard-change`, but nothing outside the
host checks a filter change, so the leak guard is only as strong as the
weakest signed host that can still run. The disarm bound stayed at
`WEAKEN_PROMPT_MIN=26`: the documented upgrade (`install-app.sh --replace
--activate`) leaves a working, signed v29 host in
`backups/AEGIS.app.replaced-*` (this Mac also keeps v26, v27 and v28 there).
Any console-user process could run it with `--remove-filter`; it asks for
the legacy `dev.aegis.macos.leak-guard-weaken`, registered by v26 without
`password-only`, so one Touch ID touch (the v29 failure) would remove the
installed build's leak guard. Fix (`packaging/pipeline.py`,
`packaging/install-app.sh`, `packaging/uninstall-app.sh`): a new bound
`LEAK_GUARD_PASSWORD_MIN=30`. `weak_host_version` is now `FILTER_MIN_PRIOR <
CFBundleVersion < LEAK_GUARD_PASSWORD_MIN`, so install-app.sh refuses to
install v26 to v29 (its own message: "asks for --disable-filter and
--remove-filter at a prompt that offers Touch ID (before v30 ...); install
v30 or later"; v25 keeps its message), and after a verified install it and
uninstall-app.sh remove the host executable of every kept v25 to v29 copy
(the removal note names the reason per version). The two false claims are
corrected: `src/identity_authorization.rs` (`LEGACY_IDENTITY_RIGHT`,
`LEGACY_FILTER_RIGHT`: no v30 host asks for them, kept v26 to v29 hosts
do) and `docs/platforms/macos/known-limits.md` ("nothing asks for them
again").

**2. The proof probe kept a transient failure for the provider's life**
(low). `proof_probe()` stored any result in a `OnceLock`, `Failed(status)`
(an authd error such as -60008) and `Unavailable` too; one failure while
the extension started early at boot or in a dark wake closed the identity
gate until the provider restarted, and uninstall-app.sh then named the
sandbox. Fix (`src/identity_authorization.rs`): `ProbeCache` keeps only
`Allowed` and `Denied` (`ProofProbe::is_answer`); a failed or unavailable
probe is not kept and the next `--identity-gate` probes again (the lock is
held during one probe, so callers never probe twice at once). The
provider's verifier never read the probe and is unchanged.
`uninstall-app.sh` gives `proof_probe_failed` and `proof_probe_unavailable`
their own advice (an Authorization Services error, not a sandbox refusal:
run the script again); `proof_probe_denied` keeps the sandbox advice.

**3 and 5. The window gave up on the guard before the guard's own bounds
ended** (low). It waited for the verdict a fixed `2*SETTLE+80` half-second
polls (about settle + 40 s), while v30 lets `SLEEP_GUARD_CALL_S` be 60 and
the guard spends up to 10 s on each of its reads; it then cancelled the
dated wake while the request might still succeed. `rc=timeout` was also
recorded as "nothing slept" and its wake cancelled, although the bound
SIGKILLs only the user's sudo and the root pmset it started (with
`use_pty`, a separate process) may still ask for the sleep. Fix
(`harness/owner-modes.sh`, `harness/sleep_guard.py`):
- the verdict wait is `OM_VERDICT_WAIT_S` = settle + `OM_GUARD_READS_S` (50:
  one ps while waiting for the go, then ps, `pmset -g`, `pmset -g sched`
  and the ps after the claim, 10 s each) + `SLEEP_GUARD_CALL_S` +
  `OM_GUARD_MARGIN_S` (10), in awake half-second polls; the tunnel
  rollback's extra grows with it (wake + slack + recovery + verdict wait +
  60 s, before settle + 100 s);
- an exclusive claim file, `sleep-guard.log.claim`: the guard creates it
  (`guard pid=... at=...`) right before its request, after its reads, then
  checks the cancel file and the window once more; the window's stand-down
  (`om_guard_cancel`) writes the cancel file and tries to create the same
  file (`window pid=... at=...`). Exactly one side holds it. A window that
  holds it cancels the wake (the guard can never ask any more); one that
  does not keeps it (`sleep_wake_kept`, with the command that removes it
  once the Mac is awake);
- `rc=timeout` and a negative rc are `outcome unknown (only sudo was
  stopped, the root pmset may still ask for the sleep):
  slept_since_request=yes|no|unknown` (from `kern.sleeptime`), never
  "nothing slept", and the wake is kept. An rc of 1 or more (sudo or pmset
  refused) and `rc=error` (sudo never started) still cancel it.

**4. The EXIT trap never told the guard to stand down** (medium). A
`SLEEP=1 LEAK_CAPTURE=1` window stopped by Ctrl-C or `timeout` within the
settle ran its trap (capture stops first, seconds of `sudo kill` and
polls) while `$$` stayed alive; the guard found the window alive and no
cancel file, slept the Mac, and the trap then cancelled the only wake.
Fix (`harness/real-relay-window.sh`, `harness/owner-modes.sh`): every EXIT
trap of the window now runs `om_on_exit_first` before anything else (an
armed guard is stood down at once, through the claim), and `om_on_exit`
cancels the dated wake only when no request can still sleep the Mac
(`om_request_pending`: the guard holds the claim and its log shows no
verdict, a timed-out or signalled request, or an accepted one whose wake
the window has not seen); otherwise it keeps the wake. A SIGKILLed window
runs no trap; its guard still refuses when it finds the window gone right
before the request.

**6. `bounded()` missed address shapes it promises to mask** (low).
`192.0.2.7.` and tcpdump's `192.0.2.7.5353` were kept (the IPv4 lookahead
refused a following full stop), `::ffff:192.0.2.7` kept three octets (IPv6
ran first and took `::ffff:192`), and a full 8-group IPv6 before a colon
was kept. Fix (`harness/sleep_guard.py`): IPv4 is four dotted octets not
next to another digit, masked before IPv6; IPv6 is any colon-separated run
of hex groups with an optional zone, masked when it has `::` or at least
three colons, a lone trailing colon kept outside the mask (so a time of day
such as `11:13:54:` stays); a MAC is also masked before a colon or a full
stop. Over-masking is the safe side (a five-part dotted number loses four
parts).

**Tests.** Rust (`src/identity_authorization_tests.rs`): the probe cache
retries failed and unavailable probes, keeps allowed and denied and then
never probes again, and `proof_probe` goes through it (no `OnceLock` left).
Python (`tests/test_assemble_observe_staging.py`): install refusals for
v25, v25.1, v26, v29 and v29.9 with their messages; v29 installed with kept
v24, v25, v26, v28 and v30 copies, a failed v30 install restoring every
host, a verified one disarming v29 (the replaced app), v25, v26 and v28 with
their reasons and keeping v24 and v30, then an idempotent v31 that keeps
the replaced v30; `disarm-weak-host` over 13 versions (v26, v27, v29,
v29.99.1 now weak; v30 and v30.0.1 not); the bounds pinned in the three
places and the corrected Rust doc; an uninstalled v29 (provider gone)
disarmed; `proof_probe_failed` and `_unavailable` advice without the
sandbox claim; a 43 s request under `SLEEP_GUARD_CALL_S=60` waited for and
passed (the wake cancelled only at exit, after the request returned), with
the rollback's new extra (`rollback_s=600`); a timed-out request whose root
pmset survives sudo (a fake sudo that keeps pmset as its child) keeps the
wake and never says "nothing slept"; SIGTERM right after the go with a
capture slow to stop: the guard refuses `cancelled`, the window holds the
claim, nothing sleeps and the wake goes at exit; SIGTERM during the
request: the guard holds the claim, the wake is kept and never cancelled;
the guard against a window's claim (no request) and its own claim by pid;
16 masking cases and a no-leak check. Changed: the v26 bound pins (now
three values) and the v26 test's install versions (v30, v31). New fakes:
`FAKE_SLEEPNOW_HOLD_S`, `FAKE_SUDO_PMSET_CHILD`, `FAKE_INT_DELAY_S`.

**Before the fix**: run against the HEAD scripts, every new or changed
Python test failed (26 failures and 1 error across 12 tests: the v26 to v29
installs, disarms and pins, the two advice cases, the four window cases,
the claim case and seven masking cases); the Rust test does not build
against HEAD (no `ProbeCache`), and a mutant that keeps every probe result
fails it.

**Mutants**, each applied alone, killed by the named new tests and
restored byte for byte: the window's LEAK_CAPTURE trap without
`om_on_exit_first`; `om_request_pending` never pending; the old verdict
wait; `rc=timeout` read as a refusal; the guard skipping its claim; the
window overwriting the guard's claim (no `set -C`); install-app.sh's bound
back to 26; pipeline.py's bound back to 26; one advice for every
`proof_probe_*`; the old IPv4 lookarounds; IPv6 masked before IPv4; and in
Rust a cache that keeps every probe result. All 12 are killed.

**Standard check** (the `timing-reviewer_a` lock, read right before each cargo
call, was absent every time; `nice -n 10`, `-j 2` and `--test-threads=2`
because the staging suite ran at the same time; free space 46 to 51 GB):
- `cargo fmt --check` clean (after `cargo fmt` rewrapped one new assert);
  Clippy `-D warnings` (all features, all targets) clean.
- NE lib tests: 785 passed + 5 ignored (784 + 5 before; the native
  authorization tests skip below `~/Documents` as before and were not run
  from a copy this time: the change does not touch them).
- Release bins (`--all-features`, toolchain 1.97.1,
  `MACOSX_DEPLOYMENT_TARGET=14.4`): `aegis-ne-host` sha256
  0779c8c32faab9ddd3cc5b6ce383fca2d662a69dfc9025fa829a83f633a3fc77,
  `aegis-ne-provider` sha256
  25bb14bf29aae4eb39fe8ba484230cc30dc72ca3776de8be550618e91028fab3 (local
  build of the uncommitted tree, not a release identity). `dyld_info
  -imports`: the provider still imports no `AuthorizationRightSet`.
- Staging Python: 330 OK (325 plus 5 new) in 47.4 min;
  `tests/test_installed_run_harness.py` 43 OK.
- `bash -n` clean on every `harness/*.sh`, `packaging/*.sh` and
  `build-observe-helper.sh`; `harness/sleep_guard.py` compiles under the
  system Python 3.9.6; `git diff --check` clean.
- NE `Cargo.toml`, every `Cargo.lock` and the workflows unchanged.

**Not executed:** no installed app, window, prompt, sudo, `security
authorizationdb` write, notarytool, live capture or network change. The
change-and-incident log and the beta-exit register (`docs/operations/`)
are outside this batch's paths and were not edited. Open for the owner
after a v30 build from this source is installed: the v26, v27, v28 and v29
backups in the install state directory lose their host executables at the
verified install, or are reported as protected by App Management (then the
owner moves them to the Trash in Finder); a kept v29 `--remove-filter`
then cannot run. Still open by design: a request that succeeds only after
the dated wake has passed sleeps the Mac without a wake ahead (the guard
asks only while that wake is at least 15 s ahead, and a request normally
returns at once).

### B-06 S23b (v31): no renewal dial beside the armed guard, no teardown for a renewal that cannot help (source only), 26 October

Client-only fixes for what `window-v30-ifswitch-r3` showed (analysis:
`~/.aegis-lab/handoff/b06-renewal-transport-2026-10-26.md`). Nothing was
built for signing, notarized, installed or run against the installed app;
no window, sudo, live capture or network change. The owner's S20
Mac-sent criterion is unchanged (only relay transport and link
maintenance are excluded) and no exemption was added anywhere: the
window's 21 authority SYNs stay a valid FAIL receipt. B-06 remains
**NO-GO**.

**What the window showed.** The certificate (not_after
2026-10-28T11:43:50Z) was due. The start-path attempt (before the arm)
and a mid-session attempt 63 s later both timed out at TCP connect to
the authority's port 9445, which never answered from Ethernet or Wi-Fi
(29 SYNs, no SYN-ACK, RST or ICMP; port 443 of the same host answered in
the same seconds). The second attempt sealed a session that had been back
for 5 s (`session_lost identity_renewal_due`), held the tunnel down 9.8 s
and sent 21 SYNs on the physical interface. The S20b filter let them out
(`allow_authority:21`) while `leak_review.py` counted them as Mac-sent
leaks (`no_mac_sent_leak_physical` FAIL). With the authority unreachable
the provider would have sealed again on every backoff step (about 160
teardowns before `not_after`), and every Connect in the Due window added
the 6.3 to 20 s exchange before any settings.

**1. Interim fail-closed rule: no dial beside the armed guard**
(`identity_renewal.rs`, `leak_guard.rs`, `apple.rs`). While the process
leak guard is armed (by any epoch or provider instance), the provider
dials no tuple other than the armed relay's (`Gate::dial_refused`; a torn
gate read refuses every dial). `before_capture` checks it right before
the exchange (and once more inside it), the renewal monitor before any
seal. A renewal that falls due while armed is **deferred**: nothing is
dialed, counted or rescheduled, the old certificate is captured (a
journaled request keeps `identity_renewal_pending`, an expired identity
`session_identity_expired`), `cert-status` reports `deferred:guarded`, the
log says `identity_renewal state:deferred:guarded attempt:N remaining_s:N`
when the deferral begins (not on every check; v31 review: once per
deferral, whether the step or the monitor sees it first), and a forced
`--renew` ends with it. It runs at the next provider start, whose step runs before that
start's arm, while the gate is Open.
The S20b authority allowance is **removed from the filter entirely**:
`Gate::arm` takes the relay only, `Snapshot` has no authority, and TCP,
later fragments and quoted ICMP errors of the authority's own port drop
like any other flow. It is kept nowhere: outside the armed span the gate
is Open (rule R0) and needs no allowance, which covers every renewal that
can still run (the start path, its receipt recovery of a journaled
request, and the receipt-only recovery after expiry, all before the arm).
An authority that is the relay's own tuple (option B, below) is relay
traffic and is not deferred. `Reason::Authority` (`allow_authority`, always
0) and the `filter-status` key `authority_armed` (always false) stay on the
wire, so v26 to v30 hosts and providers still decode it. The arm's log line
now ends `renewal:deferred|via_relay|none` instead of `authority:<family>`.

**2. No teardown for a renewal that cannot help** (`identity_renewal::judge`).
The monitor's due rule (`decide`) is unchanged; a seal now also needs, first
match deciding: the dial allowed (else `DeferGuarded`); not after a
transport-class failure with no journal, unless forced (`connect_timeout`,
`unavailable`, `interface_unresolved`; else `HoldTransport`, logged
`state:held:transport` once: the attempt rides the next natural rebuild or
provider start; v31 review: only until the last stretch before expiry,
`transport_hold_ends_at`, one hour before `not_after` and at most half the
time from due, where the backoff alone paces the seals); the live session
at least the S17 stable period (30 s)
old (else `HoldYoung`, `state:held:young`; a forced renewal waits too).
`AdmittedEngine::live_since` is set when the epoch turns Running and at
every swap. An attempt due within one `CHECK_INTERVAL` (5 s,
`FOLD_SECS`) runs in the current step (a concurrent unplanned rebuild or
the start) instead of a seal moments later: v30-r3's rebuild #2 logged
`not_due next_s:4` and was sealed 5 s after it came back.

**3. The backoff and last outcome across epochs** (`Carry`,
`RenewalHandle::process`, `EpochPins::with_renewal`). The provider start's
handle keeps its record in process memory, keyed by the certificate
window and the import generation: attempts, next attempt, last failure,
when the failing run began, the starved flag, the deferral. A fresh epoch
takes it up once (`carry_in`), so a Connect within the backoff logs
`state:not_due` and adds no exchange before its settings (v31 review:
except beside a journaled request, whose next attempt is not taken up: that
Connect tries its receipt recovery at once, since it is refused otherwise
and `--renew` has no epoch to force it). Another window
(a renewal or a new import) or generation starts fresh. `cert-status`
answers from the kept record of the current import generation while no
epoch runs (before v31: `no_epoch`; an import or forget since hides an
older identity's record); `--renew` still needs an epoch. The record
never outlives the provider process and holds no material.

**4. One connect after a starved step** (`renewal_exchange::Dials`). Every
connect attempt is counted. When every connect of the last step timed out,
the next step makes one connect attempt (2 s) instead of three (6.3 s),
back to three once any connect succeeds (a refused connect is an answer
too). The log shows `state:start attempt:N connects:N` and
`state:failed:<class> attempt:N next_s:N dials:N`.

**5. `connect_timeout` split from `timeout`.** `connect_timeout` is a TCP
connect that never completed (its 2 s budget, or an attempt's or the step's
budget ending during it): network reachability. `timeout` is now only a
timeout once connected (outer TLS and H2 carrier, inner TLS, challenge to
response, or a budget after the connect): an authority fault. Only
`connect_timeout`, `unavailable` and `interface_unresolved` are transport
class. A step runtime that cannot be built is `local_refused` (v30: it was
reported as `timeout`).

**6. The failure surfaced.** `cert-status` gained `failing_since` (sent only
when set, so a v26 to v30 host still decodes a report with no failure) and
the state `deferred:guarded`. After an answered `--status` or `--ping`, the
host asks `cert-status` once (bounded by 3 s and the 10 s XPC watchdog) and
prints one line on **stderr** when renewal needs attention, address-free
(stdout keeps exactly the verb's JSON line, which the scripts parse):
`renewal failing (<class>) since <UTC>, expires at <UTC>, N attempts`,
`renewal deferred:guarded (due since <UTC>; runs at the next connect),
expires at <UTC>, N attempts[, last failure <class> since <UTC>]` or
`renewal expired at <UTC> (N attempts): import a new identity`.

**7. Harness evidence** (`harness/real-relay-window.sh`; no criterion
changed). Every `results.tsv` row has two more columns, its UTC start and
end (`YYYY-MM-DDTHH:MM:SS.mmmZ`, `/usr/bin/perl` `Time::HiRes`). A row
starts where the row before it ended (the first at the window's start),
so a check made since the row before ran inside its interval (v31 review:
a row reporting a check made before an earlier row was written starts
where the row before that check ended, `result_since`; the rows are listed
in the [harness README](harness/README.md#real-relay-window-rows-utc-start-and-end-and-the-session-summary-b-06-v31)),
and the overlap with a provider
rebuild is computed, not inferred from the status column (v30-r3's
`ifswitch_tcp_echo_v4` and `dns_a_fakeip` had to be placed by order). A new
`window_session_summary` info row, from `provider.log` (connect to after the
disconnect), counts `session_lost` by cause, `session_rebuilt`,
`reasserting on` and the renewal's `state:start`, `state:deferred:*` and
`state:held:*` lines; the `ifswitch_log_*` and `sleep_log_*` rows still
count from their owner action only.

**Option B stays the transport decision.** The deferral is the interim
fail-closed rule until the authority is reachable through the relay's own
443 endpoint (option B of the analysis: a relay enrollment route, the executor's
server lane, then a profile whose `enrollment.authority_server` is the
relay tuple). Under B1 the rule is a no-op: the renewal's dial is the
relay tuple, allowed while armed, and items 2 to 6 govern it. Until then a
renewal runs only at a provider start; a session that spans the rest of
the lifetime expires fail-closed with `session_identity_expired`, and the
`--status`/`--ping` line and `remaining_s` warn first. The test CA's
notAfter is 2026-10-28 11:52:13 UTC and the issuer signs 86400 s, so the
authority refuses any renewal after 2026-10-27 11:52:13 UTC ("cannot outlive
its issuer"); testing renewal past then needs a new CA and profile.
Details in [known limits](../../../docs/platforms/macos/known-limits.md#certificate-renewal-while-connected-v31).

**Tests.** Rust (`src/identity_renewal_tests.rs`, `src/renewal_exchange.rs`,
`src/leak_guard_tests.rs`, `src/apple.rs`): a loopback authority that never
answers (`Blackhole`: a listen queue of one, full, so every SYN is dropped
and each connect times out, as 9445 did) in the Due window: a provider
start makes three connects (at least 6 s), keeps the old certificate,
journals nothing and reports `failed:connect_timeout` with
`failing_since`; the monitor over every 5 s check of the following backoff
steps seals zero times (`HoldTransport`; v31 review: up to the last stretch
before expiry, where it seals); the next epoch on the same carry
returns in under 1 s with no dial and the same backoff; the next due step
makes one connect (2 to 4 s) and doubles the backoff, keeping the run's
start. A renewal due beside the armed guard (`ARMED_RELAY` test override)
dials nothing, records no attempt, reports `deferred:guarded`, ends a
forced request, refuses a torn read too and renews at the next start
(guard Open); the relay's own tuple renews while armed; a journal and an
expiry keep their refusals with no dial. The monitor table (`judge`) for
guarded, young, unknown age, stable, transport and non-transport classes,
journaled and forced; a deferred epoch over its whole Due window never
seals and seals once unguarded. The carry by window and generation, a
handle without one, a record written only when it changed, and
`cert-status` from it (hidden under another import generation). Three connects again after
a connect succeeded; an attempt due within 5 s folded, one due in 7 s not;
`Dials` classification; the UTC formatter (leap days, 9999-12-31); the
renewal line's three forms and `None` while healthy; the wire
(`failing_since` only when set, v30's eight keys decode, a since without a
class refused); the host's line only after an answered `--status` or
`--ping`; stable log fields. Leak guard: authority TCP both ways, IPv6,
later fragments and quoted ICMPv4 and ICMPv6 errors of the authority port
drop; `dial_refused` of the gate and its snapshots; the arm's route
tokens. Python (`tests/test_assemble_observe_staging.py`): every row of a
window has six columns, ISO UTC times, start at most end, each start the
previous end, within the run; the window summary's exact counts and
sorted causes, its order after `disconnect_verified`, a quiet window and
no provider log (`unavailable`).

**Changed existing tests** (each encoded the removed S20b allowance or a
shape it changed; no expectation was weakened): `leak_guard_tests.rs`'s
`guarding()` helper and `armed()`/`armed6()` lost the authority endpoint;
`authority_tcp_is_allowed_only_while_armed_with_that_authority` became
`authority_tcp_drops_while_guarding_since_v31` (every allowance it asserted
is now a drop); the ICMPv6 and ICMPv4 errors quoting the authority port,
the authority-on-its-own-host fragments and the inbound reading of
`direction_any_prefers_the_outbound_reading_when_both_allow` now drop; the
arbitrary-frames test no longer accepts `Reason::Authority`; the gate tests
arm the relay alone. `apple.rs`'s
`leak_guard_arms_with_the_recorded_endpoints_and_fails_closed_without_them`
asserts the relay-only arm and the route. Mechanical only (the parameter
that carried the allowance is gone, or one field more): every other
`Gate::arm`/`arm_at` call lost its `None` authority argument
(`leak_guard_observe_tests.rs`, `leak_guard_outbound_tests.rs`,
`provider_xpc_tests.rs`, `packet_engine_burst_tests.rs`); two
`CertStatusReport` literals in `identity_renewal_tests.rs` gained
`failing_since: None`; the four `results.tsv` row parsers of the window
test classes unpack the two new columns. No other existing test changed.

**Mutants** (each applied alone, killed by the named tests, restored byte
for byte). Rust (23, all killed): the step's guard check removed (the
exchange's re-check still defers, but the attempt is recorded); the gate
never refusing a dial; the monitor sealing beside the guard; no
transport hold; `connect_timeout` not transport class; young sessions
sealed; always three connects; never starved; no carry taken up; the
carry ignoring the generation; no fold; the failing run restarting at each
failure; the deferral not surfaced; a deferral keeping a forced request; a
connect cut by a budget read as `timeout`; `failing_since` always sent; a
since without a class accepted; the line's since from the last attempt;
the UTC formatter's leap month; the monitor reading no recorded authority
as unguarded; the dial count not recorded; the carry written on every
check; an older identity's kept record reported after an import or
forget. Harness (8, all killed): rows not chained; the end column printing
the start; no milliseconds; no summary row; causes unsorted; every
`reasserting` counted as on; an empty log not `unavailable`; holds counted
as deferrals.

**Standard check** (the `timing-reviewer_a` lock, read right before each cargo
call, was absent until 21:40 UTC: `nice -n 10`, `-j 4` and
`--test-threads=4` at first, `-j 2` and `--test-threads=2` once the staging
suite ran beside the builds; no cargo call ran after the executor's lock appeared,
and the running staging suite was reniced to 10; free space 30.4 to 41 GB:
the NE crate's own debug outputs were removed with `cargo clean -p` when
the mutant builds brought it near 30 GB):
- `cargo fmt --check` clean; Clippy `-D warnings` (all features, all
  targets) clean.
- NE lib tests: 798 passed + 5 ignored (785 + 5 before: 13 new), on the
  final source (an earlier full run, before the last carry change and the
  `Dials` unit test, had 797 passed).
- Release bins (`--all-features`, toolchain 1.97.1,
  `MACOSX_DEPLOYMENT_TARGET=14.4`): `aegis-ne-host` sha256
  e2e4313ef92f888c4aef0d8e61121ef6c615507e486394daa51617d597f10231,
  `aegis-ne-provider` sha256
  c2563f0aa3ec8a29193dc521e303f0c14dd1555f35cc1c125c2b409295925cbc (local
  build of the uncommitted tree, not a release identity); the provider
  still imports no `AuthorizationRightSet`.
- Staging Python: 332 OK (330 plus 2 new) in 51.7 min;
  `tests/test_installed_run_harness.py` 43 OK.
- `bash -n` clean on every `harness/*.sh`, `packaging/*.sh` and
  `build-observe-helper.sh`; `git diff --check` clean.
- NE `Cargo.toml`, every `Cargo.lock` and the workflows unchanged.

**Not executed:** no installed app, window, prompt, sudo, notarytool,
live capture or network change; the loopback authority never left the Mac.
The change-and-incident log and the beta-exit register (`docs/operations/`)
are outside this batch's paths and were not edited. Open: a v31 build
installed and activated; then, before 2026-10-27 11:52:13 UTC if the
authority answers, one renewal at a Connect (`state:start` before
`leak_guard armed`), and in a connected window no `allow_authority`, no
authority SYN, `deferred:guarded` once due, and the new `results.tsv`
columns and `window_session_summary`; the IFSWITCH rerun once renewal is not
due or succeeded. Option B needs the executor's server route and a new profile.

### B-06 v31 review findings: a transport hold that never ended, a stop read as a connect timeout, the carry after a resumed response and beside a journal, a deferral logged twice, and row times (source only), 27 October

Six confirmed findings of the review of the v31 source (`8b08dd8b`), fixed
in source on top of it. Nothing was built for signing, notarized, installed
or run against the installed app; no window, prompt, sudo, live capture or
network change. No leak check, leak criterion or security gate was
weakened, and the owner's S20 Mac-sent criterion is unchanged (only relay
transport and link maintenance are excluded). B-06 remains **NO-GO**.

**1. The transport hold never ended** (medium; `identity_renewal::judge`).
Under option B (the authority is the relay's own tuple, so nothing is
guarded) one transport-class failure with no journal (a short
`connect_timeout` in a network blip, a connection closed before the
challenge, `interface_unresolved`) turned every later check into
`HoldTransport`, with no term for the lifetime left. A stable session with
no path change, lease loss or wake never rebuilds, so the "one last attempt
before expiry" that `failed()` schedules never ran and the certificate
expired while the relay and the authority were reachable. (The review's
verifier found its Busy sub-claim wrong: a Busy or Unavailable answer comes
after the request is journaled, and a journal is never held.) Fix: the hold
ends at `transport_hold_ends_at`, `LAST_STRETCH_SECS` (one hour) before
`not_after` and at most half the time from due. From there the backoff
alone paces the seals (60 s doubling to 15 min): the expiry tears the
session down anyway. The guard's deferral and the young-session hold still
come first. A 24 h certificate that failed once in transport is now held
until 23 h and then sealed for an attempt at each backoff step.

**2. A provider stop during a connect counted as a connect timeout** (low;
`before_capture`, `renewal_exchange::Dials::settle`). The stop branch drops
the exchange, possibly inside a connect; `settle()` then counted that
connect as timed out and set `starved` (kept in the process carry), so the
next Connect, the only moment a deferred renewal can run, made one connect
instead of three, and `last_attempt_at` and `last_dials` were overwritten
for a step that recorded no attempt. Fix: after `Interrupted::Stopped` the
step settles nothing and keeps the connect count, the starved flag and the
last attempt as they were.

**3. A saved response finished at a start left the predecessor's record in
the carry** (low; `before_capture` step 1). The trigger, as the verifier
corrected it: `accept()` saves `online-response.json` and a later Store
write of `finish_response` fails (`local_refused`, the request and the
response kept, `pending`); the record kept in the carry is the
predecessor's. The next start in the same process finishes the response
and returned before `carry_in`, so that epoch never named its import
generation and never wrote the carry. While disconnected, `cert-status`
reported the old window (`pending`, after its `not_after` `expired` and the
host's `import a new identity` line) with a fresh certificate installed.
Fix: the resume path calls `carry_in` right after `renewed`, so the carry
holds the successor's record (`renewed_pending_ack`, `valid` once a session
admits it).

**4. A journal plus the carried backoff refused every Connect for up to
15 min** (low; `RenewalState::carry_in`). A start that journals a request
and gets no answer is refused with `identity_renewal_pending`. Each later
Connect within the carried backoff logged `state:pending` and was refused
without trying receipt recovery, with no override: `--renew` answers
`no_epoch`, because the refused start left no epoch. Fix: beside a
journaled request (`pending`, as just observed), `carry_in` takes up the
attempt count but not the next attempt, so a Connect tries its receipt
recovery at once, as up to v30, and the backoff after another failure
keeps doubling. Within an epoch the backoff paces rebuilds as before, and a
Connect with no journal still waits out the carried backoff (the old
certificate carries traffic meanwhile).

**5. One guarded deferral could be logged twice** (low; `monitor_step`). The
step's `defer` logged when the record was not deferred, the monitor when
its own last verdict changed. A natural rebuild's step that deferred first,
then the monitor's next check, logged `state:deferred:guarded` again, and
so did every guarded check after a not-live one, inflating
`window_session_summary`'s `renewal_deferred`. Fix: the monitor logs a
deferral only when it begins (the record not yet deferred), the rule
`defer` uses. The held lines are unchanged.

**6. Row times did not always contain the check a row reports** (low;
`harness/real-relay-window.sh`, `controls.sh`, `netloss.sh`,
`owner-modes.sh`, `harness/README.md`). A row always started at the
previous row's end, so a row reporting a value measured before an earlier
row was written lay wholly after its check. Fix: `result_since FROM`
starts such a row where the row before its check ended (a saved
`RESULT_FROM`), and the window's start (`WINDOW_FROM`) is now taken before
its first baseline read. The audit found `physical_v6_baseline`,
`filter_preflight`, `leak_capture_ifaces`, `leak_window_connected_at`,
`disconnect_v6_addr`, `netloss_addr_v6_count`, `ifswitch_route_changed`,
`ifswitch_leak_window_disconnect_at` and the positive control's
`probe_failed_<if>`, `filter_drop_delta_<if>`, `bound_fresh_<if>` and
`bpf_order_<if>` (`filter_drop_delta_<if>` also when written right after
its probes: its first read precedes `probe_failed_<if>`). The harness
README lists them and says that a review written after the disconnect
(from a capture, the provider log or the counters across the window)
contains the review, not the span it reviews. No verdict, row name, row
order or column changed.

**Tests.** Each new test fails on the unfixed source and passes on the
fixed one, both run: the Rust tests against HEAD's `identity_renewal.rs`
with only the test log hook and the `transport_hold_ends_at` helper added,
the Python tests against HEAD's four harness scripts. Rust
(`src/identity_renewal_tests.rs`):
`renewal_transport_hold_ends_in_the_last_stretch_so_a_session_renews_before_expiry`
(the stretch's bounds; one connect timeout, then every 5 s check to
expiry: the first seal falls exactly at the stretch and none before it; a
sealed rebuild half an hour before `not_after` renews against a loopback
authority);
`renewal_stop_during_a_connect_counts_no_connect_timeout_and_records_no_attempt`
(a `Blackhole` connect stopped after 300 ms: not starved, `last_dials` and
`last_attempt_at` kept, no attempt counted);
`renewal_saved_response_finished_at_the_next_start_replaces_the_carried_record`
(cut at `certificate_replaced`, then a carried start: `cert-status` from
the carry names the successor, `renewed_pending_ack`, then `valid`);
`renewal_journaled_request_is_recovered_at_the_next_connect_despite_the_carried_backoff`
(Busy answers journal the request, the next carried start recovers it at
once as `attempt:2`; `carry_in` with and without a journal);
`renewal_one_guarded_deferral_is_logged_once_by_the_step_and_the_monitor`
(through a test-only recorder of the renewal log lines, `tests::record_log`:
one line for a step and two monitor checks with a not-live one between, one
more for a new deferral, one for a whole guarded Due window). Python
(`tests/test_assemble_observe_staging.py`):
`test_a_row_that_reports_an_earlier_check_still_contains_it` (the
preflight read's file time inside `filter_preflight` and after the
baseline's start; `disconnect_v6_addr` from `disconnect_v6_route`'s start;
`filter_counters_after` still around its read) and
`test_positive_control_rows_start_before_their_probes_and_filter_reads`
(both reads' file times against the four per-interface rows, written right
after the probes and after the disconnect, plus `leak_window_connected_at`
and `leak_capture_ifaces`), with a shared `assert_rows_chain`.

**Changed existing tests** (each encoded a defect fixed here; no expectation
was weakened):
`renewal_monitor_seals_zero_times_over_every_backoff_step_after_a_transport_failure`
became `renewal_monitor_seals_zero_times_before_the_last_stretch_after_a_transport_failure`
(no seal up to the stretch, as before; then every check seals until
`not_after` and none after);
`renewal_unreachable_authority_backs_off_across_epochs_with_one_connect_and_no_seal`
became `..._and_no_early_seal` (its monitor run, which went past the
stretch, now ends there, and the stretch's first check seals);
`renewal_monitor_never_seals_beside_the_guard_after_a_transport_failure_or_a_young_session`
gained the stretch (held before it, sealed at it and up to `not_after`, the
guard and a young session still first). Python:
`test_every_row_carries_its_utc_start_and_end_and_the_rows_chain` checks
the chain through `assert_rows_chain` and that exactly `filter_preflight`
and `disconnect_v6_addr` start early in that window;
`test_a_plug_switch_recovers_and_both_captures_are_reviewed` and
`test_the_address_phase_turns_ipv6_off_and_back_to_automatic_and_counts_only`
gained the chain and the early rows' starts;
`test_the_rollback_cancel_gate_is_unchanged_and_the_v6_rows_follow_it`
looks for `disconnect_v6_addr`'s new `result_since "$V6_FROM"` call (and
`V6_FROM`) after the unchanged gate, as the first full staging run of this
batch showed (`substring not found`). No other existing test changed.

**Unfixed-source runs:** the 5 new and 3 changed Rust tests failed
against the unfixed `identity_renewal.rs` (each at the assertion its
finding names: `HoldTransport` where a seal was due, 3 deferral lines for
one, the predecessor's window from the carry, `identity_renewal_pending`
with no dial, `starved` after a stop), and the 2 new and 3 changed Python
window tests failed against HEAD's four harness scripts.

**Standard check** (`nice -n 10` throughout; the `timing-reviewer_a` lock, read
right before each cargo call, was present for the first one, `-j 2` and
`--test-threads=2`, and absent for every later one, `-j 4` and
`--test-threads=4`, except one targeted rerun that kept 2; free space 30.1
to 32.1 GiB, above 30 throughout):
- `cargo fmt --check` clean; Clippy `-D warnings` (all features, all
  targets) clean, the crate re-checked on the final source.
- NE lib tests: 803 passed + 5 ignored (798 + 5 before: 5 new), on the
  final source. One full run of the same Rust code had 802 passed and 1
  failed: `flow_pool::tests::pooled_writes_wait_while_more_than_notsent_lowat_is_unsent`
  (a loopback send-buffer timing assertion; `flow_pool` is untouched
  here); it passed alone three times and in the three other full runs.
- Release bins (`--all-features`, toolchain 1.97.1,
  `MACOSX_DEPLOYMENT_TARGET=14.4`): `aegis-ne-host` sha256
  cb9de829d57d0ddcd15e7e082e4f97a2d61cf96a553097e559739b522a3632ba,
  `aegis-ne-provider` sha256
  39fa0f06907153872d692225e396f412a79c98209cb6bbb51c057735d984f257 (local
  build of the uncommitted tree, not a release identity).
- Staging Python: 334 OK (332 plus 2 new) in 52.9 min; the full run before
  the static test's update had 333 OK and that 1 error.
  `tests/test_installed_run_harness.py` 43 OK.
- `bash -n` clean on every `harness/*.sh`, `packaging/*.sh` and
  `build-observe-helper.sh`; `git diff --check` clean.
- NE `Cargo.toml`, every `Cargo.lock` and the workflows unchanged.

**Not executed:** no installed app, window, prompt, sudo, notarytool, live
capture or network change; every authority was loopback. The
change-and-incident log and the beta-exit register (`docs/operations/`)
are outside this batch's paths and were not edited. Still open as in v31:
an installed v31 build, a renewal observed at a Connect, and option B
(the executor's server route and a new profile).

### B-06 S24 endurance and heavy-inbound-load windows (source only), 27 October

Two new opt-in modes of `harness/real-relay-window.sh`, for the GO gates
"endurance" and "burst behaviour under heavy inbound load with the filter
on". They are implemented in `harness/endurance-load.sh` (sourced like
`netloss.sh`, `owner-modes.sh` and `controls.sh`) and
`harness/endurance_review.py`. Both run without sudo. They reuse the
window's connect, detached rollback, `timing-reviewer_b` lock (held for the
whole window), `timing-reviewer_a` refusal and verified disconnect, and each
refuses beside any other mode before connecting.

- **`ENDURANCE=1` (S24a).** It runs one cycle every `ENDURANCE_PERIOD_S`
  (60 s, 15..600) until `ENDURANCE_S` (7200 s, 600..86400). Each cycle is
  bounded below its period (38 s at 60 s) and does the following:
  - a bounded provider-log read, read once more after a 1 s settle when a
    loss looks pending;
  - at the same time: whoami, a TCP echo, a UDP echo, a TXT query through
    the relay, HTTP by name, `host --status` (phase and v31 renewal line)
    and the provider's pid, RSS and %CPU.

  There is one `endurance.tsv` row per cycle, and seven summary rows:
  - `endurance_cycles` (99% of the cycles);
  - `endurance_longest_gap` (no two failing cycles in a row; a missed slot
    counts as failing);
  - `endurance_connected_throughout`;
  - `endurance_provider_stable`;
  - `endurance_rss_growth` (at most 64 MiB from the cycle at 10 minutes);
  - `endurance_rebuilds` (recoverable causes only, each rebuilt before the
    next cycle's probes);
  - `endurance_renewal` (info).

  It refuses beside `LEAK_CAPTURE=1` and in these cases:
  - a certificate `not_after` (`host --cert-status`) earlier than the
    run's end + 30 min, or unreadable;
  - a handoff `expires_utc` earlier than the run's end + 15 min;
  - free space below 31 GiB.

  The rollback grows by the run; the provider-log read after the
  disconnect gets 60 + `ENDURANCE_S`/30 s.
- **`LOAD=1` (S24b).** It needs the filter attached. `LOAD_STREAMS`
  (4, 1..8) concurrent downloads of `LOAD_URL` go through the tunnel, cut
  at `LOAD_BYTES / LOAD_STREAMS` (200 MiB in total by default) within
  `LOAD_BOUND_S` (180). While they run, the window repeats the 24- and
  90-flow bursts with their thresholds, a TCP echo and a UDP echo. It reads
  the filter before and after. The rows are `load_download`,
  `load_throughput`, `load_flow_burst_24`, `load_flow_burst_90`,
  `load_tcp_echo_v4`, `load_udp_echo_v4`, `load_concurrent` (each check
  ended while a stream still ran), `load_connected_throughout` and
  `load_filter_counters` (deltas, mode, drop-ring overflow). With
  `LEAK_CAPTURE=1` the capture bound covers the load. That window refuses
  unless free space less `LOAD_BYTES` + 1 GiB stays at or above 31 GiB.

Existing changes, all additive:
- `burst()` takes an optional row prefix (`load_`).
- `collect_provider_log` reads within `PROVIDER_LOG_BOUND_S` (60, as
  before, unless `ENDURANCE=1`).
- The lock line names the mode and `ends_by` only in these modes.

A window without either mode writes every row as the harness at `d0635ebb`
did. A test compares the two with and without `LEAK_CAPTURE=1`, and with
both bursts exactly at their thresholds. No
existing check, verdict, row or criterion changed. S20
(`no_mac_sent_leak_physical`) and `leak_review.py` are unchanged.

Full detail: [harness README](harness/README.md#endurance-and-heavy-inbound-load-b-06-s24),
[operate](../../../docs/platforms/macos/operate.md#endurance-and-load-windows-s24) and
[known limits](../../../docs/platforms/macos/known-limits.md#endurance-and-load-windows-s24-harness).

**Tests** (`tests/test_assemble_observe_staging.py`, fake commands and a
virtual clock): 35 new tests.
- `RealRelayWindowEnduranceTests` (23):
  - a pass case;
  - 1 failure in 100 cycles (passes) and 1 in 41 (fails);
  - two failing cycles in a row, and slots missed during a clock jump;
  - a provider restart and a crash;
  - RSS growth at 64 MiB (passes) and 2 KiB above it (fails);
  - Disconnected after a cycle and during a wait;
  - a window that never connects;
  - rebuilt, late-rebuilt, unrebuilt, final-pending, non-recoverable,
    `session_failed` and unread-log cases;
  - each preflight refusal, the bounds, and the provider's recoverable
    codes and ring size read from the Rust source.
- `RealRelayWindowLoadTests` (11):
  - a pass case;
  - a short download, a download past its bound and a stream its bound
    did not stop;
  - a failed burst under load;
  - a `session_lost` during the load, and no provider log;
  - downloads that end before the checks;
  - a window that never connects;
  - `LOAD=1 LEAK_CAPTURE=1` with its capture bound and leak rows;
  - each refusal, the disk floor with a capture among them.
- `RealRelayWindowWithoutS24ModesTests` (1): a window without the modes,
  with and without a capture and with both bursts at their thresholds,
  row for row against the pre-S24 harness.

Each new check was removed or weakened in a scratch copy of the package
(63 mutants), and every mutant was killed by its test. Two mutants first
survived and their tests were tightened:
- the stop on a bad status during the wait between cycles (the next
  cycle's start also stopped the run): the test now requires the stop at
  the first bad sample;
- a changed burst threshold: the no-change test gained the at-threshold
  variant.

Full staging suite: 369 OK (334 + 35) in 60.4 min.
`tests/test_installed_run_harness.py`: 43 OK. `bash -n` was clean on every
`harness/*.sh`, and `git diff --check` was clean. Nothing ran cargo, and
no Rust file changed.

**Not executed:** no installed app, window, sudo, relay or network. The
modes have run only against fake commands on a virtual clock. The
change-and-incident log and the beta-exit register are outside this
batch's paths and were not edited.

### B-06 S24 review fixes (source only), 27 October

A review of the S24 batch (`ab05badb`, `05b9fe47`) confirmed sixteen
findings, eleven distinct defects. Each is fixed below with a regression
test that fails before the fix. Where this list differs from the S24
section above, this list holds.

- **`Connecting` is the reassert status (high).** `scutil --nc status`
  prints `Connecting` while the provider reasserts and never
  `Reasserting`: the retained v24 netloss and v30 ifswitch windows show it
  beside logged rebuilds. `ENDURANCE=1` ended its cycles on the first
  `Connecting` and failed three rows after one recoverable rebuild. The
  cycles and `endurance_connected_throughout` now take `Connected`,
  `Connecting` and `Reasserting`. `LOAD=1` still fails on any status but
  `Connected`. `operate.md`'s status line said `Reasserting`; corrected.
- **A sleep or stall during the wait (high).** The missed-slot test ran
  only before the wait, so a cycle that woke past its whole period ran as
  an ordinary cycle. The clock is now read again after the wait.
  `endurance_longest_gap` also fails when two passing cycles in a row
  started more than two periods + 5 s apart on the schedule's clock
  (`max_pass_gap_s`, from the new `run_ms` column): one missed slot and a
  late cycle could otherwise leave up to three periods unprobed.
- **A dead window's rollback (medium).** The docs said to remove
  `timing-reviewer_b` by hand but not to disarm the rollback, which stays armed
  for hours with `ENDURANCE=1`. The harness README, `operate.md` and
  `known-limits.md` now give the disarm: the `armed pid=` line of
  `rollback.log`, `ps -o args=` naming that `rollback.cancel`, then
  `kill -KILL`, before the lock is removed (also after
  `disconnect_verified fail`). Every window now refuses (exit 3, right
  after the `timing-reviewer_a` check) while a tunnel rollback of an earlier
  window is still armed. A rollback that fires releases `timing-reviewer_b`
  only while the lock still holds its own window's line (`lock_kept
  not_ours` otherwise). The cancel gate is unchanged (its pinned hash
  still matches).
- **Probe bounds (medium).** Each cycle's probes had 3 s (TXT 2 s), inside
  the latency of healthy installed windows (cold first echoes of up to
  3.6 s). At full length they now have the baseline rows' own bounds: the
  TCP echo 10 s, whoami 5 s, HTTP 8 s, the TXT query and the UDP echo
  3 s. A period too short for that cuts them to what it leaves: 4 s at
  15 s, full from 21 s (`probe_bound_s` in `endurance_preflight`).
- **The cycle bound (low).** It left out the ps sample (pgrep, then ps,
  5 s each). The group's bound is now the longest member, the ps sample
  counted twice its per-command bound: 14 s at 15 s, 44 s at 60 s. The
  default rollback grows to 7666 s (7486 s for the run).
- **`load_download` against the URL (medium; three reports).** A stream
  passes only with exactly its cap, but the default URL served a fixed
  50 MiB, so `LOAD_STREAMS` 1..3 or a larger `LOAD_BYTES` (the documented
  remedy) always failed. Without `LOAD_URL` the URL now asks for exactly
  each stream's cap. A given `LOAD_URL` whose `bytes=` is below the cap is
  refused before connecting.
- **The load's log read (medium; two reports).** Its rc was ignored, so a
  read cut off at its 30 s bound could pass. It now makes
  `load_connected_throughout` `unavailable`
  (`provider_log_read=failed:rc=142`), unless a loss is among the lines
  read.
- **`endurance_rss_growth` at the shortest run (medium; two reports).** At
  600 s the baseline (the first cycle at or after 600 s) was the last cycle
  itself. The baseline must now be at least a period before the last
  cycle, else the first cycle; a single reading fails
  (`no_growth_window`).
- **Other processes' log lines (low).** This crate's cargo tests log the
  same `aegis-ne` lines. Both S24 reads now keep only the
  `aegis-ne-provider` process's lines, by the predicate and by the process
  field.
- **The final read (low).** A loss after the last cycle's probes had about
  a second to rebuild. One still pending at the final read is now read
  again at the next slot, as a later cycle's read would have.
- **Real time (low).** A new eighth row, `endurance_real_time`, passes when
  the cycles span `ENDURANCE_S` less one period of real UTC. With the
  tests' clock or sleep (`EL_CLOCK`, `EL_SLEEP`) it is `unavailable`.
- **Surviving mutants (low).** New tests kill the six reported mutants
  (a whoami that names another address, no provider found at all, an RSS
  reading of another pid, the load bursts' thresholds from both sides, a
  bad status only in a baseline row, a non-`Connected` load sample) and
  pin the 99% threshold from both sides.

**Tests** (`tests/test_assemble_observe_staging.py`, fake commands and a
virtual clock): 21 new tests, and the S24 tests whose numbers or rows
changed (the bounds, the rollback, the RSS baseline, the gap detail, the
eighth row, the `run_ms` column, the load's preflight row).
- `RealRelayWindowEnduranceTests` (10 new): a reassert read as
  `Connecting` between cycles and on a baseline row, and `Invalid` on a
  baseline row only; a 130 s and a 180 s sleep while waiting; the RSS
  baseline at 600, 650 and 660 s and with one reading; a cycle with every
  command at its bound at 15 s; the provider sample with a hanging pgrep or
  ps; probes that answer after 3.5 s (TXT 2.5 s); a final loss rebuilt
  before the next slot; another process's `aegis-ne` lines; a whoami of
  another address; no provider found at all.
- `RealRelayWindowLoadTests` (6 new): the default URL at a 64 MiB cap; a
  URL that serves less than the cap; a log read cut off at its bound,
  with and without a loss before the cut; the load bursts at and one below
  their thresholds; a `Connecting` sample during the load; another
  process's lines.
- `EnduranceReviewTests` (2, new class): the 99% threshold (121 cycles
  with one and with two failures, 100 with one, 99 with one) and the
  real-time row.
- `RealRelayWindowArmedRollbackTests` (3, new class): new windows (plain,
  `ENDURANCE=1`, `LOAD=1`) refuse beside a dead window's armed rollback,
  which survives SIGTERM, and after the documented `kill -KILL` a window
  runs; a fired rollback keeps a lock taken since and releases its own;
  the three docs name the disarm.

The 21 new tests and the four changed ones that carry a finding were run
against the harness and docs at `05b9fe47` in a scratch copy: 21 of the 25
fail there (the 99% test only because that review takes no
`--duration`). The four that pass there are the tests for the reported
mutants (whoami, no provider, the load bursts, the load sample): those
checks existed, and the tests kill the mutants.
45 mutants of this batch's checks were run in a scratch copy, and every
mutant was killed by its test, each by the expected assertion. One first
survived: `ps` bounded at 5 s again, which the window-level cycle test
could absorb. The provider-sample test was added for it. Removing the ps
sample's term from the group's bound changes nothing, since the TCP
echo's bound is never below it; it was not counted as a mutant.

The focused S24 classes first ran 53 tests with one failure: the existing
disk-floor test met the new URL-size refusal before the disk floor, so
that check moved after the disk floor (its log is kept with the session's
scratch evidence). Full staging suite: 390 OK (369 + 21) in 69.9 min.
`tests/test_installed_run_harness.py`: 43 OK. `bash -n` was clean on every
`harness/*.sh`, and `git diff --check` was clean. Nothing ran cargo, and
no Rust file changed.

**Not executed:** no installed app, window, sudo, relay or network. The
change-and-incident log and the beta-exit register are outside this
batch's paths and were not edited. Open, outside this batch's scope: the
window's own provider-log reads (`collect_provider_log`, `netloss.sh`,
`owner-modes.sh`) still take every process's `aegis-ne` lines, and the
netloss and wake fakes still write `Reasserting`.

### B-06 S23c (v32): parked and superseded renewals; every local refusal names its check (source only), 27 October

Client-only changes after the live incident on the installed v31
(extension 0.1.0/31, device macos-test-2). Nothing was built for signing,
notarized, installed or run against the installed app; no window, sudo,
live capture or network change; every authority in the tests is
loopback. B-06 remains **NO-GO**.

**The incident.** The device certificate (2026-10-22T18:23:56Z to
2026-10-28T11:43:50Z, 494394 s) was due from 2026-10-26T13:57:12Z; the
test CA ends 2026-10-28T11:52:13Z, 503 s after it. The first Connect at
06:20:41Z on 27 October ran the renewal before settings. The authority
signed `now + lifetime_secs` (24 h: aegis-core `sign_csr` never caps a
lifetime, it refuses one that would outlive the CA), so the successor ends
about 2026-10-28T06:20:41Z, 19389 s before the predecessor. The provider's
journal refuses a successor that does not end later
(`renewal_journal.rs`, the shared library's "must extend" rule), logged
only `state:failed:local_refused attempt:1 next_s:60 dials:1`, and kept the
request journaled. The authority had meanwhile replaced the device's single
registry record with the successor and bumped the generation, and the relay
admits by CA chain **and** registry fingerprint (aegis-core
`secure_channel/mod.rs`, `registry.rs`), so it no longer admits the
predecessor. Every later Connect recovered the same receipt, refused it
again and failed the start (`identity_renewal_pending`): a teardown loop
for a renewal that can never help, and nothing named the refusing check.
The cause is structural, not a lowered lifetime: a renewal from the due
instant extends its predecessor only when the device lifetime T is below
about 3L + 180 s (L = the authority's `lifetime_secs`); macos-test-2 had
T = 494394 s against L = 86400 s.

**1. Every local refusal names its check** (`renewal_journal.rs`,
`identity_renewal.rs`). `validate_response` returns one code per check:
`renewal_receipt_malformed`, `renewal_receipt_binding`,
`renewal_receipt_identity`, `renewal_successor_certificate`,
`renewal_receipt_metadata`, `renewal_successor_expired`,
`renewal_successor_not_yet_valid`, `renewal_successor_before_due`,
`renewal_successor_after_expiry`, `renewal_successor_not_extending`;
journal I/O is `renewal_journal_write`, Store and file integrity stays
`renewal_local_refused`; the step adds `renewal_runtime_failed` and
`renewal_expectation_refused` (`renewal_authority_refused` and
`renewal_clock_skew` as before). The v31 failure line is unchanged and a
second line names the check: `state:refused attempt:N check:<code>` or
`state:superseded attempt:N check:<code>`. `cert-status` sends `check`
(only when set, only beside `last_failure` `local_refused`, from
`provider_xpc::RENEWAL_CHECKS`). Only time-independent receipt checks are
**definitive** (`renewal_journal::DEFINITIVE`); an expired or
not-yet-valid successor, journal I/O and Store refusals are transient.

**2. An issued receipt this client refuses is never parked.** An Issued
answer exists only while the authority's registry names that successor,
so it proves the predecessor is superseded. The request stays the blocking
`online-request.json`, nothing is saved, the start is refused with the
recoverable `identity_renewal_pending` (no capture, so no relay dial
presenting the superseded predecessor, which the relay would answer with
`DeviceNotAllowed` toward its per-IP ban), and the record keeps `issued`:
state `superseded` for a definitive check, else `pending` with the check.
Its later attempts ask for the receipt only (`receipt_only`), paced by the
carried backoff, never at every Connect. Recovery is an import (or v32b,
below, while the receipt still replays).

**3. A request the authority only rejected is parked.** After Rejected or
RecoveryRequired, with no issued answer seen for the request in this
process and outside the v31 skew window (a fresh Rejected authorization
there keeps its 15 s retry), `RenewalJournal::park` renames the request to
`online-request.parked.json` under the held lock and syncs the directory.
That leaf is in no capture-blocking set (`identity_custody::JOURNAL`, the
library's `ensure_idle`, `journal_present`) and no import member, so the
installed certificate is captured and the relay judges it: state `parked`,
log `state:parked attempt:N check:rejected|recovery_required`. A later
attempt resumes the parked request id, signs its proof from the parked
leaf and renames it back exclusively (`unpark`) before the request's first
byte; a failure before any challenge leaves it parked, a failure after the
unpark leaves the blocking request (unknown outcome, retried at the next
Connect as in v31). Park never renames over a parked request of the
installed certificate or one it cannot read (`renewal_parked_refused`; the
request stays blocking), only over a stale one (another certificate's). A
parked request that cannot be read or parsed refuses every renewal (no
dial, no fresh request beside it, logged once) but never the capture.
`accept` removes a parked request beside a verified issuance before
`online-response.json`, so before any identity write.

**4. Pacing beside a journal and the carried gate.** A journaled request
whose outcome is unknown keeps v31's retry at the next Connect; a parked
request (`state:waiting:parked`), a request with `issued`, and the expired
window (`EXPIRED_RECOVERY_SECS`) are paced by the carried backoff. The
expired gate is carried across epochs under the same import generation and
`not_after`: a Connect after an expiry was judged reads and dials nothing.
The carried record (`issued`, check, parked, gate) is process memory, lost
at a provider restart.

**5. The monitor and `--renew`.** `judge` holds a parked request
(`HoldParked`, `state:held:parked`, once per change) until the last
stretch unless forced, and always beside an unreadable parked request. A
forced renewal the armed guard defers clears `next_attempt_at`, so it runs
at the next Connect even inside the backoff. `--renew` is accepted in the
Valid window beside a parked request.

**6. The wire and the host line.** `cert-status` states `parked` and
`superseded`; an older (v26 to v31) host refuses them and `check` as
`reply_malformed`, so host and provider ship together. The `--status` and
`--ping` line: `renewal superseded (<check>) since <UTC>: the authority
issued a successor this client refused; the relay no longer admits the
installed certificate; import a new identity`, `renewal parked after
<class> since <UTC>: the installed certificate is kept until <UTC>, N
attempts; it retries at the next Connect after <UTC>; an import replaces
the identity`, and a failing line ends ` (<check>)`.

**7. Import replaces every journal state.** An import of a new identity
(new device id, new CA) beside a blocking, superseded or parked request
swaps the whole tree, removes the old one and bumps the import generation,
which hides every carried field. Superseded and pending refuse the start,
so `--import` works at once; a parked request runs an epoch, whose capture
lease refuses the import (`session_live`) until a Disconnect.

**v32b, not in this batch.** The real fix is to accept a shorter, otherwise
fully verified successor: it is the only certificate the authority's
registry names, so the only one a working relay admits, and the "must
extend" conjunct protects no identity property (rollback and replay are
refused by `not_before >= due`, binding, device, key, profile and CA by
their own checks, an expired successor by its own). The library re-checks
`online-completed.json` with the same rule at every capture
(aegis-client `protected_online_expectation.rs:233`, and
`device_identity_online.rs:571` on Linux), so dropping it only here would
refuse the installed successor at the next capture. v32b needs one
owner-approved `shared:` aegis-client commit (executor coordinates at merge)
plus the extension's own conjunct and a test that fails unless both halves
are present. Until v32b is installed every identity must satisfy T <= 3L
(for example L = 86400 s and a device lifetime of at most 259200 s), with
the CA's notAfter at least due + 60 s + L; otherwise its first renewal
supersedes it. Server lane (recommended): refuse, before committing, a
Renew whose successor would not outlive its predecessor; v32 then parks it
with the predecessor still admitted.

**Tests** (`identity_renewal_tests.rs`, `provider_xpc_tests.rs`, test
support `test_enrollment.rs` and `test_fixture.rs`): the live incident on
its own timeline shifted to now (predecessor 494394 s, CA ending 503 s
after it, a v31 journaled request, a 24 h successor ending 19389 s before
the predecessor): five Connects, one receipt recovery, `superseded` with
`renewal_successor_not_extending`, then one receipt-only attempt after the
backoff; a superseded issued successor; every definitive check through the
network (and the malformed receipt at the journal, since the wire refuses
it first); transient refusals blocking, paced and never gated; parking
after Rejected and RecoveryRequired, fresh and resumed; no park after an
issued answer; the unpark before the first byte and the install once the
authority recovers; transport failures before and after the unpark; cuts
at `park_begin`, `parked`, `unparked`; a parked request id never
overwritten or ignored; a stale parked request removed before the first
identity write; the monitor's parked hold and the forced deferral; the
expired gate carried across epochs; codes listed and classified; an import
of another device id and CA beside superseded, parked and blocking
requests; a parked attempt beside the armed guard; a forced renew deferred
by the guard running at the next Connect; the `cert-status` wire shapes and
lines. Changed: the before-due test is now
`renewal_supersedes_on_a_successor_signed_before_the_due_instant`, the
rejected/recovery-required test is the parking test, and the near-due test
parks its fresh RecoveryRequired and journaled Rejected cases.

**Executed** (`nice -n 10`, `-j 4`, `--test-threads=4`; no `timing-reviewer_a`
lock at any cargo call; logs kept under the session scratchpad
`b06/v32/`):
- NE lib tests on `fec18f70` (all features): 820 passed + 5 ignored (803 +
  5 before: 17 new tests). Earlier full runs of this batch: 819 passed and
  1 failed, `flow_pool::tests::predial_probe_goes_to_the_oldest_waiter` (a
  grant-order timing assertion in the untouched `flow_pool`; it passed
  alone three times and in both later full runs), then 820 passed.
- Unfixed-source check: in a scratch copy, the v31 production sources
  (`d0635ebb`) with a declarations-only shim (the new constants, fields and
  signatures, v31 behaviour) and the v32 tests: 23 of the 70 renewal,
  `cert-status` and fixture tests failed (every new and changed one), 47
  passed. The live-timeline test failed on 5 receipt exchanges in five
  Connects where v32 makes 1.
- Mutation check in the same scratch copy: 26 mutants, each removing or
  weakening one new check (the codes, `definitive`, park and unpark, the
  stale and unreadable parked request, `issued`, the carried backoff and
  gate, the skew-window exception, the monitor holds, the forced deferral,
  the wire's `check`). 25 failed at least one test; the survivor (a new
  epoch ignoring the carried next attempt in the expired window) was killed
  once the expired-gate test also covered an unknown-outcome request.
- `cargo fmt --check` clean; Clippy `-D warnings` (all features, all
  targets) clean; `git diff --check` clean. NE `Cargo.toml`, every
  `Cargo.lock`, `aegis-core`, `aegis-server`, `aegis-client` and the
  workflows unchanged.
- Free space 30.7 to 51 GiB. One renewal-subset rerun was started at
  30.7 GiB, below the batch's 31 GiB floor; no build was started below it
  after that was noticed.

**Not executed:** no build for signing, notarization, install, window,
prompt, sudo or network change; every authority was loopback. v32b (the
shorter successor installed, with its pairing test) needs the shared
aegis-client change and was not written. The change-and-incident log and
the B-06 roadmap row (`docs/operations/`) are outside this batch's paths
and were not edited.

### B-06 v32 review findings: no park after a lost answer, a transient rejection's gate, an unreadable parked leaf, a refused park, a superseded request's check and the live guidance (source only), 27 October

Ten confirmed findings of the review of the v32 source (`f5cf5044`; two
pairs describe one defect), fixed in source on top of it. Nothing was
built for signing, notarized, installed or run against the installed app;
no window, sudo, live capture or network change; every authority in the
tests is loopback. No identity-integrity check was relaxed and no leak
check, leak criterion or security gate was weakened. B-06 remains
**NO-GO**.

**1. A rejection parked a request whose issuance may already be
committed** (medium; `identity_renewal::before_capture`). The park arm
only required that no Issued answer had been seen in this process. A
request whose earlier answer was lost (in the same step, at an earlier
Connect, or journaled by v31 or before a provider restart) was parked on
the next Rejected, and the predecessor captured. But aegis-server answers
Rejected for every issuer error except `WouldBlock`: another device's
retained issuance (`match_request`), a registry or receipt read error, or
a `finish_with` failure after the successor was published. The relay
admits by registry fingerprint lease, so it answers that predecessor
`DeviceNotAllowed`, each a strike toward its per-IP ban (3 in 300 s).
Fix: `renewal_exchange::Dials` counts each request whose first byte is
about to be written and each answer that settles one (Issued, Rejected,
RecoveryRequired, Busy; never `Unavailable`, which the authority sends
when its signing job ended without an answer); `Dials::unanswered` names
a request of the step that got none. The record keeps `settled` (carried
with it): every request of the journaled request was answered in this
process. Only a settled request is parked: written in this step, resumed
from the parked leaf, or journaled under this process's watch (the v31
skew-window retry, a refused park), with no unanswered request. A request
found journaled at a start the process has no record of is never parked;
it stays the blocking journal and the start is refused
(`identity_renewal_pending`, state `pending`, `last_failure` `rejected`).

**2. A possibly transient rejection closed the carried expired gate**
(low; `RenewalState::carry_gate`, `verdict`). Once expired, any
receipt-only Rejected closed the gate and v32 carried it to every later
Connect of the process: no capture and no dial until an import, although
the authority would replay a committed successor once its barrier
cleared. Fix: the gate is carried only when a definite outcome closed it
(nothing recoverable, a definitive receipt check, or a rejection of a
settled request with no issued answer: `Gate::Carried`); any other
rejection closes it for its epoch only, as in v31 (`Gate::Epoch`), and the
next Connect tries the receipt again after `EXPIRED_RECOVERY_SECS`.

**3. An unreadable parked leaf made `accept()` refuse a verified
successor** (low; two findings; `RenewalJournal::accept`). Beside a
journaled request, `active()` never read the parked leaf, so the step
dialed and the authority issued; `accept()` then refused the verified
successor because the parked leaf could not be read or parsed
(`renewal_parked_refused`, nothing saved) at every attempt, although that
successor is the only certificate the authority names. Fix: a readable
parked leaf is still removed before `online-response.json`; one that
cannot be read is left in place and never refuses the issuance (it
refuses only the successor's own renewal, before any dial).

**4. The live guidance named the wrong cut-off** (medium;
`known-limits.md`, `operate.md`). They said macos-test-2 could connect on
v32 until about 2026-10-28T06:20:41Z (the successor's expiry) and only
then would its request be parked with the predecessor captured. The
authority stops replaying a retained receipt at the earliest of that
expiry, a change of its device CA (`validate_stored`), profile or the
device's registry record (`replay`), and a revocation. With fix 1 a
request journaled before the provider started is never parked at all, so
no Connect presents the superseded predecessor, at any time; the docs now
say so, name the earliest-of cut-off for the `superseded` check, and tell
the operator to import macos-test-3 without connecting macos-test-2.

**5. A request whose park was refused was redialed at every Connect, and
the troubleshooting row said the tunnel connects** (low; two findings;
`RenewalState::carry_in`, `troubleshooting.md`). In the v31-rollback
layout (v31's request beside v32's parked request of the installed
certificate) every Connect made Receipt and Authorize, both rejected, and
was refused, while the row said "the tunnel still connects on the
installed certificate". Fix: beside a journaled request whose last attempt
the authority answered Rejected or RecoveryRequired, a new epoch takes up
the carried backoff (only an unknown outcome is still retried at the next
Connect). With fix 1 the v31 request is not even parked; it stays
journaled and paced. The troubleshooting rows now separate an unreadable
parked file (no journaled request: the tunnel connects), a refused park
and a request kept journaled after a rejection (the tunnel does not
connect), and `known-limits.md` "Rollback" says the tunnel stays down.

**6. A superseded request lost its check after the next paced attempt**
(medium; `RenewalState::report`, `fail`, `provider_xpc`). A later
receipt-only attempt that was rejected or got no answer cleared `check`,
and `cert-status` sent it only beside `local_refused`, so the host printed
`renewal superseded (rejected)` or `(connect_timeout)`, and the log had
no superseded line. Fix: while the journaled request keeps an issued
answer, `cert-status` names its receipt check whatever the last failure's
class, and `fail` logs `state:superseded attempt:N check:<code>` after
the unchanged v31 failure line. The host decodes `check` beside
`local_refused`, or beside any class in `pending`, `superseded` or
`expired` (a request kept journaled), and refuses it elsewhere. The
parked line names a later local check too (`renewal parked after
local_refused (renewal_journal_write) since ...`).

**7. A refused park dropped the authority's answer and never closed the
gate** (low; `park`). The refusal was recorded as `local_refused`, so the
log never said `failed:rejected`, and once expired a definite rejection
left the gate open. Fix: the authority's class is recorded and logged
(`state:failed:rejected attempt:N ...`, then `state:refused attempt:N
check:<code>`), `cert-status` sends the park's check beside it, the
request is paced like any rejection and parked again at its next attempt,
and once expired the rejection closes the carried gate.

**8. The CA-horizon arithmetic was backwards** (low; `known-limits.md`).
Recomputed with L = 86400 s: from 2026-10-26T13:58:12Z to
2026-10-27T11:43:50Z (78338 s) every renewal gave a shorter successor;
only from 11:43:50Z to 11:52:13Z (503 s) would one have extended it and
fitted under the CA; from 2026-10-27T11:52:13Z to the predecessor's
expiry (85897 s) the authority refused every renewal. The precondition is
now "CA notAfter >= due + 60 s + L".

**Tests** (`identity_renewal_tests.rs`, `provider_xpc_tests.rs`). New:
`renewal_never_parks_a_request_whose_earlier_answer_may_be_lost` (a
committed authorization whose answer is lost, then rejections in the same
step; the same across two Connects of one carry, then a paced third; a
request journaled before the process with Rejected and RecoveryRequired:
never parked, the capture refused);
`renewal_an_unreadable_parked_leaf_never_refuses_a_verified_successor` (a
second hard link and unparsable bytes beside v31's request: the successor
installed, the leaf left byte-identical);
`renewal_superseded_request_keeps_its_check_after_a_later_failure` (a
rejected and a dropped receipt attempt: `check`, the host decode and line,
the superseded log line);
`renewal_a_refused_park_keeps_the_authoritys_answer_paces_and_gates` (a
settled request beside a parked request of the installed certificate: the
log, `cert-status` and a paced next Connect; expired, a park cut before
its rename: the carried gate);
`renewal_docs_state_the_incident_bands_and_no_cut_off_by_expiry_alone`
(the three bands from the code's rules against `known-limits.md`, no
time-only cut-off in `known-limits.md` or `operate.md`, no rollback row
that says the tunnel connects). Changed (each encoded a defect fixed
here): the parking test keeps its fresh cases (its journaled ones are the
new test's); the near-due test's journaled rejection stays journaled with
the full backoff; T9(a) runs three Connects on one carry (2, 2, 2
requests, `pending` with `rejected`, no check); T13's carried gate comes
from a parked request, and a journaled request's rejection now closes the
gate for its epoch only, the next Connect captures and is paced, and the
third recovers the committed successor; the `cert-status` unit test keeps
the receipt check after a later rejection and a refused park's check
beside `rejected`; T14 decodes `check` beside `rejected` in `pending`,
`superseded` and `expired` only, and the parked line with a check; one
call of `gate_expired` takes its new argument.

**Unfixed-source check:** a scratch copy of `f5cf5044`'s crate and
macOS docs with only the two test files replaced (and that one
`gate_expired` call written for HEAD's signature), in its own target
directory: 10 of the 78 renewal and `cert-status` tests failed (every new
and changed one, each at its finding's assertion: parked and `Ok` after a
lost answer, the gate carried, `identity_renewal_pending` beside the
unreadable leaf, `check` `None` after a later failure, the decoder's
refusal beside `rejected`, `failed:local_refused` for a refused park,
the old band text), 68 passed. The doc test stops at its first (band)
assertion there; `f5cf5044`'s docs also carry each phrase its later
assertions refuse, and the fixed docs none.

**Executed** (`nice -n 10`, `-j 4`, `--test-threads=4`; no `timing-reviewer_a`
lock at any cargo call; free space 37 to 40 GiB; logs kept under the
session scratchpad `b06/v32/review-fix/`, failed runs included):
- Renewal and `cert-status` subset on the fixed source: 78 passed. Its
  first runs failed to compile (the old `gate_expired` call) and then had
  2 failures from a fixture request id that was not hex (`'p'`, which the
  journal refuses as a parked request), fixed in the tests.
- NE lib tests (all features), three full runs of the final Rust source:
  824 passed and 1 failed, then 823 passed and 2 failed, then 825 passed
  + 5 ignored (820 + 5 before: 5 new). The failures were
  `flow_pool::tests::pooled_writes_wait_while_more_than_notsent_lowat_is_unsent`
  (twice) and `flow_pool::tests::a_late_200_never_moves_the_handshake_watchdog`
  (2.67 s against its bound), timing assertions in the untouched
  `flow_pool`; each passed alone three times.
- `cargo fmt --check` clean; Clippy `-D warnings` (all features, all
  targets) clean; `git diff --check` clean. NE `Cargo.toml`, every
  `Cargo.lock`, `aegis-core`, `aegis-server`, `aegis-client` and the
  workflows unchanged.

**Not executed:** no build for signing, notarization, install, window,
prompt, sudo or network change. Persisting `settled` across a provider
restart was not attempted: a request journaled before a restart stays
journaled after a rejection until the authority issues for it or an
import (the safe side). v32b, the change-and-incident log and the B-06
roadmap row are still open as above.

### B-06 v33: the plug re-pins to the new primary, and the switch probes wait for the provider (source only), 27 October

Follows the installed v32 windows of 27 October (extension 0.1.0/32, HEAD
`cb93d527`, device macos-test-3 on the new test CA; harness
`Aegis-b06-owner` at `02c70a11`, the S24-reviewed harness, merged here as
`eeb44529`). Nothing in this batch was built for signing, notarized,
installed or run against the installed app; no window, sudo, capture or
network change. B-06 remains **NO-GO**.

**The windows.** `window-v32-verify-r1` and `window-v32-s20-r1` passed
(`no_mac_sent_leak_physical` pass). The three interface switches, with
every interface captured:
- **r2 (unplug, en7 -> en0):** re-pinned to en0 (`session_lost
  relay_path_changed`), rebuilt 1.8 s later, every probe passed;
  `no_mac_sent_leak_physical` failed because en7 had disappeared by the
  review (`no_local_mac`, `capture_alive=0`); r4 kept the adapter in.
- **r3 (plug, en0 -> en7):** the route moved at 10:40:30.45Z and
  `ifswitch_recovered` passed 0.56 s later. The provider logged
  `path_change name:en7` at 30.950, `session_lost capture_lease_expired`
  (reasserting on) at 32.420, `relay_interface name:en0` at 32.909 and
  `session_rebuilt attempt:1` (reasserting off) at 34.243.
  `ifswitch_whoami_egress` (31.0 to 34.25) failed inside the rebuild; the
  UDP and TCP echoes after it passed; `ifswitch_relay_path_exercised`
  passed on the rebuild with `repinned_to_en7=0`;
  `no_mac_sent_leak_physical` passed.
- **r4 (unplug, adapter kept in):** route after 18 s, recovered in 3 s,
  re-pinned to en0 and rebuilt, every probe passed.
  `no_mac_sent_leak_physical` failed on one frame on en7: an 802.11F
  Layer-2 Update (802.3 length 6, LLC XID to broadcast) whose source is the
  Mac's Wi-Fi private MAC, sent by the access point on behalf of the
  re-associating station and bridged onto the wired LAN (it sent the same
  for another station 1 us later). The owner keeps it counted; no
  exclusion is added and that window is repeated.

**1. The plug kept a pin that macOS no longer used** (product;
`path_watch.rs`). The v32 rule kept a working pin whatever the other
interfaces did, so `path_action` returned Ignore for r3's path change: en0
was still usable (same name, index and address). The r3 captures show that
macOS cut the provider's en0 relay sockets when en7 became primary: the
last relay packet the Mac sent on en0 was at 30.292, after that the relay
retransmitted to the Mac unanswered, while en0 itself kept working and the
leak guard dropped nothing. Every new provider socket bound to en0's index
(`IP_BOUND_IF`) went out en7 from en7's address: the S16l fallback re-ACK
dial at 31.108 and every socket of the rebuilt session (an inference from
the capture, not from Apple documentation). The re-ACK in flight sat on a
dead en0 channel and the fresh dial over en7 (about 180 ms per round trip)
missed the lease by about one round trip. The lease of the last grant
(requested about 30.114, `reack_valid_ms` 2556, minus the 250 ms margin)
ran out at 32.420, and the rebuild reused the epoch pin: `relay_interface
name:en0` while its traffic ran on en7. Tunnel traffic was down for about
3.95 s, 1.5 s of it waiting for the lease to run out, and the stale pin
would have delayed the next unplug until another lease lapse.

Fix: a pin taken while it was the path's primary follows the primary. The
watch records at the baseline and at every re-pin whether the pinned
egress was the path's primary (`Watch::follows_primary`, from
`PathObservation::is_primary`, by name and index); while that holds and the
pin is still usable, another usable interface becoming primary returns
`Repin(primary)`, admitted through `RelayInterface::physical` as before.
A running epoch then seals with the recoverable `relay_path_changed` and
rebuilds on the new primary, the path r2 and r4 already took installed. A
pin taken behind another primary (a multi-homed Mac whose first route
lookup named a secondary interface) keeps the v32 rule and never moves
while it works; once it is lost and re-pinned to the primary it follows.
Unchanged: the baseline, Ignore without a usable egress, the rebuild on
the pinned interface's own address change, the `QUIET`/`HOLD` debounce,
the S17 backoff, `repin_effect` and the log codes.

Safety: nothing new is allowed. The leak guard allows the relay endpoint
on any physical interface, not one interface; the old session is sealed
before the new one is built, under reasserting (packets dropped, never
sent outside the tunnel), and `no_mac_sent_leak_physical` gets no new
exclusion. No change to ACK validity, `LEASE_MARGIN`, renewal or
admission: the rebuild makes a full first ACK and an expired lease is
never revived. One coalesced change makes at most one rebuild and flapping
stays bounded by the debounce and the S17 backoff. Expected on an r3-like
plug: `relay_interface_repinned name:en7`, `session_lost
relay_path_changed` at the path change (no `capture_lease_expired`), the
rebuilt session on `relay_interface name:en7`, an outage of about 2.4 s.
Only the next installed plug window can show it. The old connections are
still cut when the primary moves, so some outage remains.

**2. The switch probes started before the provider settled** (harness;
`harness/owner-modes.sh`, new `harness/settle_judge.py`).
`ifswitch_recovered` reads only the system's state and the probes started
the moment it passed; nothing waited for the provider. In r3 the loss came
1.4 s after that check passed, so the 5 s whoami curl overlapped the
rebuild. In r2 and r4 the loss came at the path change, scutil showed
Connecting during the reassert and reset the check's two-poll count, so
the probes started after the rebuild. Fix: `om_settle`, between
`om_recover` and `nl_traffic`, reads the provider's own log once a second
(the provider process only, S24's predicate) and releases the probes once
no loss is pending, a `path_change` was logged since the owner's prompt and
the provider's log reaches `IFSWITCH_SETTLE_QUIET_S` (default 5 s, 2..30,
below `IFSWITCH_RECOVER_S`) past the last path change, rebuild or route
change, with the recovery's conditions holding again (`om_up`, now shared
with `om_recover`). It shares `IFSWITCH_RECOVER_S`, counted from the route
change, so the rollback and capture bounds are unchanged. New rows:
`ifswitch_settled_before_probes` (pass with the settle times; fail at once
on `session_failed`, otherwise at the bound: pending, flapping, silent,
failed or hung reads, no path change; skip when not recovered) and
`ifswitch_session_lost_after_settle` (info). The probes always run after
the gate and are judged as before; `SLEEP=1` and `NETLOSS=1` are
unchanged. Replayed on the v32 receipts the gate releases the probes at
+7.03 s (r2), +8.79 s (r3) and +7.30 s (r4). See
[harness/README.md](harness/README.md#ifswitch1).

**Tests.** Rust (`path_watch_tests.rs`):
`path_action_moves_a_pin_that_follows_the_primary_to_a_new_primary` (the
r3 plug as a table, also with the pin's own address changed at the same
time, a reindexed primary and an address-less first egress; unchanged
cases with `follows`); `path_watch_moves_a_pin_taken_on_the_primary_to_a_new_primary_once`
(the r3 plug replayed through `Watch::poll`: exactly one re-pin to en7,
nothing for the same path again or en0 renewing behind it, the unplug back
to en0, a refused admission retried at the next update);
`a_new_primary_moves_a_pin_taken_on_the_primary_and_rebuilds_exactly_once`
(real sessions against the loopback relay: sealed `relay_path_changed`,
one rebuild swapped in on the new primary, and the next move followed
too). The multi-homed test keeps every v32 assertion and adds two: a
re-pin behind the primary still does not follow it, and a pin re-pinned on
the primary does. The other `path_action` calls take `follows = false`.
Harness (`tests/test_assemble_observe_staging.py`): `SettleJudgeTests`
(excerpts of the r3 and r4 provider logs read by read, another process's
lines, lines before the prompt, a session failure, an empty read, bad
input, four time zones) and, in `RealRelayWindowOwnerModeTests`, the r3
replay with the default quiet period, a switch without a loss (and the
v32 rollback and capture bounds), a rebuild that never settles (beside
another process's rebuild lines) and one that keeps flapping, a silent
provider, failed and hung reads, a session failure, the gate's bound
accounting run alone, the predicate and call site, and a window without
`IFSWITCH=1` (no gate, no read). The existing switch tests run on a
provider timeline (`fake_timeline`) and list the two new rows; the refusal
test has the new setting's refusals.

**Unfixed-source check:** `cb93d527`'s `path_watch.rs` with only the two
Watch-level tests appended to its own `path_watch_tests.rs` (the table
test needs the new signature): both failed at the plug (no re-pin), the
other 19 path-watch tests passed; the fixed source was restored and
checked by SHA-256. Eight mutants of the change (the follow state at the
baseline and at a re-pin always or never set or kept, the follow without
its flag or while the pin is primary, no follow at all, the primary
compared by name only) were each killed by the path-watch tests; the
name-only mutant survived the first run and the reindexed-primary case
was added for it.

**Executed** on `4747ddc8` (`nice -n 10`, `-j 4`, `CARGO_INCREMENTAL=0`,
`--test-threads=4`; no `timing-reviewer_b-linux` or `timing-reviewer_a` lock at
any cargo or suite start; free space 47 to 55 GiB; logs, failed runs
included, under the session scratchpad `b06/v33/`):
- `cargo fmt --check` clean (the first check of the new tests needed
  `cargo fmt`); Clippy `-D warnings` (all features, all targets) clean.
- NE lib tests (all features), one full run: 828 passed, 5 ignored (825 +
  5 before: 3 new); no flow-pool timing failure this run.
- `tests/test_assemble_observe_staging.py` in full: 401 tests, OK, in
  4404.7 s (390 before). An earlier run of `RealRelayWindowOwnerModeTests`
  alone had 4 failures, all in the new expectations: three patterns did
  not allow a path change logged before the window saw the route move (a
  negative `path_change_after`), and one expected
  `ifswitch_rebuild_settled fail` beside another process's
  `reasserting off`, which that post-probe row still counts (the gate does
  not); fixed in the tests, then the 12 settle-related tests passed.
- `tests/test_installed_run_harness.py`: 43 tests, OK, in 278.8 s.
- `bash -n` clean on every `harness/*.sh`; `git diff --check` clean from
  `eeb44529`; every changed path is under
  `tools/macos/aegis-network-extension/` or `docs/platforms/macos/`.

**Not executed:** no build for signing, notarization, install, window,
sudo, capture, SSH or push. The re-pin and the gate are source only until
an installed plug window shows `relay_interface_repinned name:en7` and
`session_lost relay_path_changed` with `ifswitch_settled_before_probes`
before the probes; window-v32-ifswitch-r4 is to be repeated as it is. Not
changed here: the post-probe provider-log reads (`om_provider_log`,
`collect_provider_log`, `netloss.sh`) still take every process's
`aegis-ne` lines; `SLEEP=1` and `NETLOSS=1` keep their
recover-then-probe order; the change-and-incident log and the B-06
roadmap row are not updated.

#### v33 review: the switch rows judge the outage the gate waits out, 27 October

Harness only (`harness/owner-modes.sh`, `harness/settle_judge.py`); no
product change. Six v33 review reports, three distinct defects, all
confirmed:

- **The gate hid the r3 outage (high and medium; two reports).** The
  settle gate releases the probes after any rebuilt loss, so on the r3
  timeline (lease expiry
  1.5 s after the path change, rebuilt on the stale en0 pin) every probe
  passed and `ifswitch_relay_path_exercised` passed on the rebuild alone
  (`repinned_to_en7=0 rebuilt=1`): the one failing row of v32,
  `ifswitch_whoami_egress`, had no replacement, and nothing required the
  v33 re-pin. Fix: both switch rows now read the provider's own lines
  since the owner's prompt (the final read through `settle_judge.py`,
  which takes the new interface as an optional fifth argument and prints
  `repinned=<n>`). `ifswitch_relay_path_exercised` passes only with a
  path change and `relay_interface_repinned name:<new>`; the new
  `ifswitch_session_lost_by_repin` passes only when every `session_lost`
  since the prompt is `relay_path_changed` and there is one, and fails on
  any other code whenever it came (`rebuilt_after` reports the outage).
  On the v32 receipts r3 fails both and r2 and r4 pass both
  (`repinned=1`, `lost=1:relay_path_changed`). The probes still wait for
  the gate; the outage that the early whoami caught by its timing is now
  failed by its codes. No outage length bound was added beyond
  `IFSWITCH_RECOVER_S`.
- **The after-settle row started too late (low, three reports).**
  `ifswitch_session_lost_after_settle` counted from `OM_SETTLED_MS`, taken
  after the judge and `om_up`, so a loss logged after the releasing read
  but before that moment was seen by neither the gate nor the row. It now
  counts from the newest provider line the releasing read held (the
  judge's new `covered_ms`, or that read's start if none), the exact end
  of what the release was judged on.
- **Quiet periods that could never settle were accepted (low).** The
  preflight refused only `IFSWITCH_SETTLE_QUIET_S >= IFSWITCH_RECOVER_S`.
  It now needs `IFSWITCH_RECOVER_S` at least 6 s above it (no read in the
  bound's last second, about one read a second, a rebuild up to 4 s after
  the route change as in r3), for example 11 s for a 5 s quiet period;
  the defaults (5 and 60) are unchanged.

Tests (`tests/test_assemble_observe_staging.py`): the r3 replay now
expects both switch rows to fail while the probes pass; a new test
replays a refused re-pin with r3's lease expiry, a re-pin that came only
after a lease expiry and a lease expiry after a good re-pin (each fails
the losses row, the first also `ifswitch_relay_path_exercised`); another
logs a loss right after the releasing read (a new fake,
`FAKE_AFTER_SETTLE_TIMELINE`, relative to the last settle read) and
expects `ifswitch_session_lost_after_settle info count=1
codes=capture_lease_expired`. The plug and unplug timelines now log the
v33 re-pin, seal and rebuild (`NO_LOSS_TO_EN7` keeps a re-pin without a
loss for the gate's own test); the judge tests cover the name and
`covered_ms`; the refusal test has the 6 s rule (10 of 10, 5 of 8, 2 of
7); the silent, failed and hung read cases run with an 8 s bound (6 s is
now refused for a 2 s quiet period).

**Unfixed-harness check:** with `owner-modes.sh` and `settle_judge.py` at
`d3d390cb` and the new tests, all 8 changed or new tests that were run
failed (10 failures, 2 errors): the r3 replay and the refused re-pin passed
`ifswitch_relay_path_exercised` (`repinned_to_en7=0 rebuilt=1`), the
after-settle row said `count=0 codes=none` for the loss after the
releasing read, the quiet periods 5 of 8 and 2 of 7 started a window, and
the judge had no name argument or `covered_ms`. The fixed files were
restored and checked by SHA-256; then those tests and the other touched
switch tests (15) passed.

**Executed** on `092475ce` and `0707a73d` (`nice -n 10`, `-j 4`,
`CARGO_INCREMENTAL=0`; no `timing-reviewer_b-linux` or `timing-reviewer_a` lock at
any cargo or suite start, after waiting out native39 r14's; free space 48
to 51 GiB; logs, failed runs included, under the session scratchpad
`b06/v33/review-fix/`):
- `cargo fmt --check` and Clippy `-D warnings` (all features, all
  targets) clean; NE lib tests (all features): 828 passed, 5 ignored. No
  Rust file changed in this review.
- `tests/test_assemble_observe_staging.py` in full on `092475ce`: 404
  tests, 1 failure, the unchanged v33 test
  `test_the_settle_gate_starts_no_read_without_a_second_left_and_bounds_each_by_what_is_left`
  (its hung-read run took 7.2 s under load against a 6 s bound; alone
  three times about 5.5 s). It now times the read from its own trace line
  (`rc=142`, `read_ms` 2.9 to 9 s; a mutant bounding every read at 10 s
  fails it with 10277 ms) and allows the run 9.5 s. On `0707a73d`: 404
  tests, OK, in 4278.1 s.
- `tests/test_installed_run_harness.py` on `0707a73d`: the first run had
  one error, `test_sigterm_runs_trap_cleanup` (the harness did not exit
  within 30 s of SIGTERM; `installed-run.sh` and its tests are unchanged
  since the 43/43 runs of this batch); the second run: 43 tests, OK, in
  257.7 s.
- `bash -n` clean on every `harness/*.sh`; `git diff --check` clean from
  `d3d390cb` and from `eeb44529`; every changed path is under
  `tools/macos/aegis-network-extension/` or `docs/platforms/macos/`.
- The judge on the v32 receipts' `ifswitch_provider.log` (prompt and
  route times from their rows): r2 and r4 `repinned=1
  lost=1:relay_path_changed`, r3 `repinned=0 lost=1:capture_lease_expired`.

**Not executed:** no build for signing, notarization, install, window,
sudo, capture, SSH or push. The switch rows are proven on fakes and on
the v32 receipts' logs only; the next installed plug window must show
`ifswitch_relay_path_exercised pass ... repinned_to_en7=1` and
`ifswitch_session_lost_by_repin pass count=1 codes=relay_path_changed`.
window-v32-ifswitch-r4 is still to be repeated as it is (the access
point's Layer-2 Update frame stays counted). The change-and-incident log
and the B-06 roadmap row are not updated.

### B-06 v34: an adaptive receive window per stream, a session budget and bulk-aware placement (source only), 27 October

v33 held every download stream to the client's HTTP/2 stream window,
SETTINGS_INITIAL_WINDOW_SIZE 128 KiB: one window per round trip, about
4 Mbit/s at the relay's 185 ms. A stream alone on its pooled connection
sat at that ceiling in 61 to 90% of its busy 2 s samples, and its in
flight did not fall after loss signs (the v34 investigation's
`kernel4-r1` and `cfdefault4-r1` captures). v34 lets a window-limited
stream grow its own window, from one budget per session, and places a new
flow away from a connection that already carries a download. The relay
stays at its deployed commit; nothing here needs a relay change.

**The window** (`src/stream_window.rs`, used by every flow's stream
through `StreamSlot::open_carrier`; the session's ACK connection keeps
`PooledConn::open_carrier` and v33's fixed window):

- `STREAM_WINDOW` stays 131072, so SETTINGS is unchanged on the wire and
  every new, idle or slow stream keeps v33's window. A stream grows to at
  most `STREAM_WINDOW_MAX` 1 MiB (about 34 Mbit/s at 185 ms).
- `CONN_WINDOW` is 15 MiB (its WINDOW_UPDATE 15663105, Chrome's; v33
  8323073): v33's 64 stream windows and the session's `GROW_BUDGET` of
  7 MiB beside them, so even with the whole budget grown on one
  connection and stopped reading, the connection window is never what a
  stream waits for (S16j-1). Const asserts: 62 x 128 KiB + 7 MiB < 15 MiB;
  248 x 128 KiB + 7 MiB <= 40 MiB; 1 MiB <= 7 MiB.
- The rule (`WindowPolicy`, an aegis-core `RecvWindowPolicy` called after
  each release; the vendored h2's `grow_window`, `shrink_window` and
  `peer_window_size`, third_party/h2/AEGIS-PATCH.md): over each
  measurement of at least two round trips it takes what the stream
  delivered per round trip. It grows only while window-limited, at least
  5/8 of its window per round trip, toward twice that, and only when the
  budget covers the whole step (a refused step is counted, `denied`).
  5/8 is 3/4 of what h2 lets the relay hold on average: h2 re-announces a
  stream's credit once a third of it is used, so a sender held by the
  window alone delivers about 3/4 of it per round trip (v33's
  single-stream connections delivered 0.70 to 0.77 at 160 to 200 ms; a
  3/4 threshold would have grown them only some of the time). Two v33
  streams sharing a connection delivered about 0.45 and do not grow.
- A step is judged one round trip after it, over the next measurement:
  unless the rate rose by a tenth (half the step's own share of the
  window for a step under a fifth of it, the last one clamped at 1 MiB),
  the step is given back (`shrink_window`) and the stream holds for
  `HOLD_RTTS` 64 round trips before it tries again. A stream the relay's
  congestion window holds therefore stays within about one step of what
  its path carries and does not ratchet to 1 MiB (critic A). A
  measurement the stream under-used (an idle gap, a reader that slowed)
  judges no step: the step is dropped without a hold and the time counts
  toward the reclaim (v34 review).
- The round trip is the least the connection measured over its life (its
  outer TLS handshake, each carrier request to its 200, each PING to its
  PONG; at least `RTT_FLOOR` 20 ms): `ConnWindow`, fed by `Liveness`
  beside its EWMA. Data queued at the relay delays the 200s and PONGs
  behind it but never lowers that minimum. The EWMA `srtt` and everything
  it feeds (`pong_wait`, `establish_floor`, `slow_after`, `hs_budget`, the
  stall watchdog) are computed exactly as in v33.
- Reclaim (critic B): a stream that idles or uses under a quarter of its
  window for `RECLAIM_RTTS` 8 round trips in a row (an idle time counts as
  every round trip it spans, judged at its next byte) gives its window
  back at once, and its budget only once what it may still hold, the
  credit the relay has not used and the bytes h2 holds unread
  (`RecvWindow::unreleased`), is back within its lowered window: HTTP/2
  cannot revoke announced credit, and received bytes stay in memory until
  read. A dropped stream returns everything. A stream that stopped reading
  entirely is never asked (the policy runs only on releases), so it keeps
  its credit and its charge until it reads again or closes; at most 1 MiB,
  inside the budget.
- Keeps up (critic B): not judged at the bridge. A stream is judged only
  by what it releases, and H2Stream releases a chunk as the bridge takes
  it, so an app that reads slowly looks fast until the loopback socket
  between the bridge and the packet engine is full (a few hundred KiB):
  its stream can grow for that long, then its releases follow the app, it
  stops growing and, under-using, gives the extra back. The claim that a
  slow reader always keeps 128 KiB is not made.
- Memory: a stream's credit still to come plus the bytes h2 holds unread
  never exceed 128 KiB plus what it is charged, and a session's charges
  never exceed `GROW_BUDGET`: at most 128 KiB unread per live flow and
  `GROW_BUDGET` beyond it, 38 MiB per session at the live cap (v33 31
  MiB), besides each stream's one released chunk waiting for its reader,
  as in v33. The bound is per session: a rebuild that overlaps its
  predecessor can briefly hold two budgets, as it could two v33 bounds.
  (The reviewed source refunded a given-back extra once the relay's credit
  alone was down, with up to about 1 MiB of the stream still unread in h2,
  so the bound did not hold for a reader that slowed; fixed in the v34
  review, below.)

**Placement (critic D).** `FlowPool::take` orders free connections by
(slow, establishing, carries a bulk flow, live streams): among
connections equal in the first two, one without a bulk flow (a stream on
it released at least `BULK_RATE` 128 KiB/s over a measurement within
`BULK_HOLD` 2 s, `ConnWindow::bulk`) comes before one with fewer live
streams, so idle background flows no longer put a new flow beside a
download. Slowness and handshakes in flight still come first, so the
S16j-1 placement tests are unchanged; with a download on every
connection the order is v33's.

**Telemetry (critic D)**, stable lines of at most four fields, no address,
in the epoch's flow log:

- `pool_window grown:<n> max_kib:<k> budget_kib:<used>-<total> denied:<n>`:
  streams above 128 KiB now, the largest window granted since the line
  before, the budget held (KiB, of 7168) and refused steps; at most once a
  second while a connection carries a bulk flow or the budget is in use.
- `pool_rtt conn:<id> min_ms:<n> srtt_ms:<n> last_ms:<n>`: per
  connection, at most once a second while it carries a bulk flow;
  `last_ms` is its latest round-trip sample since the line before (a new
  stream's request to its 200, timed from before its stream slot was
  ready, or a PONG), left out when it took none. It is not a PING round
  trip: a healthy connection sends no PING, so under load the samples are
  new streams' 200s on it (named `ping_ms` before the v34 review).
- `flow_bulk conn:<id> kib:<n> ms:<n> win_kib:<n>` at the end of each flow
  that moved at least 1 MiB: its connection, its stream's bytes (the inner
  TLS included), from its 200 to its end, and the most credit the relay
  held on its stream as its releases saw it (h2's peer window right after
  each release: a lower bound of the true peak; a stream granted 1 MiB
  logs about 690 KiB). Before the v34 review it was the largest window
  granted, which h2 may not yet have announced; `pool_window max_kib`
  still reports that.

The harness parsers (`harness/load_review.py`) read these names as
written.

**The second limit (inferred, not proved).** When the window does not
bind, a connection carried about 5.2 Mbit/s in v33 (two streams sharing
it), cut back at each loss sign. The v33 nettop sawtooth and nstat deltas
point to the relay's cubic sender on a lossy relay-to-Mac path; whether
the loss comes from bursts, reordering or random path loss is not known,
and the relay's own `ss -tin` samples (an owner allowance) would decide
it. On that inference v34 alone is expected to take one stream from about
4 to about 5 to 5.5 Mbit/s at 185 ms; that is an estimate for the
acceptance windows to measure, never a promise. More needs the relay, each step the owner's to
authorise with a detached rollback: R1 pacing (`fq`), R2 BBR, R3
`TCP_NOTSENT_LOWAT` on the relay's client sockets, R4 the same window for
uploads in the server.

**Tests.** `stream_window_tests.rs` (rule on a simulated window, and over
real h2 across a 90 ms-each-way link in paused time) and
`flow_pool_tests.rs` (the multi-stream test relay, whose tap now keeps
each stream's send credit, `ConnStats::credit_high`):

- T1 `a_keeping_up_stream_grows_its_window_past_the_initial`: a 12 MiB
  download at 170 ms; the relay's credit goes above 131072 and never above
  1 MiB, its connection counts as bulk, its `flow_bulk` line has
  `win_kib` above 128.
- T2 `one_stream_over_a_delayed_link_moves_more_than_twice_the_v33_bound`:
  10 s at 180 ms move more than twice 128 KiB per round trip; the same
  link with `H2Stream::new` (b9adfe19's receive path) stays within it.
- T3 `a_stalled_or_slow_reader_never_grows_and_holds_at_most_its_initial_window`
  (holds on b9adfe19 too).
- T4 `growth_stops_at_the_budget_and_returns_on_close`.
- T5 `a_connection_full_of_unread_streams_still_carries_a_new_handshake`,
  extended: ten streams read until their windows grew, then stop beside
  thirty unread ones; a new stream still gets its handshake.
- T6 `settings_tap` and
  `pooled_socket_sets_notsent_lowat_and_a_large_connection_window`:
  SETTINGS 131072 and the connection WINDOW_UPDATE 15663105, written out.
- T7 `a_grown_stream_that_goes_idle_returns_its_extra_without_closing`
  (over h2) and
  `an_idle_grown_stream_gives_its_extra_back_once_the_relays_credit_is_down`
  (the rule).
- T8 `a_congestion_bound_stream_does_not_ratchet_its_window_to_the_maximum`:
  a 1 MiB/s bottleneck whose queue also delays the PONGs. The stream
  grows while its window binds and stays within twice what the path
  carries per least RTT; so does a rule with the least RTT and no hold;
  the control, a rule on the smoothed RTT that keeps every step (the
  rejected design), ratchets to 1 MiB. At 1 MiB/s the window-limited
  check alone stops the growth, so the hold never acts there (its hold-on
  and no-hold runs were identical); T8b below covers it.
- T8b `a_step_the_bottleneck_does_not_reward_is_given_back_over_real_h2`
  (v34 review): at 1.2 MB/s the stream grows past what the path carries
  while its window still binds; the next step is not rewarded, given back
  and held. The budget falls back to the remaining extra once the relay's
  credit drained, the relay holds less credit than in the no-hold run
  (which keeps the step), and both carry the path's rate.
- T9 `a_new_flow_goes_to_a_connection_without_a_bulk_flow`.
- The rule's own cases: thresholds, steps of 1.5x to 1 MiB at most once
  per three round trips, a stream at half its window never grows, a step
  that does not help is given back and held, the lines' fields and
  cadence.
- v34 review: `a_grown_stream_whose_reader_slows_keeps_its_budget_until_h2_has_drained`
  (real h2, the budget narrowed to one stream's extra: 8 s keeping up, a
  3 s stall, then 16 KiB reads every 200 and 100 ms; what the client
  granted and the reader has not taken stays within 128 KiB plus the
  budget held at every read, a second window-bound stream is refused
  until h2 has drained, then grows),
  `a_given_back_extra_stays_charged_until_the_bytes_h2_holds_unread_drain`
  (the rule; the test window now models h2's re-announce limit, target
  less unread bytes) and
  `an_idle_gap_inside_a_steps_judgment_judges_nothing_and_reclaims_the_whole_extra`.

The NE crate's dev-dependencies gain tokio's `test-util` for paused time.
Since the v34 review it is `tokio = { version = "1", features =
["test-util"] }`, no second exact pin: it follows the `[dependencies]`
pin (1.53.2 here), so merging `main`, whose pin is 1.53.3, resolves to one
tokio instead of failing on two exact pins. It adds no crate; Cargo.lock
is unchanged.

**Where this differs from the v34 specification**, each for the reason
given:

- Window-limited is 5/8 of the window per round trip, not 3/4: with h2's
  re-announce threshold a purely window-bound stream delivers about 3/4,
  so 3/4 would have grown v33's proven window-bound streams only part of
  the time (its spirit, 3/4 of what the relay can hold, is kept). This
  changes a REQUIRED threshold (critic A2) and awaits the critic's or the
  owner's explicit acceptance in the B-06 record; T8 and T8b show no
  ratchet with it.
- A step that did not raise the rate is given back, not only followed by
  a hold, so a stream the relay's congestion window holds keeps no
  standing queue of one step (L4); the hold ends after 64 round trips or
  when the stream goes quiet, so a misjudged step is tried again. The
  gain needed is a tenth, or half the step's own share of the window for
  a step under a fifth of it (the last, clamped step).
- Measurements span at least two minimum round trips (at most one
  judgment per two), and a step settles one round trip before it is
  judged.
- `pool_rtt`'s RTT field is the latest round-trip sample (a PONG or a new
  stream's 200), named `last_ms` since the v34 review (it was `ping_ms`):
  a healthy connection sends no PING, and v34 adds none. Acceptance bound
  L4 is defined on it, with a minimum sample count.
- "Keeps up" is not judged at the bridge; the claim is stated as above.

**Executed** (`nice -n 10`, `-j 4`, `--locked`; no `timing-*`,
`reserve-reviewer_b*` lock and no `quiet_wait` at any start; free space 96 to
104 GiB; logs under the session scratchpad `b06/v34-impl/p3/`):

- `cargo fmt --check`, Clippy `-D warnings` (all features, all targets)
  clean.
- The new tests alone, repeatedly: all pass. On this Mac T1 moved 12 MiB
  at 170 ms in 4.7 s (about 21 Mbit/s on one stream), T2 44 MB in 10 s at
  180 ms against v33's 7.3 MB, T8 held at 297 KiB (path 184 KiB per
  RTT) while the srtt-driven control reached 1 MiB with an 880 ms PONG,
  T5's ten streams grew 8 to 1 MiB (6.1 MiB of the budget) before they
  stopped.
- The tests on b9adfe19's behaviour: a scratch copy of this source in
  which flows open with `H2Stream::new`, the rule never steps, the take
  key has no bulk term and the connection window is v33's 8 MiB (tests
  unchanged). T1 (credit exactly 131072), T2 (7.34 MB within 10 s, not
  over twice the bound), T4, both T7s, T8 (never above 131072), T6
  (8323073 and 8388608 against 15663105 and 15728640) and T9 (the
  download's connection) fail; T3 passes; T5 passes its guard and fails
  only its v34 checks.
- The harness parser (`harness/load_review.py`) on lines in these exact
  formats: `load_window`, `load_placement` and `load_latency` read them,
  `pool_rtt` without `ping_ms` included.
- NE lib tests in full, `--test-threads=1` as CI runs them: on
  `fe7f4a5d`, 842 passed, 5 ignored, 0 failed in 1164 s. An earlier run on
  the same Rust (before the `mark_bulk` fix and the T1/T5 assertion order)
  failed two: T9, where a mark that had ended before its connection
  existed still counted for the first microsecond (fixed: such a mark is
  none), and `handshake_watchdog_prevents_strike` at 2.67 s against its
  2.65 s bound, the suite's known load-timing flake (it failed so on
  unchanged sources before); both passed alone three times. That failure
  is kept.

**Not executed:** no build for signing, notarization, install, window,
sudo, capture, SSH or push; no wire capture of the new connection
WINDOW_UPDATE (the h2 custody's step 4). The gain is measured only by the
declared v34 acceptance windows ([docs](../../../docs/platforms/macos/v34-load-acceptance.md)).
The change-and-incident log and the B-06 roadmap row are not updated.

### B-06 v34 review fixes: the budget waits for unread bytes, an idle gap judges no step, the merge pins (source only), 28 October

Three independent reviews of `4e9a2e5d` (window correctness, security, spec
conformance) each found the same defect and returned NO-GO. Fixed here,
before any v34 build:

- **The budget came back while the bytes it paid for were still unread
  (blocker).** `WindowPolicy::settle` refunded a given-back extra once the
  relay's unused credit alone was within the lowered window. Bytes h2 had
  received but not released (its used capacity) were not counted, so a
  grown stream whose reader slowed returned its budget with up to about
  1 MiB still buffered, and another stream grew into the same budget: the
  memory bound and the S16j-1 connection-window argument did not hold.
  aegis-core's `RecvWindow` now carries `unreleased` (`29cdae6c`, a
  `shared:` commit; read after `peer`, so a frame landing between the two
  reads can only make the sum too high), and `settle` refunds only once
  `peer + unreleased` is within the window, for the reclaim and the hold's
  give-back alike (`cba91a94`).
- **An idle gap inside a step's judgment** was judged "did not raise the
  rate": only that step came back, the rest of the extra stayed charged
  and growth was held for 64 RTT. An under-used measurement now judges no
  step; the time counts toward the reclaim.
- **T8 never exercised the hold over real h2.** T8b at 1.2 MB/s does.
- **Telemetry** (`a9362cc8`): `pool_rtt`'s `ping_ms` is `last_ms` (it was
  never a PING round trip), and `flow_bulk`'s `win_kib` is the most credit
  the relay held on the stream, not the window granted.
- **The NE tokio dev-dependency** (`660c2877`, `shared:`) no longer pins
  `=1.53.2`: merging `main` (`=1.53.3`) would have failed Cargo
  resolution with no textual conflict. Cargo.lock is unchanged.
- **Harness:** a window stopped mid-load removes the unmasked
  `load-target.*.raw` and `.first` captures on its EXIT path
  (`el_on_exit`, after stopping its own streams); `whoami6_egress` judges
  the relay's whole address as the IPv4 rows do (it matched a substring);
  `load_review.py` reads `last_ms`, counts `rtt_samples`, reports the load
  streams' own `flow_bulk` lines (`load_flows`, `load_win_kib`) and, for
  ENDURANCE=1, the new info row `endurance_window` (the budget across the
  run, critic B4).
- **Docs:** the [acceptance](../../../docs/platforms/macos/v34-load-acceptance.md)
  was amended before any run (L3 against the same window's echo, L4 on
  `last_ms` with a sample count and an unavailable rule, W1.2 on the load
  stream's own line, the second limit inferred). The h2 merge recipe and
  its helper are kept in the branch:
  [tools/macos/h2-window-merge](../h2-window-merge/README.md).

Not changed, each for the reason given:

- Window-limited stays 5/8, not 3/4: at 3/4 v33's proven window-bound
  streams (0.70 to 0.77 of the window per RTT) would grow only part of the
  time. It is a REQUIRED threshold (critic A2), so it waits for the
  critic's or the owner's explicit acceptance in the B-06 record.
- No PING is added on bulk connections for L4: it would change what the
  client sends on the wire, which needs its own review; L4 is defined on
  the samples a loaded connection already takes instead.

**Executed** (`nice -n 10`, at most `-j 4`, `--locked --offline`, each
start through the lanes' CPU gate: two waits, a `quiet_wait` and a
`timing-reviewer_b-linux` lock, about 2 min in all; free space 72 to 88 GiB;
logs under the session scratchpad `b06/v34-fix/`):

- On `65ebd760`: the NE lib tests in full, `--test-threads=1` as CI runs
  them: 846 passed, 5 ignored, 0 failed in 1163 s. aegis-core
  `h2_stream`: 8 passed. `cargo fmt --check` (NE and the root workspace)
  and Clippy `-D warnings` (NE all features and targets, aegis-core all
  targets) clean, after one Clippy refusal of the new aegis-core test
  (`await_holding_lock`, fixed in `65ebd760`). `cargo check -p
  aegis-server -p aegis-client -p aegis-transport-lab --all-targets`: OK.
  `cargo tree --locked` on the NE: Cargo.lock unchanged, one tokio.
- Mutations, each reverted after its run: the refund without the unread
  bytes fails both budget tests (the real-h2 one at `read 2: held 1015808
  ... used: 0`, the review's figure); the under-used measurement judging
  the step fails the idle-gap test; `el_on_exit` as a no-op leaves the four
  `.raw` captures; the old whoami6 substring rule passes
  `ip=2001:db8:ffff::70`.
- The harness test file in three chunks (`-v`, the system python 3.9;
  the harness and tests as committed in `b7dd460b`): 214 + 113 + 94
  tests, all OK. One earlier undivided run was stopped by hand at 27 min
  (223 passed, none failed) because its 60 min bound was shorter than the
  file's run time; it is not counted.

**Not executed:** no build for signing, notarization, install, window,
sudo, capture, SSH, push or CI; the h2 custody scripts were not re-run
(no h2 file changed). The change-and-incident log and the B-06 roadmap row
are not updated.

### B-06 v35: the window grows only without a queue, queue-aware placement, a per-start control arm (source only), 28 October

Installed v34 (0.1.0/34) passed W1 (one stream, 9.3 Mbit/s) and failed
the S24b gate W2: 2 or 3 of the 4 outer connections drew persistent loss,
v33-sized credit queued at the relay ahead of new streams' 200s,
handshakes and echoes (0.4 to 0.9 s of app-level wait while the kernel
RTT stayed near its minimum), placement could not steer around them, and
v34's own growth had no exit from a standing queue (its keep zone held
634 to 838 KiB at about 215 ms of queue in W1). v35 changes the window
rule, placement and adds a control arm for a paired A/B in one build. The
acceptance and the A/B are declared before any run in
[v35 load acceptance](../../../docs/platforms/macos/v35-load-acceptance.md).

**The window** (`src/stream_window.rs`; constants unchanged: 128 KiB
start, 1 MiB maximum, 7 MiB budget, 20 ms RTT floor, 2-RTT measurements,
8-RTT reclaim, 64-RTT hold):

- The signal is the credit-loop delay `q`: at each release the credit
  held just before it (the relay's credit, h2's unread bytes and the bytes
  released) times the time since the release before, over the bytes
  released (Little's law), less the connection's least RTT
  (`CreditLoop`). It needs nothing but what each release already reports:
  no syscall, PING or wire change. Zones are exact integer comparisons:
  low when `3 x held <= 4 x bytes x rtt` and `held <= bytes x (rtt + 60
  ms)`, high when `held >= bytes x (rtt + 120 ms)`.
- Growth (to twice the delivery per RTT, as before) only after 3 low
  measurements in a row, only while the connection's step token is free
  (one step in flight per connection, `ConnWindow::claim_step`, held at
  most 4 RTT), and only as far as the budget covers the step. v34's 5/8
  constant and `window_limited` are gone.
- 2 high measurements in a row return a grown window to 128 KiB and clear
  the history; within 2 measurements of a step kept at its judgment the
  stream also holds (critic REQUIRED 6). 4 measurements in a row above
  `min(60 ms, RTT/3)` give back what the measurement says the window
  overshot (`frozen_target`: the window scaled by `rtt + q_grow` over the
  loop time, at least 16 KiB) and hold (REQUIRED 7). The first draft gave
  back the whole latest step; that left T8 at 85% and T8b at 88% of the
  path's rate (h2 lets the relay's credit fall to 2/3 of the window
  between announcements, so a window that keeps a bottleneck busy holds
  about 5/4 of its BDP); the proportional give-back keeps 94% and 90%.
- Under-used measurements never enter the history; a reclaim clears it.
- `WindowMode::Fixed` (the control arm): every measurement, mark and line
  is the same, no step is taken, the budget is never asked.
- Lines: `pool_queue` with each `pool_rtt` line, `flow_queue` beside each
  `flow_bulk` line (docs: [operate](../../../docs/platforms/macos/operate.md#event-reference)).

**Placement** (`FlowPool::take`): the key is (slow, queued, establishing,
bulk, streams). A connection is queued while its latest bulk
measurement's `q` stood at 120 ms or more within 2 s; it still takes
flows once no other has a slot. `pool_take` counts the takes and those on
a queued connection; `pool_policy` names each pool's mode.

**The control arm:** `aegis-ne-host --connect PROVIDER_ID
OWNER_GENERATION RELAY_IP --window-policy fixed` starts the tunnel with
the one start option `aegis_window_policy=fixed`
(`manager::start_options`; the adaptive start passes none, as in v34). The
provider judges that option first in its admitted start, before the S23
renewal step and both claim captures (`apple::start_window_mode`): absent
is adaptive, `fixed` the control, anything else refuses the start
(`start_refused window_policy_refused`). The mode goes on the epoch's pins
right before the factory, so every pool of the epoch, a rebuilt one
included, runs it. Nothing is persisted; no providerConfiguration key,
entitlement or filter change.

**Harness:** `WINDOW_POLICY=fixed` and the `window_policy` row, the
`load_queue` and `load_takes` rows, the read-only relay `ss` sampler
(`relay_ss_loop.sh`), the Mac socket-queue sampler (`mac_sockq_loop.sh`),
their review (`relay_ss_review.py`) and the paired analysis
(`ab_review.py`), documented in the [harness README](harness/README.md#the-v35-ab-socket-samplers-and-the-paired-review).

**Tests.** The unit test helper is now faithful to h2 (an arrival lowers
the relay's credit, then the policy is asked, then a WINDOW_UPDATE comes
only once half the credit is free); it was checked against real h2 on the
open and the 1 MiB/s links (held within 16 KiB, q within 25 ms). The 15
v34 window tests keep their assertions except the declared replacements
(the 5/8 asserts moved to T15; T8's queue check moved to the critic-A
ratchet control; flow_bulk's `win_kib` at the maximum reads 928, not 1024,
as h2 reports the credit after the arrival). New: T10 to T28, the
random-load invariants (I-1 to I-5, I-8) and the Fixed mode on the
simulated window and over real h2.

**Executed** (this Mac, the CPU gate before every build and test, nice 10,
`-j 4`):

- Red runs without red commits: c1's `stream_window_tests.rs` built over
  a9dadf6e's policy fails T10, T11, T12, T13, T16, T18, T20 and T28 as
  designed (T11 confirmed: a9dadf6e grew on the hole-fill bursts; T16:
  a9dadf6e's PONG queue p50 178 ms over 25-40 s; T18 reproduced: it grew
  to 180 KiB) while T17 and the 15 v34 tests pass on the faithful helper;
  c2's T21 and T22 fail over a9dadf6e's pool while T1, T9 and the
  flow_log tests pass.
- NE `--features apple --lib --test-threads=1` on `2d1f4d81`: 869 passed,
  1 failed, 5 ignored (1158 s); the failure is the loopback timing test
  `flow_pool::…pooled_writes_wait_while_more_than_notsent_lowat_is_unsent`
  (also seen in v31's full runs), which passed alone 3 of 3.
- `cargo fmt --check` (NE and root) and clippy `-D warnings` (NE all
  features and targets, aegis-core all targets) clean; `cargo check -p
  aegis-server -p aegis-client -p aegis-transport-lab --all-targets` OK.
- Harness: `tests/test_assemble_observe_staging.py` on `2d1f4d81` in four class chunks (`-v`): 146 + 91 + 111 + 81 = 429 tests OK; an earlier undivided run was stopped by hand after 234 tests in 32 min, none failed, because its 50 min bound would not cover the file (not counted); `tests/test_v35_harness.py` 20 OK.
- Mutations, each reverted after its run: 17 Rust and 10 harness mutants
  of the new invariants and rows, all killed; two survived first and were
  answered by test fixes (`ca818d60`: T27 now isolates the after-step
  hold; `2d1f4d81`: two LoadReviewTests cases had landed after the file's
  main guard and never ran).

**Not executed:** no build for signing, notarization, install, window,
sudo, capture, SSH, push or CI.

**v35 review** (three lenses, before any v35 build; the acceptance's
amendments list the A/B changes):

- Step turns: a stream just judged re-claimed its connection's step token
  in the same `decide()`, so streams on one connection ramped one after
  another (the 4th of 4 first stepped at 10.8 s). A grown stream now
  yields the token while a stream of its connection still at 128 KiB
  waits for it (`ConnWindow::want_step`, a mark that lapses after 4 RTT
  and goes when its stream claims); one stream alone is unchanged (T13b,
  and a unit test of the mark).
- Placement: only a measurement the stream did not under-use marks its
  connection queued (`note_queue`); a source-limited stream's idle credit
  had read as 3.3 s of delay (T21b; T21's helper now samples a 180 ms
  RTT so its stream uses its window).
- The real-h2 test of REQUIRED 6 never reached a reset. The test link
  gained a second rate change (`back_to`); the test now drops the rate
  around the kept step's judgment (scanned over 2 RTT) and returns it 2 s
  later: 5 of 17 runs reset right after the kept step, and each grows
  again only after the 64-RTT hold (11.54 to 11.87 s after the reset,
  against the hold's 11.52 s).
- `WindowPolicy::steps` was write-only and is gone.
- Known cost, recorded so that a T8b failure reads as a regression: T8b
  passes its unchanged 0.9 x line bound by 109 bytes; against v34, T8
  -3.6%, T8b -5.2%, T16 (25 to 40 s) 94.9% of the line against 99.9%, for
  T17's PONG p90 41 -> 18 ms and T16's PONG p50 178 -> 15 ms
  ([known limits](../../../docs/platforms/macos/known-limits.md#download-throughput-through-the-tunnel-v35)).
- Harness: the relay sampler masks and refuses bare IPv6 (`ip tcp_metrics
  show` prints the relay's own `source`); `ab_review.py`'s S24b, looks,
  aggregate rate, stops, gap, retry, floor and plan pinning follow the
  amended acceptance; `ab_oc.py` simulates the declared rule;
  `relay_ss_review.py attribute --provider-log` labels a send-buffer queue
  path-bound only at v33 credit.

### B-06 v40: the signed carrier pool, carrier failover and the fronted carrier on macOS (CP-D3 M1, D1/D2), 2 November

Branch `degree/b06-carriers-20261102`: the v39 line (`8439b69f`) with the
carrier work merged (`degree/b08-brain-failover-20261102` at `a19c92ac`:
the Cloudflare-fronted enrolled carrier D1, ECH rotation D2 and the
aegis-core carrier failover controller D3 on the Linux line `92456fae`).
Design: [carrier failover](../../../docs/transports/brain-failover-design.md)
(item M1) and [the fronted carrier](../../../docs/transports/cloudflare-enrolled-design.md).

**The merge** follows the [h2 merge recipe](../h2-window-merge/README.md):
`AEGIS-PATCH.md` is the Linux side's with the v34 receive-window section
appended once (SHA-256 `6b5e1279…17a3b33`), `UPSTREAM.json` the Linux
side's rebuilt by `record_window_delta.py` (`a4e01cdb…57badbf3`), both the
proof's values; `aegis-core/src/h2_stream.rs` keeps the gRPC OK trailers
and the receive-window policy; `dns_preview.rs` is the Linux side's (a
superset of the shared fake-IP change). No lockfile was regenerated: the
root, h2 and NE `Cargo.lock` are the Linux side's bytes (the NE lock moves
tokio 1.53.2 to 1.53.3, ctutils 0.4.3 to 0.4.4 and adds sha2-asm 0.6.4);
`cargo tree --locked --offline` resolves one tokio.

**The pool** (`src/carrier_pool.rs`). A v4 profile's 1 to 16 numeric pins,
the primary first, no repeats, no endpoint bandit, Geneva or paired shaping
(before v40 `direct_peer` refused any profile with a second pin). The held
crypto preloads one outer connector per pin from the held CA bytes with
that pin's TLS name and no pool policy (`relay_settings_for_endpoint`), and
every pin's carrier request must build before any dial. A session dials one
pin, its selected carrier: `PreparedCryptoInputs::select_carrier` runs only
while the held crypto is not shared (`Arc::get_mut`), and `direct_peer`,
`pinned_peer`, the carrier request, the outer TLS name and connector all
follow the selected pin. The saved intent and the signed runtime terms
still name the primary.

**The controller** (`src/carrier_failover.rs`): aegis-core's
`CarrierFailover`, one per profile (public profile digest) for the life of
the provider process, RAM only, with the profile's policy (a pool of two or
more pins renders the default policy). Its signals:

| Observation | Signal | Effect |
| --- | --- | --- |
| First ACK's TCP dial refused / no SYN-ACK (link dial or per-dial) | `dial_refused` / `dial_timeout` | the build moves to the next pin |
| Outer TLS cut at the transport (reset, abort, EOF), HTTP/2 handshake cut, H2 driver ended before the 200 | `handshake_reset` | next pin |
| No outer carrier within the budget after TCP | `establishment_timeout` | next pin |
| Non-200, non-gRPC or non-h2 carrier answer, an h2 error before the 200 | `edge_refused` | next pin |
| TLS error (certificate, alert, ECH rejection), refused required ECH, inner identity, ACK refusal | none | unchanged (terminal or backoff) |
| Verified first PolicyAck | `Opened` | |
| A later dial of the open session failing as above | first recorded (cooldown), the second ends the session as `carrier_unavailable` (recoverable): the S17 rebuild plans again | |
| Stall watchdog closed a pooled connection (PING unanswered) | `session_freeze` (once per session) | degradation |
| PONG at least `collapse_rtt_ms` slow | `throughput_collapse` | degradation |
| Lease ran out with no wake and no re-pin since the ACK | `session_freeze` | degradation |
| Any other end of an opened session without degradation | `Healthy` | |

A build's pre-warms start right after its dial, as before, and the first
ACK's outer carrier (its 200 included) is opened before the prepared
identity is used (`first_dial`, then `first_carrier`), so a failing pin
costs no identity, PolicyAck or target and its pre-warms are joined before
the next pin. A single-pin profile has no controller and dials exactly as
v39 did.

**Liveness.** The macOS pool already holds each connection's h2
`PingPong` (its stall watchdog, S16h-8a); v40 maps its verdicts, so no
handle from `connect_h2_from_held` and no new wire PING was needed.

**Network key** (`src/carrier_network.rs`): a process-wide
Network.framework path monitor (physical types only) hashes the path's
first eligible interface type and name and its gateways
(`nw_path_enumerate_gateways`) with a per-process random salt; only the
four-byte label is logged; `UNKNOWN` before the first report.

**Leak guard** (`leak_guard::PeerSet`): the gate arms the whole signed
pool, every exact pin (address and port) and nothing else, at most 16, a
larger set refused whole; TCP, UDP (when allowed), later fragments and
ICMP errors are allowed only for those pins; `dial_refused` refuses every
other tuple. The arm's log line gains the count only for a pool
(`relay:v4:3`); a single pin's line is unchanged.

**D1 renewal (variant B).** An enrollment authority equal to one pin's
tuple (a fronted edge's 443) is relay traffic: `RenewalRoute::ViaRelay`,
and the renewal dials it beside the armed guard. The renewal carrier now
drops the pool's failover policy (`renewal_exchange::EnrollmentAuthority::from_held`):
before, a pool's policy on a carrier without a pool made the held connector
refuse every renewal dial.

**D2 (ECH over the fronted carrier).** A pooled dial whose outer handshake
the edge rejects with authenticated retry configs that keep the pinned
public name rebuilds the connectors of that TLS name and redials once; a
refused redial forgets the rotation (fail closed). The per-dial path keeps
`connect_h2_from_held`'s own rotation (used from its next dial).

**Executed** (this Mac, `nice -n 10`, `-j 4`, no foreign timing lock,
`CARGO_TARGET_DIR` under `/private/tmp`, debug info off):

- Baseline on the merge commit: NE `--features apple --lib` 935 passed,
  0 failed, 5 ignored.
- v40: 38 new tests (pool admission and connectors, ECH rotation, the
  controller and its tickets, signal classification, the network key,
  the pin set in the gate and the verdicts, the guard record, renewal
  through an edge pin, eight session-level tests against loopback relays:
  refused, SYN-dropping, handshake-cutting and 403-answering pins, every
  pin failing, a single pin, a pin lost under a running session and an
  unanswered liveness PING), one ignored live path-monitor test (run by
  hand: passed). Changed expectations: a second pin now binds the
  primary's runtime terms (it bound nothing), the saved intent matches
  any pin of the pool, and the bound-socket inventory counts the new dial
  helper.
- Failing first: the renewal test fails with the renewal fix reverted; 18
  mutants of the new rules (pin set, session build, classification, guard
  record, fault threshold, freeze, repeated pin, rotation, selected pin,
  dial fault, collapse bound, renewal route, network key, saved intent,
  renewal policy, `dial_refused`) were all killed, each reverted after
  its run.
- A first full run failed 3 lease tests of the installed-like relay
  geometry and the bound-socket inventory: the first draft opened the
  carrier before the pre-warms, losing their overlap with the first ACK's
  setup; restored (pre-warms start right after the dial), then 973 passed,
  0 failed, 5 ignored. On the build commit `5f3c3541`: 973 passed, 0
  failed, 6 ignored (the sixth is the live path-monitor test); one earlier
  run there failed only the known loopback timing test
  `pooled_writes_wait_while_more_than_notsent_lowat_is_unsent` (passed
  alone 3 of 3).
- Build 40 (`5f3c3541`, run `v40-20261102T112543Z-5f3c354197db`): signed,
  notarized (submission `510d2d3e-5db1-4384-9e96-a8e44677f8b6`, Accepted),
  stapled ZIP SHA-256 `31d40e62205bbd69a91abc25eb434aae4e4fac01f13dacdceeb964ec58f0d1a0`,
  Gatekeeper accepted (Notarized Developer ID). Not installed.
- Merge checks: `audit-vendored-dependencies.sh` (offline, advisory DB
  `21d909e4`), the integrity (15 cases), advisory-coverage and both h2
  pseudo-header contracts PASS; h2's own lib tests on an exported copy 57
  passed (7 `aegis`), the 382 `hpack::test::fixture` failures of a crate
  archive without fixtures as documented; aegis-core lib 970 passed, 7
  ignored (9 `h2_stream`); aegis-client lib (packet engine, dns preview)
  43 and bin (dns preview, carrier failover) 38 passed; `cargo check -p
  aegis-server -p aegis-client -p aegis-transport-lab --all-targets` OK;
  strict Clippy NE (apple, all targets), aegis-core and aegis-client all
  targets clean; `cargo fmt --check` clean for the NE, root only the
  pre-existing `profile_auto_unit_policy.rs` difference.

**Not done here:** an installed or windowed run of v40, a real
edge (G1), a two-carrier leak window (the harness's `leak_review.py` knows
one relay tuple; a pooled window needs every pin there first), Europe and
Russia vantage checks, a hedged second dial (M5), per-network memory on
disk (M7), a mixed ECH pool (M3), ordered renewal over several
authorities (M4), push and CI.

### B-06 v41: a re-pin's own teardown is no strike, and two log lines that were lost, 2 November

**Why.** In the first installed plug re-pin (build 40,
`window-v39-ifswitch-r1`: Wi-Fi en0 to cable en7 with Wi-Fi still up) the
re-pin and the rebuild worked and nothing leaked, but whoami and both
echoes failed after the rebuild. The re-pin's teardown dropped nine pooled
flows in their inner handshake, and `flow_pool::strike_cause` counted a
loss under a re-pin as a strike (S16h-8b): nine `pool_strike` lines within
1 ms, so the epoch, which outlives the session, ran every later session at
strike level 2 for `STRIKE_WINDOW` (300 s): one flow permit, one inner
handshake at a time behind a proof PING, one pooled connection
(`pool_state conns:1-0-0`, 26 to 78 waiting), flows refused as pool waits.
The relay (R2) charged none of the nine; it admitted the rebuilt session's
handshakes after their deadlines.

**Change.**
- `strike_cause(end, interface_lost, repinned)` is `!repinned && (local
  close || interface lost)`: a loss in a session an epoch re-pin superseded
  is the re-pin's own teardown and never a ledger entry, whatever ended its
  connection. A stall-watchdog close and a lost interface on the current
  pin still are. The stranded sessions (`STRANDED_HOLD`, against the
  relay's 1024) and stranded handshakes (`STRANDED_HS_HOLD`, against its
  32), the auth backoff and the stall fallback are unchanged.
- Each exposed loss a re-pin spares is counted in the epoch and logged
  `pool_repin_spared count:<n>`.
- `flow_orphans_reset n:<sent> left:<left>` and `relay_drain_pending
  tasks:<n> flows:<n>` now log each count as its own field; both had put
  two counts with a space into one field, which the stable-log check
  refuses, so they were written as `log unstable_code` since S16o.
- Residual, by decision: a relay without R2 (outside the built-in
  capacity values) would charge each spared loss, up to 16 per switch.

**Tests.** `a_session_rebuilt_after_a_plug_repin_serves_a_burst_at_full_width`
(12 live flows and 3 in their inner handshake, a re-pin with the old path
up, teardown, then a 24-flow burst on the rebuilt session: first flow
within 3 s, every flow within its connect budget, the pool beyond one
connection, full-width pool mode; unfixed: strikes 3, 14 of 24 failed,
one connection), `a_repins_own_teardown_is_no_strike_and_strands_its_handshakes`
(replaces `a_repin_under_exposed_handshakes_is_one_strike_each`, which
asserted the defect), the extended `only_an_end_the_relay_may_not_have_seen_is_a_strike_cause`,
and `apple::tests::every_log_call_literal_is_a_stable_field`, a source scan
of every `log_code`, `log_fields`, `flow_note` and `flow_fields` literal.
All failed first on `e2595550`. NE lib on `870e0cd5`: 975 passed, 0
failed, 6 ignored; strict Clippy and fmt clean.

**Build 41** from `870e0cd5` (run `v41-20261102T123124Z-870e0cd53d3a`):
notarized (`0ad774dc-fbf7-410f-81d3-72f846d595ca`, Accepted), stapled ZIP
SHA-256 `453d937b2c0883842275b89096a82861f3a78b5bae4671db96d4793c28e39220`,
Gatekeeper accepted; installed 2 November 12:34Z (0.1.0/41 activated
enabled, filter ok). The interface-switch window has not run on it.

### B-06 executor acceptance source batch after installed v41, 2 November

The isolated `degree/b06-reviewer_a-acceptance-20261102` branch keeps the installed
build 41 unchanged. The signed v41 public profile digest
`66243ed3aa5421795f7b94302a1ad95ec60a72077aeb1459748725360b1c4127`
matches all four public members in
`~/.aegis-lab/handoff/macos-test-4-enroll/bundle`; it has **one** relay pin
and no carrier program. The provider reports its identity valid until
2026-11-03T08:29:47Z. A fresh independent relay SSH read at 20:04Z found
the test relay, authority, targets and finite policy window active until
07:00Z; the old handoff's `ready=false` remains stale and is no admission.

Source `b6a96e4f` binds a mixed direct/HTTPS-bridge H2 program to each
selected pin: the bridge credential and route path are present only on the
bridge pin. `BoundRelayPolicy` validates the signed program with its held
bridge overlay before crypto or network I/O. WS, QUIC, web-response and SFU
routes refuse at this provider boundary; they are not carried as H2. Source
`c1248aa4` captures the separate web-response sidecar and admission key
under held App Group descriptors, revalidates generation and byte identity,
and zeroizes the key. This is a D5 custody prerequisite, with no D5 stream
or packet grant. D6 still has no Mac media worker.

Source `6617ce99` extends physical capture review only when a four-member
public bundle recomputes the installed provider's `--profile-terms` digest.
It admits at most 16 exact, distinct numeric H2/bridge TCP pins in signed
route order, checks the handoff primary, and refuses an unsupported route
before connect; an unknown tuple or a capture with zero authorized relay
packets fails. The operator cannot pass an arbitrary extra pin. The v41
bundle's inert preflight returned `signed_pins=1`. The executor harness uses
`AEGIS_QA_AGENT=reviewer_a` for its own timing lock and still refuses the other
agent's lock. Product assembly now embeds hash-pinned `NOTICE`, both project
licenses and the full reviewed `THIRD-PARTY-NOTICES` in
`Contents/Resources/Legal`; the notices describe a Cargo graph superset,
not complete native/system SBOM coverage.

QA: source manifest for `6617ce99` has 691 tracked members, SHA-256
`c11ba110124c27cd4696fdf7bc711b4c1b4fa9f40caf7b7c347ead8dfa4bb300`.
The full Apple NE library on parent `5d9958e1` passed **980/980**, six
ignored, in 606.38 s. Its strict Clippy failed one dead-code warning on
the inactive D5 snapshot; failed log retained. After the narrow inactive
attribute fix, final `6617ce99` passed focused held-web, exact-leaf,
mixed-carrier/leak-guard and unsupported-route checks **8/8**, plus strict
Apple all-target Clippy. Inert Python controls passed 4/4 multi-pin and 1/1
legal assembly mutation refusal. Hash-only QA receipt:
`/private/tmp/aegis-b06-acceptance-evidence-20261102/b06-source-qa-6617ce99-r1.json`
(SHA-256 `e6816aba517cf4dc9a2a2f2b676983979bf1bd248634f4df7ef6b1e4f0f1a1bd`).
No new signed/notarized or installed artifact exists for this source batch.
The final v41 leak-capture S20, both cable directions, sleep/wake, real
two-carrier/edge capture, D5/D6 provider integration, independent observation,
endurance and exact final CI remain open.

### B-06 v42 installed candidate and weak backup hosts, 2 November

The preceding paragraph describes the source-only checkpoint before release.
Clean source `eb157efd4bd75a8f5e7f08be203377f79a22611b` has filtered
source manifest
`/private/tmp/aegis-b06-acceptance-evidence-20261102/source-manifest-eb157efd-release-r1.json`
(3148 tracked members, SHA-256
`3bd94b52c62689d745358655288edd86f1f745017fc933bdea825a4e0d0c0ab0`).
The product release build took 1m03s. Assembly placed the four hash-pinned
legal resources under `Contents/Resources/Legal`; host and provider Developer
ID signatures, provisioned role claims and exact entitlement diffs passed.
Original signed ZIP SHA-256:
`5a7486a44ad047b3edab10dcee8c0f88521e30a8ab73dcf023f1032dda15ba81`.
Apple Accepted submission `6815f551-12ca-43a2-8a14-1906c56f5c68`; staple
validation and Gatekeeper `Notarized Developer ID` passed. Stapled ZIP:
`packaging/evidence-archive/runs/v42-20261102T203819Z-eb157efd4bd7/AEGIS-42-eb157efd4bd7-stapled.zip`,
SHA-256 `840dc4de6704f4674637e97347ee889d968b9bd984d6111ed7b550111a80edf9`.
The run receipt at
`packaging/evidence-archive/receipts/v42-20261102T203819Z-eb157efd4bd7.json`
recorded all eight release stages, install, activation and filter enable as
`ok`; its SHA-256 after install was
`bdcc1f54519b71f425e69996895c3e1a21f27e3b3031b9d15966178dd9021b9c`.
It is mutable by later append-only stages, so the file and stage hashes, not
this prose, are the live receipt.

The installed `AEGIS.app` is version 42; the system extension is
`[activated enabled]`, the old 41 waits to uninstall on reboot, and
`--filter-status` reported configured/enabled/attached with matching PID.
The saved profile remained full-wide, with one signed pin and public digest
`66243ed3aa5421795f7b94302a1ad95ec60a72077aeb1459748725360b1c4127`.
`--ping` saw the imported identity; `--cert-status` reported `no_epoch` after
extension replacement while disconnected, which is not a certificate-valid
runtime observation. The installer kept prior v41 at
`~/Library/Application Support/aegis-packaging/install/backups/AEGIS.app.replaced-41-20261102T204928Z`.
That is an app-only backup: moving it back does not revert an active v42
extension. A failed v42 tunnel window still uses the detached emergency stop,
never an implicit extension downgrade.

Independent B-10 payload-only inventory at clean operator commit `3e6f428e`
with inventory code from `14cde735` matched all 13 installed file bytes to
the stapled ZIP and explicitly accounted for all 62 ZIP members (13 app files,
24 paired AppleDouble files, 25 directories). Its receipt
`/private/tmp/aegis-b10-macos-payload-inventory-20261102-v42-r1/installed-v42-inventory-r1.json`
has SHA-256
`598f007e50db90f9c5dcbe9f9d3b2543c9524cdf2889af01a4ea4c16911376e7`.
It establishes neither a full static/native SBOM nor independent active
extension or runtime acceptance; the latter is separate read-only evidence.

Before starting v42 traffic, the installer found five v25–v29 backup apps
whose host executables could not be disarmed by its exact source command
(`Operation not permitted`). The copies remain owner-executable at
`~/Library/Application Support/aegis-packaging/install/backups/`; their
version-ledger receipts and matching stapled ZIPs remain retained. The v25
host, run read-only, reached the current filter manager; exact old source
`4c780cb429e6` calls `NEFilterManager.setEnabled(false)` for
`--disable-filter` without the later authorization gate. A hash-only identity
manifest for all five copies and ZIPs is at
`/private/tmp/aegis-b06-ne-exec-v42-20261102/weak-host-backup-identity-r1.json`
(SHA-256 `c30b0c07e94ff24b8b532969dabb3687af6abc50fcf97671d05c3c63cc77df81`).
No destructive filter operation or v42 tunnel window was run. Directly
runnable weak copies need a safe removal or disarm step; old ZIPs remain an
explicit restorable weakness even after that. S20 physical capture, both
interface directions, sleep/wake, new two-pin enrollment, active D5/D6,
independent/endurance and exact-final CI remain open. B-06 **NO-GO**.

### B-06 3 November native VP8 source and provider QA

The optional SFU work is source-only after installed v42. Clean commit
`75223d5289e57bb3ccad61e44dc32a1c5d0816d9` has a filtered 3153-file
manifest at
`/private/tmp/aegis-b06-native-qa-75223d52-r8/source-manifest.jsonl`,
SHA-256 `bb27ae3d8d005ca3a146505e7ec0a4d3ea47ef04ddb207f34bf342dcbd50ff46`.
The source owns exact broker and media TLS/ICE socket pins, held private
credentials, candidate checks before peer use, ACK/WorkGate state and scoped
task/peer/media pump lifetimes. Existing default SFU validation and Mac
provider admission still refuse. The exact two-route H2-plus-SFU declaration
is experimental component source, not standalone or switching acceptance.

The first pinned libvpx archive was arm64 but all 231 Mach-O objects carried
macOS minOS 26.0; the failed audit remains at
`/private/tmp/aegis-b06-libvpx-minos-audit-20261103-r1.json`. Pinned recipe
source `7596ee57cbeb30d151cb3fdb0dbb7d9d59c010c4` produced a separate
archive whose 231 arm64 Mach-O objects carry minOS 14.4. Its native receipt
`/private/tmp/aegis-b08-libvpx-native-7596ee57-r4.json` has SHA-256
`2b2698944e923df294b791437d3c5edb593d1bbd9f4b84d8af7c4380d31f2011`;
`libvpx.a` SHA-256 is
`e4d1a14ab1415f3b57317d104e15661e60c4e31ece6b655ac5353802c3b54dcd`.
The first optional-feature NE link at `7596ee57` passed one media-owner
control, then WebRTC test compilation failed on ambiguous fixture `SocketAddr`
parses; the r7 failed receipt is retained. Source `75223d52` types only
those fixture parses.

The final r8 receipt
`/private/tmp/aegis-b06-native-qa-75223d52-r8/receipt.json` has SHA-256
`43f4d461607a4a647677bad2fcef8d508183d2d1fed800093cd6d2e045f5ccf7`.
Against exact source, lockfile SHA-256
`f818a1f3cce1e614bd67a239c4c603c6a51c301df6151bdabb424b37667e5979`
and native archive, it records NE media-owner 1/1, focused WebRTC scope
12/12, strict all-feature/all-target Clippy PASS, and default Apple NE
library 993/993 with six ignored. All tests ran in disposable build storage;
evidence retains logs and hashes only. No final all-feature NE library
cohort, native VP8 shipping payload/license inventory, positive LiveKit
media, installed D4–D6 route, standalone/switch re-ACK, physical capture,
independent/endurance or final CI is accepted. v42 remains disconnected and
B-06 **NO-GO**.

After that source QA, `17e95ba1772d2ebce085eda2d022660220995eb3`
bounded repeated same-tuple ICE leases at 256 references with atomic refusal;
the rejected repeat keeps the existing exact UDP pin until its owners drop.
Its filtered 3153-file manifest SHA-256 is
`42c5a47717a994ea92def3cdc505cffa4ef49b4277ce2ccd13092da143afda37`.
The unique r10 receipt
`/private/tmp/aegis-b06-native-qa-17e95ba1-r10/receipt.json` has SHA-256
`bf590f8bd4e3ad78095faa34473d5da6d95a534e2df20e94ad9511d274c5f2bd`:
focused lease bound 1/1, **full all-feature NE library 995/995 with six
ignored**, strict all-feature/all-target Clippy PASS, exact r4 native archive.
The earlier r8 pre-lock stale-commit runner failure is retained separately
at `/private/tmp/aegis-b06-native-qa-75223d52-r8-preflight-failure-r1/receipt.json`
(SHA-256 `959bd6add7929fc5e1eb2180ab163b533ac54ca6451aea23e84a723a9925e6f3`);
it started no Cargo or timing lock and its original runner was reconstructed,
explicitly labeled, from the one-line patch. No installed acceptance follows
from r10; B-06 remains **NO-GO**.

The r8/r10 receipts' informational `native_recipe_source_commit` omitted one
`b`; their checked native receipt SHA-256 and archive/pc hashes identify the
actual recipe commit above. The immutable receipts remain as issued. The
erratum receipt is
`/private/tmp/aegis-b06-native-recipe-metadata-erratum-20261103-r1.json`
(SHA-256 `5ec3e0daf5007cb0c097d6c70829450711b9c9c2d835b38289b60f73c391739d`).

### B-06 3 November VP8 shipping source prerequisites

Source-only `0449220e` adds two Mac media-terminal controls: a pending pump
drop and a completed pump each must release its captured future/secret before
the final WorkGate permit. They were source-only at this checkpoint; the
earlier r10 full suite is a distinct preceding source. `affdc9bc` copies
the exact upstream libvpx 1.17.0 LICENSE (SHA-256
`8267348d5af1262c11d1a08de2f5afc77457755f1ac658627dd9acf71011d615`)
into future product Legal resources under a source pin. The inert assembler
control passed 1/1 after a failed module-style invocation loaded zero tests;
the source manifest SHA-256 is
`6151afcbd98e36fae630fe78f82e86f035297e1fd07aa9c211c7a2a11329b52c`,
receipt `/private/tmp/aegis-b06-legal-libvpx-affdc9bc-r1/receipt.json`
SHA-256 `2b2f32d9080017fb53e46c8022e3d222c68041a704c4b447fe762cffdb0faf1b`.

The Mac release script had hardcoded `--features apple`; source
`8dbc589e3ff0bc5136ad91a416089f2d28439493` adds a separate opt-in
`apple,sfu-media-vp8` path with an exact reviewed Darwin 23/macOS 14.4
recipe receipt, archive/pc/license hashes and object roster. It clears
alternate native/pkg-config overrides, verifies input bytes before and after
the build, and records feature/native/source identities in the release
receipt. Default `apple` and the existing installed v42 are unchanged.
Its filtered 3155-file manifest SHA-256 is
`d8c0c4732531c8ab73f0d4b8e05da1f603591834224d8633ae0c0aa145e3b251`.
The first `54907278` native verifier refused the genuine r4 receipt because
its recipe commit literal missed one character; failed prebuild receipt
`/private/tmp/aegis-b06-vp8-release-54907278-r1/receipt.json` SHA-256
`40592f816509e47120d635f4b75f710414d44185ca5ac7e44b8fcfc293ac70fc`
remains. Corrected r2 source checks passed. Final inert r3 receipt
`/private/tmp/aegis-b06-vp8-release-8dbc589e-r3/receipt.json` SHA-256
`c02d5439b400a4aa64ae1ac508bb5186b8669255e45f36d2ce42077639e6d32d`
records shell syntax, exact r4 positive, macOS 26.0/altered archive refusals,
unsupported feature refusal and missing-native-input refusal. The verifier
reads an input receipt and archive; it does not itself prove the linked
provider binary or a complete native SBOM. No feature-enabled release build,
signed/stapled ZIP, installed SFU, real media, switching or independent
acceptance follows. B-06 **NO-GO**.

The subsequent short native-feature QA at clean
`2e747d167b13903674ce57550f331e6a734d0139` has filtered 3155-file
manifest SHA-256
`8fe9c8397c3ae6d5f95683b256a80b1dfcd602fbd8251dfe4fe9eba4fa2753ff`.
Its receipt `/private/tmp/aegis-b06-native-qa-2e747d16-r14/receipt.json`
SHA-256 `8c3933abaece90dffe3d12b3e7ee87278e0dc290f7b8b5cdd43f3c02685ef83e`
records all three media terminal lifetime controls **3/3** and strict
all-feature/all-target Clippy PASS. The QA runner derived the 40-character
native recipe commit from the SHA-pinned r4 receipt and independently matched
that commit's recipe blob to its receipt hash. The preceding complete
all-feature 995/995 library result is on `17e95ba1`; only focused controls
and Clippy ran at `2e747d16`. No release build, installed media or D6
acceptance is inferred. B-06 **NO-GO**.

### B-06 v45: one-step join with an invitation file and a Russian menu, 6 November

Branch `degree/b06-v45-friends-20261106` from `d3407156` (not pushed, no
CI): `5a35021e` failing-first tests with inert stubs, `11012725` operator
script, `0b00a47d` implementation, `b97257fd` Russian friends guide,
`6616f893` independent-review fixes, `3fe3bdf0` bound authority dial (build
commit). Only `tools/macos/` and `docs/` change; no aegis-client, aegis-core,
Cargo or lock change (Cargo.lock SHA-256 `f818a1f3…` as v44).

**Package.** `<name>.aegis-invite` (`invite_package`): one JSON object,
schema `aegis_device_invite_v1`, keys `bundle` (the four public files
`bundle.json`, `device-ca.pem`, `inner-ca.pem`, `outer-ca.pem` as strings),
`device_id`, `invitation` (64 lowercase hex, single use) and `schema`, in
canonical form only (sorted keys, no whitespace, serde_json string escapes,
at most one trailing newline; `json.dumps(sort_keys=True,
separators=(',', ':'), ensure_ascii=False)` writes the same bytes). Refused
before use: above 384 KiB unread; any other shape, key, order or duplicate
(`invite_not_canonical`); another schema; a device id outside the registry
rule; an empty, oversized, non-UTF-8 or private-key member; a bundle the
production profile validator refuses or that is not an online full-wide UDP
v4 profile, or a CA/device CA that fails validation; a token of another
format. A file must be absolute, canonical, end in `.aegis-invite`, be a
regular single-link file of the caller that no other user can write. The
token is kept in zeroizing buffers sized once and never shown by `Debug`;
transient copies inside serde_json, the hasher, the wire codec and TLS are
not zeroized (as in the aegis-client binary).

**Verb.** `aegis-ne-host --enroll ABSOLUTE.aegis-invite [--remove-source]
[--replace-identity]` (`host_enroll`, `enroll_journal`):
1. admits the package (exit 40 and the code otherwise, nothing changed);
2. asks the provider (`--ping`, `--status`, `--cert-status`, 10 s each): a
   live session (`constructing`, `ready`, `sealed`; an ended `joined` is
   idle) is exit 42; an identity that may still work is exit 41 unless
   `--replace-identity` (expired, superseded or refused as expired: no flag
   needed; unknown validity after a provider restart: the flag is needed);
   no answer is the XPC exit (69/75);
3. stages a private 0700 tree per package below
   `~/Library/Application Support/dev.aegis.macos/enroll/<32 hex>` (Time
   Machine excluded): the bundle written whole, then the mirror of the
   aegis-client binary's Store: prepare (record, pinned device CA, key
   created once in place, CSR), the profile pin, and the Redeem journal
   (request with the invitation durable before its first byte, receipt
   verified against key, CA and pin, `device.pem`, record `ready`,
   `online-completed.json`, request then response removed), checked at the
   end by the library's `ProtectedOnlineExpectation`;
4. redeems in process through `EnrollmentAuthority::redeem_attempt` (the
   renewal's outer carrier and inner enrollment TLS, dialed through the
   bound socket helper on the physical interface toward the authority):
   three attempts within 60 s; a journaled request asks for its receipt
   first and authorizes the same request id only after a rejected receipt
   query; Rejected is exit 43 (the staging tree is removed: its request can
   never be issued), RecoveryRequired 46, unreachable/busy 44 (kept: the
   next run with the same file resumes), local checks 45;
5. imports exactly as `--import DIR --remove-source`: the source admission,
   then `admit_payload` (the eleven enroll members only, the package's
   bundle, CA and pin, a record and completed receipt of the package's
   device and of the issued certificate), the import journal, the
   password-only administrator prompt (`IdentityChange::Join`: names the
   device, says "replace" when an identity exists, Russian when the system
   is), one bounded request and the exact manifest check, which removes the
   staging tree only on an exact commit (exit 0, 73 or 74; 65-77 as
   `--import` otherwise; a refused prompt is 67 and keeps the issued
   staging tree, so the next run goes straight to the import);
6. after a commit removes other staging trees that never got a certificate
   and, with `--remove-source`, the package file through its held parent
   while it is the very inode and bytes read.

One stdout line `enroll_result=joined|refused|failed|unknown stage=…
redeem=issued|resumed|earlier|… import=… staging=removed|kept|none
invite=removed|kept|remove_failed`, `enroll_progress=checking|preparing|
contacting|approving|importing` on stderr and at most one stable code; no
path, address or token byte.

**Menu.** "Join with Invitation…" (an open panel for `.aegis-invite`) is
at the top while there is no identity or it can no longer connect, and the
setup step "join with your invitation"; otherwise it is "Join with Another
Invitation…" in a More submenu beside the folder import. The app copies the
chosen file into its private inbox (`…/dev.aegis.macos/join`, 0700, 0600,
Time Machine excluded; leftovers swept at start) and runs `--enroll COPY
--remove-source` (plus `--replace-identity` after the user confirms
replacing a working identity), shows each progress step, explains expired
or used invitations, an unreachable server and a refused password, and
after a join offers to delete the chosen file. The expired-certificate
title asks for a new invitation. Every menu string is English, Spanish or
Russian (`menu_l10n`, the first preferred system language; any other
language stays English); the host Info.plist declares
`CFBundleDevelopmentRegion` `en` and `CFBundleLocalizations` `en`, `es`,
`ru`. The diagnostics report stays English.

**Operator.** `tools/macos/relay-ops/make-invite.py --device-id ID
--bundle-dir PUBLIC_BUNDLE --out NAME.aegis-invite [--ttl-secs 86400]
[--ssh-config ${AEGIS_SSH_CONFIG}] [--ssh-alias
relay-host] [--relay-root /opt/aegis-macos-test-20261021] [--registry
ROOT/registry.json] [--server ROOT/aegis-server] [--lock-file …]
[--dry-run]`: checks the bundle, refuses an existing output, takes a lock
(verified to be the file at its path), reserves the output O_EXCL 0600,
runs `sudo -n python3 -I -B -` over `ssh -F CONFIG ALIAS` (BatchMode) to
mint into a private `/run` directory that it removes, keeps the token in
memory only and writes the canonical package. Exit 0, 2 usage, 3 input, 4
lock, 5 relay (an ambiguous failure warns that an invitation may be live),
6 write. Tested only against `testdata/fake-ssh`; not run against the relay
in this batch.

**Checks.** Failing first at `5a35021e`: 27 of the 28 new tests failed
against the inert stubs (the disconnect guard, which reuses the import
gate, passed). NE library with `apple,sfu-media-vp8,enrolled-quic`, Rust
1.97.1, `aarch64-apple-darwin`, the r4 native libvpx prefix: at `6616f893`
1037 passed and 2 failed (the source guard
`no_production_relay_dial_bypasses_the_bound_socket_helper` refused the
first unbound authority dial; `link_fresh_acks_cost_three_round_trips…`
missed its latency bound under concurrent build load and passed alone);
at `3fe3bdf0` **1039 passed, 0 failed, 6 ignored**. Strict all-target
Clippy `-D warnings` fails only on the two pre-existing
`too_many_arguments` in untouched `provider_session_body.rs` (1517, 3123,
the enrolled-QUIC parameter); with that lint allowed it passes for every
target; `--features apple` alone builds. rustfmt is clean for every
touched file (untouched files keep their existing drift). Operator script
6/6 against the fake ssh, and a Rust test proves the host admits its
output byte for byte. Logs: `$HOME/.aegis-reviewer_b-evidence-20261102/b06-v45/`.

**Review.** One independent review of the diff: no high finding and no
prompt bypass. Confirmed and fixed in `6616f893`: the precheck refused
every join after any earlier session (`joined` phase, medium); the import
payload was not bound to the package (low); the prompt said "install" when
replacing (low); inbox copies could outlive a crash (low); a cut inside a
staging write stranded that file and staging trees were never cleaned
(low); package removal by path (info); token buffer reallocation (info);
the operator lock-unlink race, orphan invitations and a leading `-`
(info). Not changed: a group-readable package is accepted (a download is
0644 in a 0700 folder); the package is self-certifying (its bundle names
the relay and CAs), the same trust as `--import`: deliver it through a
trusted channel.

**Build 45** (`3fe3bdf0`, CFBundleVersion 45, features
`apple,sfu-media-vp8,enrolled-quic`, native receipt SHA-256 `2b269894…`,
prefix `/private/tmp/aegis-b08-libvpx-native-7596ee57-r4/prefix`, libvpx.a
`e4d1a14a…`; profiles byte-identical to v44's, host `7e1f30a9…`, provider
`77e45ce3…`): ZIP `a6a97de1d3f8a99df91029f01c79302815c03d06ca70b391791676253d8bbe4a`,
notary `58c07092-05e5-4052-9c50-4e610ea089f0` Accepted, stapled ZIP
`04c1c7faab68606928cb617ea0f75c87b3bf3425465064e4a5297b0250dcb8f5`,
Gatekeeper `Notarized Developer ID`; receipt
`packaging/evidence-archive/receipts/v45-20261106T113346Z-3fe3bdf01b69.json`,
copies in `$HOME/.aegis-reviewer_b-evidence-20261102/v45-artifacts/`.

**Installed** at 11:37Z (`install-v45-r1.log`, exit 0): replacement
activation completed without approval, `0.1.0/45 [activated enabled]`, the
leak guard enabled and attached, identity gate open. The imported identity
survived: identity present before and after; after the first session the
provider's `--cert-status` reports the same window as before the install
(not_before 2026-11-06T10:17:03Z, not_after 2026-11-07T10:17:03Z,
`valid`). Installed `--enroll` smoke with a fixture package and a fake
token: the provider precheck refused with exit 41
`enroll_identity_present` before anything was staged. Verify window
`window-v45-verify-r1` (owner worktree at `3fe3bdf0`): exit 0, 42 rows,
30 pass, 0 fail, identical rows and verdicts to `window-v44-verify-r2`.

**Not shown yet:** a real invitation minted on the relay and a friend's
Mac joining with it end to end, the menu clicked through by a person (open
panel, prompts, Russian rendering), LEAK_CAPTURE, endurance. B-06 remains
**NO-GO** for release acceptance.

### B-06 v46: carrier memory on disk in the extension, 6 November

Branch `degree/b06-v46-carrier-memory-20261106` from release `e0be7d08`:
`2e75e466` failing-first tests with inert stubs (8 of 15 selected tests
failed), `eab209bd` implementation, `ccf49891` a Clippy type alias in a
test, `38f85dbe` notices regenerated for the release lockfiles and the
assembler pin (the release could not assemble a product: its pin still named
`d2bfa7f7…`, and `tests/test_assemble_legal_resources.py` failed).

At boot, before system-extension mode, the provider creates or admits
`<App Group container>/carrier-memory` (`carrier_memory.rs`): through the held
container descriptor, no link followed, a real directory of its euid, mode
0700, installed once with `install_carrier_memory_directory`. A refusal logs
`carrier_memory` and leaves the controller in RAM. `controller()` loads the
profile's file with `load_memory`; `SessionShared::record` writes it with
`store_memory` under the controller's lock only on a transition or a failure;
both re-check the directory. A single pin or a pool without a policy never
reads or writes it. The network-key salt stays per process: a restart starts
the new key in profile order and keeps the file valid. `open_pool` is not
adopted (the session walk keeps its own classifier and link/permit state).

Checks (Rust 1.97.1, `aarch64-apple-darwin`): library `--features apple` at
`ccf49891` **1043 passed, 0 failed, 6 ignored** (at `eab209bd` 1042/1043:
`pooled_writes_wait_while_more_than_notsent_lowat_is_unsent` failed once and
passed 5/5 alone); `apple,sfu-media-vp8,enrolled-quic` 1048 passed, 1 failed
at both commits (`link_fresh_acks_cost_three_round_trips…` latency bound under
load average 10-16 from other builds; 5/5 alone). Strict Clippy
`--all-targets --all-features -D warnings` passes; with `--features apple`
alone it fails on three pre-existing dead UDP helpers in untouched
`relay_socket.rs`. `cargo check --all-targets` (default, `apple`) and
`cargo fmt --check` (package and root) pass.

**Build not done.** The first assembly (`v46-20261106T192142Z-ccf49891a8e7`)
failed on the notice pin; its receipt and its ledger reservation of 46 are
kept, so the next run is CFBundleVersion 47. After the fix, free space on
the Data volume fell below the 40 GiB floor (other agents' builds), so no
further run was started. Nothing was signed, notarized or installed.
