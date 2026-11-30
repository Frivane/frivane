# macOS

Explicit utun lab design and native worker/parent integration. Source owner: [macos_tunnel](../../../aegis-client/src/macos_tunnel/README.md). Current worker procedures are indexed in operations; the archived NetworkExtension proposal is not installed acceptance.

## Local documents

- [macOS utun Lab Design](macos-utun-lab-design.md)
- [Developer ID NetworkExtension setup](developer-id-networkextension-setup.md)

NetworkExtension guides and dated builds, not acceptance of the current app
(B-06):

- [User guide](user-guide.md): the menu-bar app for invited friends (v39, source only, not yet run installed): install, approvals, invitation import, connect, states, diagnostics
- [Свой сервер с Mac](own-server-guide-ru.md): a friend installs AEGIS on their own VPS from the menu (password or key, fingerprint, firewall, errors), in Russian
- [Install, enable and enroll](install-and-enable.md): owner approvals, host commands, online enrollment and identity import
- Operate: session behaviour, provider log events, certificate renewal
- Troubleshooting: symptom, cause and fix from the installed incidents
- Known limits: pre-tunnel residue, IPv6 egress, the 3 s lease, relay capacity, what is not yet proven installed
- v34 load acceptance: the download windows W1 to W3 and their criteria, declared before any v34 run
- v35 load acceptance and its [A/B plan](v35-ab-plan.json): W1 to W3 and the paired A/B of the v35 stream window against v33's fixed window, declared before any v35 run
- v36 load acceptance and its [plan](v36-ab-plan.json): build 35 under the relay condition R1-R3, the W2 S24b gate on both arms, the paired A/B and the rule for the default window policy, declared before any v36 run
- [v34 h2 merge recipe](../../../tools/macos/h2-window-merge/README.md): merging the vendored h2 receive-window delta with the Linux lane's h2 custody

Parent: [documentation](../../README.md). Source/design documents and procedures
do not establish installed-client, field or release acceptance.

## NetworkExtension implementation

The [Rust host/provider source package](../../../tools/macos/aegis-network-extension/README.md) and historical signed/notarized diagnostics have distinct identities. Local compilation, an old installed build or an earlier missing-factory observation does not describe or accept every current candidate. Use B-06 for the required final signed/notarized app, installed lifecycle and independent acceptance. The R-series paragraphs below are dated receipt history, not a current factory/readiness verdict.

The local R36 source candidate adds captured outer TLS/H2 preparation with a
single deadline; canonical strict NE and client-binary Clippy, plus focused
2/2 + 1/1 + 4/4 Apple-feature checks including localhost TLS/H2, passed. Its
factory and installed traffic gates remain closed in the [detailed source
register](../../../tools/macos/aegis-network-extension/README.md).

The subsequent R37 source candidate passed strict NE Clippy and 4/4 focused
tests for a real local outer H2 → inner TLS → targetless PolicyAck sequence.
The factory, packet lease and installed signed extension remain open.

R38 now binds that observed ACK to a saved intent and the held runtime/Store
around the exchange. Strict NE Clippy and focused 2/2 + 3/3 + 1/1 checks passed
locally. A native saved-manager factory handoff, packet owner and installed
signed extension remain open in the detailed source register.

R39 adds an inert terminal loop that polls the same H2 driver after ACK and
refuses on peer closure; strict Clippy and a real local 1/1 test passed. It
does not yet own captured packets or activate the factory.

R43 retains one observed App Group claim and seals both packet bridges in the
poisoned-state fallback. Earlier R40/R42 attempts were rejected by independent
review; the R43 canonical receipt (private archive (not included))
records strict Clippy and 52/52 library plus 4/4 integration tests. It is an
inert prerequisite: FACTORY, ACK-derived packet grant and installed acceptance
remain open.

The local signing inventory confirms the Developer ID identity, host/provider
profiles and a working notary history profile. These inputs can serve a future
final-source build; no current candidate has been signed, notarized or installed.

R44 packet ownership was rejected in independent review for an unmonitored start and unbound worker inputs. The reviewed R45/R46 inert monitor and held relay-policy prerequisites are in the uncommitted source; canonical evidence (private archive (not included)) records strict Clippy and full NE **52/52 + 4/4** local PASS. Production packet grant, FACTORY, current-source notarization and installed traffic remain open.

R47 adds signed macOS packet settings and an inert, held-policy derivation checked against saved native MTU/DNS. The canonical receipt (private archive (not included)) records strict Clippy and **53/53 + 4/4** local tests. A signed profile using the new field needs a version-gated client rollout because older binaries reject it. Held relay services, packet grant, FACTORY, current-source notarization and installed traffic remain open.

R48's periodic flag gate was rejected because it could not stop an in-flight write before Store release; R49's patch then lost prior README evidence. The reviewed R50 canonical receipt (private archive (not included)) preserves those attempts and records strict Clippy plus **55/55 + 4/4** local tests for closed held-relay mechanics. Every RelayServices operation still refuses before network I/O. A crate-visible raw target opener is not a packet permit. The composite-owner design (private archive (not included)) specifies synchronized stop/join and Store-last release for future active work. No FACTORY, current-source notarization or installed traffic.

R51 adds an explicit bounded monitor abort/join that retains its JoinHandle after timeout. The canonical receipt (private archive (not included)) records independent review, strict Clippy and **58/58 + 4/4** local tests. No production composite owner calls it yet; a future owner must keep Store held until this and all packet/H2/flow tasks have actually joined. FACTORY, current-source notarization and installed traffic remain open.

The isolated R52 review (private archive (not included)) found no P1/P2 for an inert caller-held owner, but owner Drop still aborts without joining. R52 was not adopted and does not establish safe Store release or packet grant.

The later current-source notarization audit (private archive (not included)), SHA-256 `8c84dd551d6a1325bc4eaa4e8eec34a5645e42da420ff19f038a5d78eb751259`, distinguishes historical Apple Accepted diagnostic bytes from this uncommitted source. The registered `FACTORY` is still absent, and a read-only `notarytool history` check could not find the `aegis-notary` profile in the login Keychain (exit 69). No current-source signing, submission or installation was attempted.

The reviewed R53 receipt (private archive (not included)) binds a private OS worker that holds an actual protected Store until its closure exits; isolated tests passed **2/2**; the canonical addendum (private archive (not included)) records **60/60 library + 4/4 integration**, focused **2/2** and strict NE Clippy PASS after a retained sandbox loopback EPERM attempt. It has no provider call site or packet permission. R54 attempted to run this worker on the ordinary `FACTORY`-absent path, but independent review (private archive (not included)) found that a slow Store/Security call could strand stop completion. R54 was rejected; R55 review (private archive (not included)) confirmed the provider again refuses immediately. Canonical source contains R53 only. A worker blocked in I/O can still retain the Store indefinitely; no composite stop/join, FACTORY, current-source notarization or installed traffic is proven.

The corrective notary readback (private archive (not included)) found `aegis-notary` valid through default Keychain lookup (exit 0); the earlier explicit login-keychain path failed exit 69. The arm64 diagnostic build/sign receipt (private archive (not included)) binds uncommitted source snapshot SHA-256 `1021e15225fea57b39fcdc5f04928afa96d6a717619030955c3b72e8cce0d70c` to signed ZIP SHA-256 `d1b43a176c20aaaa7650935cfb6b864df8a798fe9eb4e406be7055e16f96adc3`. Automatic approval review first rejected this private-code upload. After the user's exact-file approval, the notarization addendum (private archive (not included)), SHA-256 `d6458d6ac37fa2a5135200aabd0c9f1ef47dcb5e223a3912e70daeb58337a3ff`, records Apple **Accepted** for submission `133835ae-760a-46e4-a49c-35e30a63ea89`; local app and extracted stapled ZIP both passed staple validation, strict codesign and Gatekeeper `Notarized Developer ID`. The stapled archive SHA-256 is `b0a0158669c853c809b8ad7491ad483cf5d9dc472ef07a22f85aa5c9c4014402`. A later TUN test-source edit means this diagnostic is not the latest source tree, and no final-commit identity or installed PacketTunnel acceptance follows. `FACTORY` remains absent.

The subsequent R60 canonical addendum (private archive (not included)), SHA-256 `3206e0027b75e3dc0e2e8f74960b45588c033816ee4e7f082493935f274c7bef`, records an adopted, private Store-held packet-worker prerequisite with **63/63 Apple-feature library + 4/4 integration**, strict Clippy, formatting and diff checks on exact uncommitted source. R57/R58/R59 failed independent P2 review and remain separate rejected attempts. R60's relay services still deny every network operation; authenticated H2/ACK ownership, packet grant, registered `FACTORY`, installed PacketTunnel and traffic capture remain open. The previously Accepted diagnostic notarization predates both the TUN fixture edit and R60, so it does not cover current source bytes.

The later R62 isolated receipt (private archive (not included)), SHA-256 `f8d760f8a0d38f7083f1db4aec54fb8374a85d9531ebb95f1386597412b72951`, and independent review (private archive (not included)), SHA-256 `4c6e03aa2aa699aa37b180dca27debd94fdf47bf6912181d71d1ab3bd0978d4a`, support a separate private Store observation owner. Canonical NE tests passed **66/66 library + 4/4 integration**; strict canonical NE Clippy (private archive (not included)), SHA-256 `771098c3b16408c0fb1ad8b2a2dbf9a98fa51e04d3b4ba3379e0dc9ac26b067e`, completed with no diagnostics. Controlled tests hold a real protected Store but do not execute the entitlement-bound production App Group `run_claim`. R60 packet ownership and R62 observation ownership are not yet one admitted provider lifecycle; `FACTORY`, installed traffic and current-source notarization remain open.

The isolated R63 observe-only receipt (private archive (not included)), SHA-256 `ddbe112fc96284a2c82fbaf449a721aee83c24c2c9660fcbf0f0b9ebc0e45f3b`, and independent review (private archive (not included)), SHA-256 `618b285e1ce3cc9405ff7b0f7dcdea42351f34aaf9632c0bff95c294e1849568`, document a **rejected** opt-in provider diagnostic. The logger-panic P2 was repaired only in scratch, but a timed-out observation worker can still hold Store after native provider state reports `Stopped`. The final scratch **69/69 library + 4/4 integration** and strict Clippy PASS are not installed acceptance; earlier sandbox `EPERM` and packet-engine flaky failure remain preserved. R63 was not applied, signed or installed; `FACTORY` is unset and B-06 remains **NO-GO**.

The isolated R64 external-boundary contract (private archive (not included)), SHA-256 `7f7ce19288f97d8a0ea68246df8cc6f56e7d780e2615990e53afe5ec9c881857`, is a design for truthful stop after the rejected R63 timeout case. Its Rust model compiled with `-D warnings` and passed **3/3** controlled tests, but has no XPC, physical child reap, helper signing/profile, per-user Store identity or installed PacketTunnel execution. `FACTORY` remains unset; R64 is not canonical and B-06 remains **NO-GO**.
### 16 October R67 signed local XPC diagnostic

The R67 receipt (private archive (not included)), SHA-256 `cfedf8af99a4c55660dc0357822bee7bdfb5e16a3ae866e3804ef5e04aab57ec`, binds signed disposable same-user debug helper/client and actual protected Store child. Local stop reaped the child and released Store custody; a forged second connection could not stop the owner. Helper SIGKILL led to watchdog EOF, child exit and no false provider `Stopped`; both temporary labels and processes were removed. The first runner failed at an invalid `launchctl` path, ordinary-sandbox trust verification failed before escalated strict verification, and initial requirement syntax was corrected. These failures and retries are retained in the receipt. The CLI using the PacketTunnel identifier is not an installed extension or entitlement proof. R67 remains isolated; no canonical `FACTORY`, App Group capture, H2/ACK, installed PacketTunnel or current-final-source notarization followed. B-06 **NO-GO**.
### 16 October R68 staged observation-child source

The reviewed R68 patch (private archive (not included)), SHA-256 `4bea6d517d7749982448e8047fbd6ea41dbe61e91bce404b46edd`, is applied to uncommitted canonical `app_group.rs`, `configuration.rs`, `lib.rs` and new `intent_wire.rs`. Independent review (private archive (not included)), SHA-256 `615e4ef0d371fe0232695c3fd603838531f121398f3dc268699e6e763efd137b`, found no P1/P2 for this non-admitting source slice. The exact `dev.aegis.macos.ObserveChild` claim captures current signed identity and App Group container and refuses a Network Extension entitlement; the bounded five-field canonical public intent is consistency data, never a grant or a source of `SavedProviderIntent`. Isolated checks (private archive (not included)), SHA-256 `cf06f56388d4ab4b534b750960c3e9c308c35d2bffa2e00f084548175677bc2a`, passed typecheck, strict Clippy and focused tests after retained setup corrections. Full workspace Rust/Clippy in pre-R68 local receipt (private archive (not included)) does not cover R68. Canonical NE checks are a separate gate. There is no approved installed ObserveChild identity/profile, authenticated helper-child protocol, Store owner, PacketTunnel activation or `FACTORY`; B-06 **NO-GO**.
The later canonical R68 addendum (private archive (not included)), SHA-256 `1926fceab4305782b424211adeeaa05bd8d09f6804bbe7aa6260315122f0781f`, records exact-source Apple-feature check and strict Clippy PASS. First full NE lib run failed **1/69** on sandbox loopback `EPERM`; the permitted retry passed **69/69, zero ignored**. `cargo fmt --check`, diff check and R10 pin `--check` passed. Earlier whole-workspace Rust/Clippy predates R68. No installed child, active PacketTunnel, Store owner or FACTORY was exercised; B-06 **NO-GO**.
### 16 October R69 child Store observation source

The R69 canonical adoption (private archive (not included)), SHA-256 `b4b7a1556d27979461cf9f2c108c5a230bc7a779c0c119ae614ddbffd506f129`, applied an uncalled child-role capture/observation seam after independent no-P1/P2 review (private archive (not included)), SHA-256 `c9398a4da91254f0b257bf915fcaf40fa3ba6395bd82fe4f4c59b865e6390577`. The child constructor consumes R68's exact signed App Group claim and canonical public intent before the existing Store-last H2/ACK owner; malformed wire and the unsigned current test process refuse before Store creation. Canonical Apple-feature check and strict Clippy passed; all-target tests passed **70/70 library + 4/4 H2**. Blocking contract (private archive (not included)), SHA-256 `91be62ab2b1ded601cf1a12b846321da6b1f0b04851cf9b01e985ed1d92f450c`, keeps packet grant, one-Store composite, relay-I/O cancellation, XPC packet frames and helper physical reap outside R69. No installed signed child, packetFlow, FACTORY or current-source notarization followed; B-06 **NO-GO**.
### 16 October R70 H2 Pending revalidation

The reviewed R70 canonical addendum (private archive (not included)), SHA-256 `b3c30f5315284cbe6d896721c3f06ad9a882b95da0024a2c2b398933985d6d29`, records `prepared_crypto.rs` SHA-256 `1da6926a46d80bff10ce99e22376cabb89f570fd0b7ab008250fbb7426e942b4` after the H2 monitor gained a held Store/ACK recheck following its first actual `Pending` poll. Canonical Apple-feature check, strict Clippy and **70/70 library + 4/4 H2 integration** passed. Scratch red/green logs were not retained, so they are not cited as executed canonical proof. Readiness can still race a later H2 terminal event and grants no packet lease. No signed child positive path, one Store/packet composite, installed NE, FACTORY or final-source notarization exists. B-06 **NO-GO**.
### 16 October R71/R73 uncalled packet source

The R71 adoption (private archive (not included)), SHA-256 `06108959f43ccb813b82d1ffe24ee793cc3263a0306ad60acd4f8b4d6d8d5024`, added a bounded frame codec but no authenticated XPC transport; Apple-feature check, strict Clippy and **76/76 library + 4/4 H2** passed. R73 adoption (private archive (not included)), SHA-256 `5439c401f18f19a8d6a1f0b611e3dfa7773589dd675a3202f29bea91c43a7e6e`, fixed R72's queue-before-validation failure: invalid input seals admission and a valid frame can retry without consuming sequence. Canonical check, strict Clippy and **82/82 library + 4/4 H2** passed. R73 currently uses XPC connection EUID without a code-sign peer admission or audit-token signature check; no product caller, one Store/H2/ACK/packet owner, installed PacketTunnel traffic, FACTORY or final-source notarization exists. B-06 **NO-GO**.
### 16 October R74 provider caller dependency remains blocked

The read-only R74 contract (private archive (not included)), SHA-256 `13b7002a13f4c97a5cc6307d1a59a1f5ae2b3309ca9d821450ac27af1bc8def8`, traces `startTunnel` to the empty private `FACTORY`, so current provider startup refuses before any R73 packet ingress or XPC peer. There is no packaged product helper/child, approved separate signed role/profile, source-bound ReadyEvidence, one Store/H2/ACK/packet owner or helper physical-reap stop completion. R67 is a disposable signed debug fixture, not a product caller. R74 changed no source and ran **zero new tests**; no installed NE or FACTORY acceptance follows. B-06 **NO-GO**.
### 16 October R75 dormant XPC custody diagnostic

The `darwin-contract` CI job now schedules its `make check`; local YAML parse, R10 pin check and diff check passed. Exact-final-commit hosted result remains pending.

The R75 canonical receipt (private archive (not included)), SHA-256 `444162bbae43382664309c327e8a038b4232d3f981f708be57d72d39112278b8`, records a tracked diagnostic target, not a product helper. `diagnostic_gate.c` SHA-256 `b0f20beaa7341fa419e9a8cc59e62dff98ddb566d3b4cae57f39e4de26e2ec93` and `diagnostic_reap_owner.c` SHA-256 `4046c1caa3cc8e11f13c8efdf142a7a65288bbd5fee2a87a0ed525f5b41a604f` compile against the macOS SDK; independent review (private archive (not included)), SHA-256 `8703bc764f8470942cba361966dc374abcc99d53cb9cc8fadc36896cec49873b`, found no P1/P2 in that uncalled scope. Canonical `make check` passed **3/3** using mocked peer EUID and an inert child. No product `FACTORY`, signed helper/App Group role, Store/H2/ACK, packetFlow, installed NE or final-source notarization was exercised. B-06 **NO-GO**.

### 16 October R76 unsigned ObserveHelper/ObserveChild staging

The R76 canonical receipt (private archive (not included)), SHA-256 `3cfdeb1bacac20d7d01ee3323eed1bf75a5eacb2198e638c84239bdd4b920a57`, records exact source hashes and an independent review (private archive (not included)), SHA-256 `ac589c2b2b48ee9d42aeef212d665b828373fcd94b3613df6b5f103e6ee24640`, with no P1/P2 for unsigned dormant layout only. A first subdirectory patch attempt made no change; corrected repository-root apply added the helper/child targets and four-binary unsigned assembler. Canonical mock Mach-O layout checks passed **3/3** (raw log (private archive (not included)), SHA-256 `24923b20145f18bd4d3a15d236fa017f2c3d02e85b9a143cca7e549403a05711`), with Python compile and shell syntax passing locally. `darwin-contract` CI now invokes the mock check after R75 `make check`; exact-final-commit hosted CI is pending. The author's isolated child check/strict Clippy/C build is separate from canonical verification. The staged helper exits 2 without a service, and the child exits 2 after role preflight; review entitlement plists and expected profile paths do not prove Apple grants. No signed installed helper/child, XPC protocol, Store/H2/ACK, packetFlow, product `FACTORY` or final-source notarization follows. B-06 **NO-GO**.
