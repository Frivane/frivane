# Installed switching: qualification-only product attestation hooks

CHG-2026-11-16-TLS-ATTESTATION-HOOKS. Base `d6df9a71`.
This is the product-side follow-up to the
[guest producer design](../operations/aegis-trusted-guest-producer-design.md) and
[QA protocol/ingress](../operations/aegis-trusted-guest-producer.md).
**Design + one minimal Rust point, not a complete producer or native acceptance.**
No root/SSH/Cargo/download/push or installed experiment performed here.

## 1. Release boundary and user-visible contract

- New client feature: `qualification-attestation-hooks = []`, **not default**.
  Actual implementation and the call site additionally require Linux.
  Normal release recipes remain unchanged; no Python is added to any package,
  service or Rust subprocess path. No new dependency or Cargo.lock edit.
- A qualification artifact must be separately named/pinned and must not be
  promoted as a release artifact. `--all-features` is not an ordinary release
  recipe: it deliberately includes this lab-only feature. CI/release review must
  check actual selected features, not infer absence from a stripped symbol list.
- Without the feature: no hook module/call, no hook environment lookup, channel,
  key handling or extra public-state read. Existing CLI output/config/state/
  authority checks and wire behavior are unchanged at source level; native
  default-build regression still belongs to the build runner.
- With the feature but no opt-in descriptor: dormant. With an explicit valid lab
  capability: bounded public observations only on a private **local inherited**
  IPC channel. No TCP/UDP/DNS/HTTP telemetry, connect/listen, new service, path-
  based endpoint discovery, file log, invitation/key export or UI notification.
- Hooks must not change ClientHello/QUIC/H2/payload bytes, routing, authentication,
  renewal due rules or old-session semantics. Instrumentation necessarily adds
  CPU/syscall/observation latency when enabled; identical packet timing is **not**
  claimed. No ACK wait/backpressure from a collector while holding the store lock.
- Instrumentation loss fails **evidence**, not an already committed renewal.
  Never return a new renewal error after a successful durable commit: retries
  would otherwise lie about product state. Collector timeout/gaps/missing phase/
  missing final fault/completeness seal mean refusal, not zero-leak success.

The user of an ordinary build sees nothing new. The lab operator sees private
artifacts/errors in the qualification runner, not additional product stdout or
public logs. Only disposable lab identities are permitted for this experiment.

## 2. Trust, origin and signatures

Trusted lab: admitted image/kernel/storage semantics, controlled launcher,
protected product owner, confined qualification broker, external host recorder
and owned targets. Malicious guest root/kernel can forge guest observations;
TCG/vTPM and host co-signing cannot repair that. No hardware attestation claim.

**Product hooks do not use device.key, CA keys or host signing keys.** Product
raw events are kernel-origin-authenticated messages, not self-signed product
claims. The Rust qualification broker checks pre-enrolled owner PID/starttime/
pidfd/ELF/UID/GID/boot plus **per-message SCM_CREDENTIALS**, validates typed facts
and original public authorizations, then signs a dedicated lab evidence envelope.
Host verifier independently binds the full trace/targets/source/supply chain and
co-signs with a key that never enters the VM. Target services sign their own
delivery receipts; they never share the product/broker/host key purpose.

Current `EnrollmentReceipt` has **no standalone issuer-signature field**. Its
certificate and ProfileTransition have issuer signatures; receipt metadata such
as issued_generation/snapshot/state comes from the authenticated protocol, not
from an invented signed-JSON receipt. The future fresh-acceptance point must
bind the actual authenticated issuance exchange to the validated Store request,
or use a separately signed issuer adapter. Hashing receipt JSON is not that proof.

Do not relabel a broker's signature as an issuer signature or a product-owned
signing key. The existing QA v1 expects signed source envelopes and a fixed
27-event/role lifetime model. This new raw **v0** hook is intentionally not an
accepted v1 event. A versioned broker/consumer adapter is still required:
distinct `origin_process` and `attesting_process`, raw event hash, kernel custody,
admission/clock interval, nonce/challenge/sequence and key-purpose binding.
Current validators must continue to refuse an unadapted raw v0 packet.

Sealed memfd means immutable bytes, **not authenticated origin**. Environment
variables and a declared plan hash do not grant product authority. Only the
controlled qualification bootstrap may supply/enroll the capabilities; ordinary
user-supplied self-pinned plans/keys are not accepted by a trusted host verifier.

## 3. Point inventory

| Point / exact moment | Required public facts | Channel / signer | User-visible effect |
|---|---|---|---|
| Fresh authenticated Renew acceptance: after `validate_response(..., false)` and predecessor/due/same-key/CA/profile checks, before RESPONSE save | Original public receipt/transition hashes, authenticated issuance-exchange binding, operation/request pseudonym, due/admission time, predecessor/successor certificate+SPKI/CA/bundle/ID, fresh-vs-recovery tag | Protected owner → private local IPC; broker verifies certificate/transition signatures and exchange custody, then signs lab observation | None; no issuer action caused by observation |
| **Durable profile completion: first step below**; after COMPLETED save and REQUEST/CA-intent/RESPONSE cleanup sync, same Store lock still held | Receipt/transition struct digests, actual pin/CA/certificate and sanitized record-projection hashes, issuer generation, actual optional browser binding; explicitly completion-or-recovery scope | Owner inherited SEQPACKET → broker; raw product packet unsigned, broker signing remains future work | None; sink failure must not undo completion |
| Coherent public exporter / baseline and successor | Exact allowlisted public members/digests, original statement/receipt bytes with correct authentication scope, public certificate/SPKI/CA, public binding, completed projection, same lock epoch/generation and process image | Protected owner exports bounded public bytes under same lock, never tar of identity dir; broker signs verified projection | None; no new key/CSR/pending-request reads |
| Immutable session admission | Admitted exact catalog ID/binding, route/program digest, public-state generation, unique session/epoch; no `applied=true` yet | `BrowserProfileSession` owner; local hook + broker | None; must not create a session or dial |
| **Actual runtime use** | Same admitted session and actual TLS/QUIC/carrier backend used, WorkGate/lease/interface decision, connection/packet epoch, owner PID/starttime/image, kernel socket FD/inode/tuple, public TLS random/QUIC CID if needed | At real backend/connection first successful external IO, not config render or admission alone; broker corroborates with kernel/TUN/target evidence | None; never changes selected backend or wire bytes |
| Old-session drain / close | Old immutable epoch, exact connection identity and actual close/drain outcome; no relabel of existing157 flows as158 | Runtime lifecycle owner + broker; external capture corroboration | None; collector never commands close to obtain PASS |
| Bootstrap / lifetime / clocks | Exact VM launch/image/overlay/boot/ELF/source/observer build and role keys, fd ownership/peer identity, plan/nonce/challenges, external replay head; bounded host↔guest monotonic/realtime sampling intervals | Mostly launcher + separate Rust broker; host signs launch/checkpoints, guest signs calibrated responses | Qualification-only setup before product work, no new public listener |
| Target delivery | Fresh per-phase TCP4/UDP4/TCP6/UDP6/DNS challenge, authenticated inner device SPKI/session binding, request/response hashes, actual endpoint | External owned target signs; broker binds runtime/TUN flow | No product hook signing or new product telemetry required |
| Recorder / final seal | Full pre-guard TAP trace, no filter/pause/restart/trimming, snaplen/wirelen/counters/drop/clock/process continuity, final source/target/event heads and drain | Host recorder/verifier outside VM signs/seals; external pin immediately retained | No product code required |

Never export raw device ID, invitation, private CSR material, device/issuer key,
pending request or full environment. Original public receipt/certificate/signed
statement bytes remain immutable in the restricted vault; do not redact signed
bytes and then claim their original signature verified, or assign a signature
to unsigned metadata. Per-attempt pseudonyms belong to the public projection.

## 4. First point: selected boundary and implementation

Selected because **durable order is invisible to a TAP trace** and the critical
boundary already exists. Adding an admission-only callback would be cheaper but
would still not prove either actual use or durable completion.

`device_identity_online.rs::finish_response` already:

1. runs `validate_response(..., true)` on a retained/authenticated response;
2. applies certificate/record/CA/profile changes through the existing Store;
3. checks successor certificate facts;
4. saves `online-completed.json` via the existing synced store writer;
5. removes REQUEST, CA intent if present and RESPONSE with directory sync;
6. returns completion while the calling Store still owns its protected lock.

The new feature-gated call is **between5 and6**. It cannot run on an earlier
`?` failure. The idempotent already-COMPLETED fast path in `accept_response`
does not create a new durable observation. A cut retaining RESPONSE can run
`finish_response` during recovery and legitimately create a **recovery**
completion observation. Existing expiry/recovery rules are not changed.

Modules, each≤800 lines/functions≤80:

- `device_identity_attestation.rs`: private typed readback/frame and emitter;
- `device_identity_attestation_transport.rs`: sealed-context/local-channel checks;
- separate test-support/integration/transport test files. Existing large owner
  files receive only module registration and a two-line guarded call, not a
  refactor or a new private-store implementation.

### Capability and raw frame

Only Linux qualification code looks at `AEGIS_QUAL_COMPLETION_CONFIG_FD`. It is
an inherited descriptor number≥3, **not a path**. The referenced context must be
an owner-controlled regular anonymous file≤4096B with all WRITE/GROW/SHRINK/SEAL
seals, nlink0, non-group/world-writable permissions. Ordinary identity/key files,
pipes and mutable/unsealed memory are rejected **before parsing their bytes**.

Context schema `aegis_qualification_completion_config_v0` has exactly:
schema/channel_fd/peer_pid/peer_uid/peer_gid/plan_sha256/attempt_nonce/challenge/
predecessor_profile_sha256/successor_profile_sha256/not_before_unix_secs/
not_after_unix_secs. Digests are nonzero lowercase64hex; validity is half-open
and≤1h. Unknown/duplicate fields and wrong JSON types refuse. It carries no key.

The channel must already be connected AF_UNIX/SEQPACKET, with the expected
kernel peer PID/UID/GID and a live receiver pidfd. The product duplicates supplied
FDs CLOEXEC; it does not create a socket, connect, bind or open a named file.
One bounded≤2048B `MSG_DONTWAIT|MSG_NOSIGNAL` send; no retry or consumer ACK wait.
Invalid context, lost peer, snapshot/send failure or emitter contention poisons
the process-local evidence emitter and produces no successful fallback record.
Context is resolved once per process. Use a fresh qualification invocation and
fresh phase challenge for another transition; do not mutate env to re-arm it.

Raw schema `aegis_qualification_profile_completion_v0` contains:

- exact scope `post_completed_cleanup_under_store_lock_not_fresh_authorization`;
- configured plan/nonce/challenge, process-local sequence and actual PID/time;
- predecessor/successor profile digests and actual public pin;
- actual CA SHA, exact installed certificate-PEM SHA and validated receipt's
  certificate fingerprint (different representations, intentionally separate);
- sanitized public record-projection digest, receipt/transition **Rust serde
  struct serialization** digests, issuer generation and actual optional browser ID.

These are not hashes of original network JSON, not a durable local generation,
not an SPKI proof, not proof that a backend ran and not a new fresh authorization.
No `applied`, `qualified` or `installed_switching_no_leak_proven` assertion exists.
An absent browser binding stays absent; it is not inferred from a default157 ID.

The hook revalidates the held Store generation, absence of cleanup journals and
allowlisted pin/record/CA/certificate readback under that same lock. It adds no
device-key read or call to the key-reading `facts` helper. This is a small
coherent projection, **not** the complete exporter of four bundle members and
original public issuance material planned above.

The raw packet is not a final completeness seal. A sticky local fault flag is
not yet exposed through a trusted final broker protocol. Until bootstrap,
receiver enrollment, raw-event adapter and completeness/fault sealing exist,
even a valid packet cannot close STOP2. Crash before/after send remains an
explicit missing-evidence outcome; guest fsync is not proof of host power-loss
durability without admitted QEMU/storage flush semantics and crash tests.

## 5. Minimum evidence for “no leak during installed profile switching”

Two different claims must not be confused:

**Observed boundary safety only:** trusted single-WAN VM topology; whole
continuous pre-firewall/pre-NAT TAP capture; strict exact relay allowlist;
IPv4/IPv6/TCP/UDP/DNS coverage; no capture gaps/unknown frames/drops/truncation;
positive independent inner probes and terminal capture/drain checks. This can
support *no observed outside-tunnel packet in that interval* externally, without
every product hook. A firewall drop is not proof of no attempted leak: packet
must already have been seen on TAP. A quiet capture is not positive evidence.

**Actual signed installed157→158→157 switching with no leak:** additionally needs
admitted installed artifact/source/catalog custody, fresh authenticated renewal
vs recovery distinction, durable/coherent public binding, actual immutable
runtime-use/flow/old-epoch evidence, authenticated source/key/clock/replay binding
and per-phase target positives. No fingerprint alone proves a software profile
ID: different catalog IDs may have equal/overlapping wire behavior. This is the
minimum internal semantic set; durable completion alone is insufficient.

External replacements:

- TAP recorder and target receipts should be **outside** product/VM where
  possible; no Rust hook inside the product is needed to count outer leaks or
  attest an owned server's actual response.
- Peer credentials/pidfd/executable custody are primarily kernel/launcher/broker
  checks. Product only needs the narrow qualification channel/use association.
- Clock mapping, VM lifecycle, external replay store and host co-signing belong
  outside the product. A product-local realtime stamp is not clock calibration.
- TAP cannot prove same-store-lock/fsync order, due Renew authorization,
  selected internal immutable ID or actual code-path use. Coherent disk snapshots
  can corroborate final state but not reconstruct a live commit sequence. VMI/
  stronger external instrumentation could replace hooks only under a separately
  reviewed design; ordinary host pcap is not VMI.

The current single157 catalog still blocks a successful158 installed switch.
No new ID/fixture/qualification is added here. B-07, H3/D6, installed switching
and no-leak remain OPEN; bootstrap/install traffic is outside a three-phase
measurement interval unless separately captured and qualified.

## 6. Bootstrap and short-lived CLI owners: mandatory next design constraint

The current QA ingress fixed-role/PID batch model is **not** sufficient for two
short-lived `device renew` processes. Do not keep a fake persistent “commit PID”,
replace kernel source identity with a JSON field or relax pidfd checks to fit it.
The versioned adapter must pre-enroll each stage's actual source PID/starttime/
image/key delegation before work, bind SCM_CREDENTIALS at send, retain verified
image/pidfd/lifecycle checkpoints, and seal that stage even if the CLI then exits.
If the live image/enrollment window was missed, refuse the queued packet.

For inherited sockets, SO_PEERCRED may describe a pre-fork creator, whereas
SCM_CREDENTIALS identifies the actual sender. Either connect in the final owner
PID before product exec/bootstrap or use a specifically reviewed launcher-
delegated channel protocol; do not conflate the two identities. The first hook
checks its **receiver**; a future receiver must independently check the sender.

Receiver must be ready and SO_PASSCRED configured before the source sends.
Bootstrap may perform a bounded qualification-only readiness handshake **before**
product network/storage work, never block the post-durable lock on an ACK.
Same-image exec retaining FDs, injected libraries or arbitrary Python script
identity are not attested by an executable-file hash alone; admitted argv/env/
runtime closure and lifecycle policy remain mandatory.

## 7. Tests, RED/GREEN and runner commands

RED source `44a154a1`: real feature-gated product call site plus refusing/no-op
emitter and three real Store integration tests. Two positive observation tests
are expected to fail; invalid-response negative remains a control. **Rust tests
were not executed here** (Cargo prohibited), so this is an expected, not measured,
native RED result. Local source contract suite actually recorded4PASS/1FAIL at
the stub's missing dispatch. GREEN implements dispatch/emission, adds a protected
browser-binding test and four Linux transport/context tests; local source
contracts5/5 PASS after wiring.

Rust tests cover: post-COMPLETED/cleanup while lock remains held, private-data
projection, no duplicate event on completed fast path, rejected response with
unchanged state, expired-response recovery not becoming fresh authorization,
local bounded/nonblocking IPC, closed observer/no SIGPIPE, wrong peer/type,
ordinary/unsealed fd rejection, context expiry and unknown fields.

Build runner: exact Git archive per SHA, existing heavy-build/one-VM/D6 release
gate, MemoryMax6G/swap0, `-j2`, **fresh on-disk target per tree**; never share RED/
GREEN targets. No host install/root is needed for these Unix unit tests. Run on
Linux with pidfd/memfd support. On macOS these hook tests are cfg-skipped, not PASS.

```sh
cargo +1.97.1 test --offline --locked -j2 -p aegis-client --bin aegis-client --features qualification-attestation-hooks qualification_attestation_ -- --test-threads=1
cargo +1.97.1 test --offline --locked -j2 -p aegis-client --bin aegis-client --features qualification-attestation-hooks,chrome-like-tls,chrome-like-quic qualification_attestation_ -- --test-threads=1
cargo +1.97.1 test --offline --locked -j2 -p aegis-client --bin aegis-client --features qualification-attestation-hooks device_identity::store::online::tests -- --test-threads=1
cargo +1.97.1 test --offline --locked -j2 -p aegis-client --bin aegis-client device_identity::store::online::tests -- --test-threads=1
cargo +1.97.1 clippy --offline --locked -j2 -p aegis-client --all-targets --features qualification-attestation-hooks,chrome-like-tls,chrome-like-quic -- -D warnings
cargo +1.97.1 clippy --offline --locked -j2 -p aegis-client --all-targets -- -D warnings
cargo +1.97.1 fmt --all -- --check
```

The first command on RED44a154a1 should run3 hook integration tests; on GREEN8
hook integration+transport tests. Capture exact assertions/rc; compile/link
failure is not an assertion RED. Do not claim8/8 before the runner returns it.
Default owner tests and compiled module/feature selection must establish that
ordinary builds do not contain/use the hook; a symbol-string grep alone cannot.

Local allowed checks: Python source contracts and actual `rustfmt --check`
over all seven touched Rust files (edition2021, skip_children to avoid unrelated
files), plus R10 check→write→check. Cargo and rustc were not invoked; Rust-native
test execution remains pending.

## 8. Remaining estimate (engineering days, not execution authorization)

| Remaining work | Estimate |
|---|---:|
| Fresh-authorization point + complete coherent public exporter/allowlist | 1.5–2.5 |
| RESPONSE/pin/binding/COMPLETED/directory-sync crash cuts and recovery evidence | 1.5–2.5 |
| Actual runtime use/flow/old-epoch lifecycle hooks across TLS/QUIC/carriers | 3–5 |
| Controlled bootstrap, stage-scoped peer/key enrollment, clock broker, final fault/completeness seal | 2–3 |
| Owned target + host recorder signed adapters (mostly external, not product) | 1–2 |
| Versioned raw-v0→broker→QA witness/host consumer integration, replay/privacy negatives | 1–2 |
| Native installed TCG experience and independent review, after prerequisites | 2–3 |

**Total remaining: roughly12–20 engineering days**, uncertainty about±50%.
Some external adapter work can overlap runtime work; no parallel agent work is
assumed. Waiting for D6/runner windows, qualified158/catalog work, artifact rebuilds
and remediation of unexpected native failures are additional. The source-only
first point is not a promise that this total or STOP2 is already complete.
