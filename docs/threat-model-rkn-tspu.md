# Threat model — RKN / TSPU (centralized inline DPI)

**Current compatibility summary, reconciled 2026-10-11.** The canonical current
security and privacy model is [AEGIS Threat Model](security/22-threat-model.md).
This path remains for existing links and the documentation status contract. Its
RKN (Roskomnadzor) / TSPU (Russia's DPI system) matrix is subordinate to that model and the current
92-finding disposition register.
Dated observations below do not establish current installed or field acceptance.

## What AEGIS is

AEGIS is Linux-first, operator-owned censorship-resilient transport: a client
tunnels to an operator's relay, optionally through Cloudflare. It is **not a universal bypass**, **not browser-identical**, and **not an anonymity network**.
A restricted-network smoke PASS at one place and time does not prove nationwide
or lasting availability. The adversary considered here can block endpoints,
inspect client handshakes and flow metadata, and actively probe reachable relays.

Statuses used here: `SCOPED_PASS` means only the named observation passed;
`LAB_PROVEN` means a controlled fixture; `PARTIAL` means an implemented mitigation
with remaining gaps; `NOT_PROVEN` means evidence is absent or insufficient;
`NOT_CLAIMED` means the property is outside the current product claim.

## Adversary × source/evidence scope × gap

| # | Adversary capability | AEGIS response and evidence scope | Status | Remaining boundary |
|---|---|---|---|---|
| 1 | **IP/range block** of origin | An operator hostname proxied through Cloudflare can keep the origin address out of the primary client endpoint | SCOPED_PASS for the configured proxied path only | Direct-origin paths expose their endpoint; the operator domain or CDN ranges can still be blocked. This does not establish origin secrecy against discovery or historical disclosure |
| 2 | **SNI/domain filtering** | Fronted SNI is the operator's own domain behind Cloudflare, not a shared unrelated hostname. Opt-in pinned outer ECH has a fail-closed source contract | PARTIAL | The clear SNI can be blocked by domain without blocking half the CDN. ECH needs compatible pinned configuration and the actual effective backend; deployment, discovery and target-network behavior remain unaccepted (B-07, B-08) |
| 3 | **Passive DPI by protocol signature** | TLS carries HTTP-like legacy transports; enrolled channels use their configured outer backend and device-authenticated inner TLS. Cloudflare's documented gRPC contour does not accept `https_ws` fallback (B-07, B-08) | PARTIAL | Encryption does not hide the client handshake, endpoint, sizes or timing. Inner TLS protects content from a terminating CDN, not from the relay or classifiers |
| 4 | **Active probing** | The shared web decoy uses one stable identity per process, including HEAD handling; repeated connections do not rotate the `Server` header | PARTIAL | The 2026-08-11 artifact records **0.375 against a 0.8 target, FAIL**, with five distinguishing probes out of eight. Its later notes describe control/metric instability and individual fixes; they do not turn that recorded gate into a PASS. Branded primary paths remain finding #8 |
| 5 | **TLS fingerprinting (JA3/JA4)** | Legacy feature-enabled AWS-LC/BoringSSL-family paths have dated JA4 observations; enrolled Chrome157 has canonical source-fixture comparisons (B-07) | SCOPED_PASS for the named old captures; full-session parity NOT_PROVEN | Profile/build and effective backend must be checked; enrollment does not always select rustls. Source-fixture matches do not establish current installed/wire parity, complete H2/H3/D6 behavior, timing or browser indistinguishability |
| 6 | **Statistical / ML traffic analysis** | Compatibility transports apply application-write chunking and jitter; legacy TLS probabilistic splitting divides application writes. Separate opt-in authenticated traffic-privacy owners are implemented in source | PARTIAL | Write splitting inserts no padding bytes and guarantees no separate TLS records. Research owners shape inner application records under their documented assumptions; local composition checks do not prove classifier resistance, fixed physical packets, whole-flow DP or target-network acceptance |
| 7 | **Bootstrap / rendezvous block** | Configured mirror fallback has a `file://` primary-down/all-down fixture. Public signed RC18 delivery was also anonymously verified from a versioned non-Cloudflare Yandex mirror for both architectures and all nine public files; a September 11 read-only inventory records 292 mirror objects | LAB_PROVEN for fallback fixture; SCOPED_PASS for dated public RC18 mirror readback | Public client distribution is separate from private enrollment/bundle delivery. Dated mirror inventory/readback is not a current reachability measurement or a guarantee against correlated provider/domain blocks |
| 8 | **Endpoint reuse / small anonymity set** | Operator-owned relays and shared deployment profiles | NOT_CLAIMED | The endpoint/traffic population is deployment-dependent. No anonymity set or unlinkability from an operator, CDN or relay is guaranteed |
| 9 | **Device seizure / forensic traces** | `--no-runtime-events` disables the event sink; runtime forensic policy and `--cfg forensic_safe` also restrict diagnostics/state behavior. The compiled profile does not initialize the event JSONL sink | PARTIAL | The logging constructor remains compiled. Private warnings/errors can reach stderr/journal; old logs, keys, caches, backups, system metadata and application logs remain. This is not a no-trace or complete disk-privacy guarantee (#91, T13/T15) |
| 10 | **Android mass-user channel** | Historical experiment | NOT_CLAIMED | No accepted production Android client is claimed |

## External TCP stall after about 16 KiB

A stall of TLS-over-TCP to foreign hosting providers was observed on a mobile
network after roughly 16 KiB had been transferred. The cause and the exact
scope are not established. An adversary controlling the path can apply such a
limit regardless of the sizes of the ClientHello, TLS records, and H2 frames.
Chopping inside one TCP connection does not reset the accumulated volume. QUIC
first, and moving the following sessions on the `SessionFreeze` signal, keep
the value but do not restore a stream that has already been cut.

A web-response/H2 short-connection mode, off by default, was added. Since it is
unknown whether the observer sums the directions, by default the shared budget
of 12 KiB applies to the sum of reads and writes of one TCP connection. The
counter under TLS counts the unique bytes of the TCP stream: ClientHello,
certificates, TLS ciphertext, headers, control frames, and H2 payload. IP/TCP
headers, pure ACKs and network retransmissions are not included. With losses,
the volume on the wire can exceed the budget; matching the observer's unknown
counter and protection on a real radio channel are not proven. The separate
mode `accounting = "per_direction"` is kept only as an explicit compatible
setting; its sum can reach two budgets. The mode and the budget are agreed in
OPEN.

With the shared budget of 12 KiB, a payload frame is limited to 2 KiB: after a
reserve of 8 KiB, the remainder is divided between the request and the
response. Before committing a frame, the server checks the remaining write
space and reserves the full maximum response, including the protocol header,
H2 HEADERS/DATA, TLS records and a service reserve. Later reads do not spend
this reserve. If there is little room, the sequence, the download queue and the
upload seen by the application do not change. Only an explicit refusal without
a commit allows one retry of the same frame on a new connection. If the refusal
itself did not fit or the connection broke, the result stays ambiguous and
there is no automatic retry. A permanently large TLS flight ends the stream
with an error.

One inner stream continues through new outer connections without a new target
open. A server with the mode enabled refuses an OPEN without negotiation before
creating a session and handing a stream to the application. Early refusal was
chosen: the limit of one POST per connection requires a negotiated client, and
silently accepting an old client would create an unusable session. Old clients
need a separate entry with rotation off.

Tests were prepared for a common cut after N bytes, a large server TLS flight,
a retry without double delivery, and an early refusal of an old client. Their
execution, measurement of the cost, a check of the Chrome profile on the wire,
and a test in the target network are still required. A large handshake, a
smaller actual threshold, a change of the outer IP, or a path failure can end
the stream. This is a source implementation, not a confirmed field protection.
Configuration and limits.

## Admission freshness and deployment risk

Legacy v3 admission authenticates a random client nonce. The relay now also
remembers that nonce before opening a target: one process-wide window of 8
credentials and 1024 nonces, retained for 15 minutes, on raw TLS, WebSocket,
gRPC stream, gRPC datagram and MASQUE TCP/UDP. A repeat inside those bounds is
refused and the target is not opened. The same frame is accepted again after
process restart, after 15 minutes, or after eviction of the oldest nonce or
credential. That is not a server challenge or an expiry on the frame, and it
does not close finding F09. The opt-in `legacy-challenge-v1` raw-legacy v4
challenge/proof implementation stays default-off and requires matching builds
with a `legacy_tls`-only TCP profile; it is not a claim about every carrier.
Enrolled inner TLS has a separate authenticated boundary. See canonical T17;
legacy confidentiality T12 does not resolve admission freshness.

A relay pool can share provider, DNS, discovery, authority or ingress failures.
Current fleet/default-deny acceptance and independent sustained target-network
measurements remain required; local tests and dated captures do not establish
resilience against state/commercial DPI or strict IP allowlists.

## Evidence and current acceptance

- Canonical TCP JA4 observation (`evidence-archive/live/2026-08-10/chrome-canonical-ja4-parity/result.json`)
  supersedes the older custom cipher/extension hash dialect, which omitted
  signature algorithms. QUIC observation (`evidence-archive/live/2026-08-11/quic-masque-ja4-parity`)
  has the same legacy feature scope. Neither measures enrolled Rustls parity.
- Stable decoy identity (`evidence-archive/live/2026-08-10/red-team-decoy-rotation`)
  and active-probe evidence (`evidence-archive/live/2026-08-11/active-probe-resistance/result.json`)
  retain their original failures and qualification notes.
- Public client delivery records the
  dated mirror boundary. [Traffic privacy](operations/traffic-privacy.md) and
  [the composition matrix](research/implementation-and-composition.md) define
  the optional research mechanisms and their assumptions.
- Private diagnostics defines sink and
  state policy. It does not promise removal of every logging mechanism.

Documentation reconciliation does not close the 92 security findings, the eleven
research acceptance gates, installed lifecycle, exact-commit CI, independent
review, or beta exit. Use the canonical model and current disposition register
for decisions; retain dated proof as evidence of its stated scope.
