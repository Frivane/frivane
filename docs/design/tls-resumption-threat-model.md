# TLS session resumption: Chrome157 source facts and AEGIS design choices

16.11.2026. **Design only; no cache, PSK, 0-RTT or production behavior changes.**
Frozen C1: `143cba2a95999b83415c5c3d4614824e193f9185`.
The157.78 capture used fresh profiles; resumption was **not measured** (§9.7).
Chromium C++ was read privately, not copied, translated or executed.

## Source facts / reproducible provenance

Chromium157.0.8103.38 commit `a733b5afbb3ba618844ff8876b89ad1a774b2f18`;
.78 commit `4b3d0dabb8250b6f152d2d85d79e7706e309d087`. The accepted157-patch
receipt covers unchanged network source logic. Actual bytes were rehashed:

| Path | SHA256 / scope |
|---|---|
| `net/socket/ssl_client_socket_impl.cc` | `f7f8ffdec89759c1acd21a14262ac4264c43fe4ee192fae12a35c6751eb90c62`; Git blob `f586acfe0f086bda8db1244fb5c054d8d90b732e`, matches chain-verified157 manifest and .78 net archive |
| `net/ssl/ssl_client_session_cache.cc` | `13b8ae7cde7103b54d5c8dfe5e36bd664b887dd46cf42f2b7f295ddc907b7b92`; read from the existing .78 full-net archive, not a separately re-fetched blob |
| `net/ssl/ssl_client_session_cache.h` | `4cb42b3abd791572fb755e1729c0d5762ba87962446c698bd7c24efe8d3b533f`; same archive scope |

Archive SHA256 `c4ee3e93d9c27f016ed08b899047966b698a86b40779a8695ab6d2d9b925a15b`.
Private source receipt/chain/archives remain with the coordinator. Hashes identify
what was read, not live Chrome behavior, a vendor signature or Finch measurement.

## What Chrome does (TCP TLS, not an automatic QUIC/H3 claim)

- `ssl_client_socket_impl.cc:199–208`: external client session cache, new-session
  callback, certificate re-verification on resumed handshakes. Internal SSL cache
  is disabled, **not resumption itself**. Context timeout configured3600s, not a
  promise every server ticket lives or gets reused for one hour.
- `:718–736`: lookup for the destination cache key, optional IP-associated lookup
  for the RSA-key-exchange case; an available session is supplied to TLS before
  handshake. Missing/expired/cleared/ineligible state means a fresh handshake.
- `:1606–1643`: new sessions enter the external cache only when enabled; generation
  prevents stale inserts. Key: host/port, optional destination IP, privacy mode,
  proxy chain/index, session usage and NetworkAnonymizationKey **when partitioning
  is enabled**. Do not universalize one field-trial/context result.
- Cache header `:39–42,78–106,141`: bounded in-memory LRU (default1024 entries),
  expiry sweep cadence256 lookups; source implementation rejects expired/time-
  inconsistent sessions, handles memory pressure/flush, and consumes single-use
  sessions (`.cc:166–198,218–263`). This read does not prove persistence policy
  for every browser subsystem/profile, nor authorize an on-disk AEGIS cache.
- Early-data enabling is a separate per-connection setting (`impl:764`) and
  has rejection/cache-clearing paths (`:1662–1667`). Resumption **does not mean**
  unconditional0-RTT, repeated ticket reuse or successful application delivery.

## Observable difference and limits of the claim

TLS1.3 resumption can add visible PSK identities/binders to ClientHello and
change its lengths/order, server flight sizes, round trips and latency. Reused
ticket identity can link connections; single-use handling reduces direct repeat
identity, not server tracking. 0-RTT adds its own observable/anti-replay surface.
TLS1.2 abbreviated handshake/session-ID/ticket behavior is a separate context.

AEGIS Chrome outer allocates a fresh SSL_CTX/session per connection, never calls
set-session, has no shared ticket consumer/cache and disables early-data/keylog;
see `aegis-core/src/chrome_outer_tls.rs:27–28`, `Session::new` and
`aegis-client/src/chrome_enrolled_quic.rs`. A shared `ChromeOuterConnector` Config
or existing H2 connection reuse is **not** TLS resumption. Explicit rustls legacy
configs can have different defaults; do not expand “Chrome never resumes” into
an unmeasured statement about every backend. QUIC tickets/transport parameters/
address tokens need their own design and traces, not this TCP cache by analogy.

Always-fresh differs when a longitudinal observer knows tickets are available,
but a fresh profile/server refusal/expiry may legitimately yield no PSK in Chrome.
The current capture cannot quantify frequency, uniformity or detectability.

## Proposed AEGIS security requirements if owner chooses resumption

1. **Outer optimization only.** Never bypass inner device TLS, WorkGate, due
   renewal/revocation/expiry, bootstrap or selected-route admission. No replay of
   Open/application bytes, no changed terminal/retry classification.
2. RAM-only bounded ticket store, short configurable upper TTL no longer than
   the server ticket lifetime; monotonic age plus explicit clock-rollback refusal.
   Treat SSL_SESSION/tickets as secrets: no Debug/log/keylog/dumps/IPC export,
   no filesystem persistence by default. RAII/refcounts/FFI callback ownership
   and panic containment require independent review.
3. Bind entries at least to authenticated authority+port/SNI-or-IP, protocol/
   ALPN, roots/cert-verifier policy, ECH config/generation and acceptance policy,
   immutable browser/profile+public-bundle digest, device/tenant identity and
   outer-purpose/context. No cross-device/profile/CA/backend/cache collision.
   Use generations to reject inserts from old in-flight handshakes after change.
4. Invalidate on CA/pin/profile/device/tenant/policy/endpoint-context changes,
   logout/removal/expiry, authenticated ECH rejection and relevant platform trust
   changes. Do not resurrect revoked context during recovery or share cache
   blindly between foreground/background/NE/JNI processes.
5. Reverify current certificate/name/root/time policy on resume, not merely
   cached success. Audit actual AWS-LC0.44 resume callbacks/APIs first. If that
   invariant cannot be kept, refuse resumption; never weaken authentication for
   a browser-looking PSK. Require appropriate DHE/PFS policy; no0-RTT initially.
6. Keep fresh and resumed wire recipes distinct. In particular a shorter PSK
   QUIC hello cannot silently loosen the fresh1250/PN/CRYPTO family tests.

## Work/cost and decision

| Work | Estimate / acceptance |
|---|---|
| Controlled Chrome fresh→ticket→repeat TCP measurements | 0.5–1d plus scoped GO/reference provisioning. Exact browser/server/process/clock context, full bidirectional records and failure populations; no production key export. |
| API/ownership/authentication design, source negative models | 1–2d; verify resume revalidation, concurrent single-use/generation/clock/eviction, same/changed roots/name/profile/device/ECH, cancellation and FFI teardown. |
| RAM-only TCP implementation, opt-in,0-RTT off | 2–4d after API feasibility; independent source review, full workspace CI and real resumed/fresh/denial traces. Not implemented here. |
| Linux/macOS/Android integration and installed context invalidation | 2–4d plus devices/signing/build windows; JNI/NE lifetimes, process boundaries, no-leak/expiry/renewal mandatory. |
| QUIC resumed flight/TP/token handling | Separate3–5d initial estimate plus source/field model review; not automatically included in TCP work. |
| Persistence or0-RTT | No estimate/GO without separate owner threat-model decision; replay/tracking/secret-at-rest risks are a different feature. |

Options: retain fresh-only as an explicit disclosed privacy/security policy, or
authorize the bounded RAM-only/no0-RTT design and its measurements. Neither this
document nor source equality enables a cache or closes B-07. Estimates are work
ranges, not a promised release date; sum/parallelism depends on shared machines.
