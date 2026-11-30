# HTTP identity on the rustls path — owner decision required

Status: proposal only, 16 November 2026. No rustls behavior changes in
CHG-2026-11-16-UA-COHERENCE. Basis: [browser survey, §§5.4–6](browser-survey-20261116.md).

## Observed problem and scope

**C1 correction (frozen143cba2a):** `device_bundle_online.rs` is not the live
module. `device_bundle.rs` reexports `device_bundle_profile::online`, whose
`#[path]` is `device_bundle_profile_online.rs`. Its real-ECH branch already
selects `ChromeLikeExperimental` and gRPC. The source report's old-file reference
does not prove that current enrollment sends rustls. See the inventory below.
The exact connector selection must remain authenticated and retain CA/name/ECH checks. On the
legacy session-policy path, `RelaySurfaceProfile` has Safari, Chrome/126,
Edge/126, Electron, curl, Java and other UA strings. `browser_coherent_identity`
deliberately leaves that catalog alone on explicit rustls. These names are
not evidence that rustls implements the corresponding browser/client TLS.

ECH hides HTTP from a passive path observer, not from the terminating relay
or CDN. A browser UA paired with rustls can trigger CDN bot challenges. The
enrolled shared H2 builder has a separate, sparse gRPC envelope; do not assume
that every caller of the rustls connector actually sends the surface catalog.
Inventory each request builder before changing its identity policy.

## First-release inventory: actual outer path, not crate presence

Snapshot C1 `143cba2a95999b83415c5c3d4614824e193f9185`; Android read-only
snapshot `98207ec58a7352a90d7f05606767ebcf1c4abf75` (`degree/android-bg-20261115`).
These are source conditions, **not** measured APK/NE/release traffic.

| User/path/condition | Actual selection / observable boundary |
|---|---|
| Linux initial online registration or due renewal, no explicit browser ID | Live `device_bundle_profile_online.rs::OnlineProfile` starts from Chrome-default RelaySettings. Real ECH still selects Chrome, uses no-inner-TLS gRPC. With feature on: old AWS-LC seam (C2 canonical repair); not the unused Rustls assignment. With feature off + real ECH: old-seam preflight refuses before ClientHello; no automatic rustls recovery. |
| Signed browser ID on enrollment/traffic | `bind_enrollment_browser_identity`, `BrowserProfileSession::admit_relay`, `signed_browser_tls_preflight` and `prepared_outer_tls::enrolled_outer_connector` require known ID + compiled Chrome + Chrome config. Explicit rustls/feature-off/unknown ID refuse, not a rustls hello. Preserve this contract. |
| Linux explicit `tls_backend=rustls`, unsigned legacy/no inner TLS | Old TLS factory builds rustls with requested carrier ALPN. Its diverse HTTP surface catalog remains unchanged; some values name browsers. This is the open identity mismatch, not Chrome wire parity. No silent backend/UA migration in this task. |
| Linux/Mac held API, explicit rustls with inner TLS | `prepared_outer_tls::rustls_enrolled_connector`: TLS1.3, h2, no resumption, explicit passed roots. With valid real ECH + DNS name, rustls ECH is possible and acceptance still required. Sparse public gRPC envelope differs from the old catalog. The **inner** authenticated device TLS is separate, deliberately rustls, not a browser outer claim. |
| Unsigned Chrome config, build lacks chrome-like-tls | Old seam without required ECH can downgrade to rustls; `effective_tls_backend` reports it. Enrolled/held API can also build rustls, including valid ECH in its builder. A signed ID is refused first. Legacy required-ECH refusal is stricter than generic held API fallback; do not generalize one to every caller. Known configuration-intent vs wire gap remains until owner decision. |
| macOS shipped NE `apple` feature | `tools/macos/aegis-network-extension/Cargo.toml`: apple implies chrome-like-tls; enrolled-quic adds Chrome QUIC. Normal admitted own-server/held TCP therefore uses shared Chrome connector. A `client-engine`-only QA build is not the signed NE. Explicit unsigned rustls API/config and custom feature-off artifacts are separate contexts, not assumed normal UI choices. |
| Android JNI recipe `--features chrome` | `aegis-android-jni/Cargo.toml` forwards **both** client Chrome features; Android is Unix. `aegis-client/src/lib.rs::android_sources` includes the actual relay modules. Android `OnlineProfile` also uses the live Chrome real-ECH branch (snapshot lines362–368), not the dead Rustls file. Explicit rustls/config or a custom feature-off build can differ; external-keystore identity may instead refuse missing signer/backend. Source recipe does not prove the installed APK's flags. |
| Own server by literal IP, no SNI (Linux/Mac/Android) | No reason to select rustls solely for IP. Normal rendered policy chooses Chrome; IP SAN/name verification remains required, SNI is omitted via ServerName::IpAddress/authority.send_sni=false. No ECH list is synthesized for an IP; required real ECH needs an admitted DNS/public-name context. QUIC vs “TCP only” changes carrier, **not** necessarily TLS backend. Explicit unsigned rustls/feature-off conditions above still apply. |

Source anchors: `device_bundle.rs:21`, `device_bundle_profile.rs:22`,
`device_bundle_profile_online.rs:715–745`, `prepared_outer_tls.rs:251–304,340–380`,
`relay/tls_backend.rs::effective_tls_backend/connect_tls_with_negotiated_alpn_inner`,
`browser_profile_admission.rs::require_chrome_tls`, `relay_endpoint_policy.rs`.
Old dead-source text is retained as history, not edited to manufacture closure.
Using rustls **WebPKI verification/HPKE parsing** inside a Chrome path does not
mean rustls serializes its ClientHello; the backend object and actual wire decide.

## Guard and owner boundary

`tls_wire_claim_tests` captures actual enrolled first flights. A QA guard rejects
a Chrome claim paired with a rustls/non-Chrome hello; controls preserve explicit
non-browser rustls, signed-ID refusal and compiled Chrome bytes. The binary
`tls_claim_live_online_ech_selection_stays_chrome_not_the_dead_rustls_file` pins
the **live** constructor's selection, in addition to existing ECH/auth tests.

The opt-in ignored `tls_claim_requested_chrome_qualification_gate` is intentional:
with features on it should pass; with features off it should assertion-FAIL for
the currently allowed **unsigned** downgrade. This is an explicit unresolved
qualification gate, not a hidden PASS or permission to change runtime policy.
Normal tests also execute the guard against a real explicit-rustls hello and
require rejection when it is labelled Chrome. They do not close the policy gap.

```sh
cargo +1.97.1 test --offline --locked -j2 -p aegis-client --lib tls_claim_ -- --skip qualification_gate --test-threads=1
cargo +1.97.1 test --offline --locked -j2 -p aegis-client --lib --features chrome-like-tls,chrome-like-quic tls_claim_ -- --skip qualification_gate --test-threads=1
cargo +1.97.1 test --offline --locked -j2 -p aegis-client --bin aegis-client --features chrome-like-tls,chrome-like-quic tls_claim_live_online -- --test-threads=1
# Explicit audit gate: expected assertion RED with features off, NOT a build test:
cargo +1.97.1 test --offline --locked -j2 -p aegis-client --lib tls_wire_claim_tests::tls_claim_requested_chrome_qualification_gate -- --ignored --exact --test-threads=1
```

The `--exact` command uses the full module-qualified name; zero executed tests
is not a result. No Cargo ran here.

## Options and engineering cost (not approved behavior changes)

| Option | Policy / cost | Risks |
| --- | --- | --- |
| A. Neutral native HTTP | No browser UA/hints/Fetch Metadata on rustls; retain functional gRPC headers. 1–2d source+caller tests, 1–2d platform/relay measurements. | Still rustls ClientHello to DPI; sparse headers/CDN interoperability, signed-template compatibility. Does not fix high-severity outer fingerprint by renaming HTTP. |
| B. Honest native product UA | Stable product/protocol identity, version disclosure only by decision. 0.5–1.5d source, 1–2d platform validation. | Easier active/CDN classification; stale library-version disclosure; still not Chrome TLS. |
| C. Prohibit Chrome intent→rustls fallback | Enforce effective-provider/claim binding before dial; versioned migration of unsigned profiles/builds, retain explicit non-browser mode. 2–4d migration/source tests +2d installed/rollback acceptance. | Feature-off/old-profile outages; cannot use a UA denylist as provider proof. Signed-ID guard already exists and must not be weakened. |
| D. Chrome-only outer surface | Move every required browser path/build to the shared Chrome implementation and fail unsupported real-ECH/KEM contexts before bytes. 2–5d integration plus2–4d Linux/Mac/Android build/capture; unknown unsupported KEM work separately. | No insecure ECH fallback, no expanded roots, no dropped keystore identity. More supported-ECH coverage may require upstream/API work; price not a guarantee. Explicit native rustls remains an owner policy choice. |

Recommendation: **A**, with **B** only where interoperability requires a UA.
Use **C** as a future preflight invariant after a compatible, authenticated
migration, not as an immediate breaking switch. Owner must choose whether a
product UA is acceptable and authorize the migration. No UA catalog edits,
rustls fallback, ECH weakening, profile-schema change or new mode is implemented
by this proposal. Test the eventual choice on direct/CDN/enrollment/policy-
refresh routes and builds without Chrome features; preserve inner mTLS,
authorization and terminal-error/retry boundaries.
