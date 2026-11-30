# Browser survey reference — 16 November 2026

Public scope/provenance index for the coordinator-held browser survey. This is
not a new browser qualification or a copy of private operator material.
Original `browser-survey-20261116/report.md` SHA256:
`9977f97b83a244344d5627a16353692d31afcbe96319453b6016780282dd4741`.

## §§5.4–5.5: platform and HTTP identity

- Desktop Chrome identity must match the selected catalog version and OS.
  Mobile Chrome on Android must use a mobile identity, never the desktop
  Linux fallback. **No Android browser was captured in this survey** (§8).
  The supplied RC has no measured Chrome 157 Android UA/hints fixture either.
- The survey treats browser Chrome on iOS as Apple-stack traffic, not desktop
  Chromium TLS; Chrome browser identity is therefore refused on iOS in the
  relay policy path. No Safari or Cronet exception is invented here.
- Rustls plus Safari/Chrome/Edge or unrelated native UA strings is a separate
  coherence problem, visible to the TLS terminator even with ECH. Its policy
  needs an owner decision, not silent backend changes.
- Browser family is a device-level choice, not randomized per connection.

## §6: owner-directed architecture, not implementation status

Owner decision 16.11: separate modules for Chrome, Edge, Opera, Firefox and
Safari; common Chromium mechanisms may be factored out later without copying
family rules. Shared profile/catalog schemas and consumer adapters are planned.
Only Chrome is addressed by the current identity module. Other families and
the larger profile-crate migration are **not implemented or qualified here**.

## Narrow Chrome 157 header evidence

Source: Chrome for Testing 157.0.8103.38, macOS headless, same-origin fetch
POST, stream 3 of `raw/chrome-157.0.8103.38/tcp-name-run-1/tcp-04-h2.bin`.
Survey SHA256SUMS (`b127fcf57c10a34774abd280685c4c6a67e2d0de532e17d0c9d2775040c5e78f`)
authenticates both raw H2 (`c22fe7861127420d25010057925248c99822eb76e17c0730d4d6350bbc5c9199`)
and decoded parsed.json (`41f2fd620e9951d73c37d25feecf59c06629244bc572b9feb0b1d503f7ddd9cc`).
The normalized public subset lives in
`aegis-client/src/relay/identity/chrome157-fetch.json`. It contains only
measured static client-hint/fetch values, not capture authority, private keys
or bodies. The catalog UA remains non-headless; Windows/Linux platform labels
are projections of the existing catalog UA choice, **not new OS captures**.
No high-entropy client hints or navigation `sec-fetch-user` are inferred.

Limits: adding this subset to a native gRPC POST does not change gRPC MIME,
TE/trailers, framing, streaming, HPACK behavior or responses into browser fetch.
The cover Origin is generated from the existing HTTPS request authority, not
copied from the capture. WS/MASQUE CONNECT have no matching measured context,
so they do not borrow these POST headers. The explicit signed finite-fetch
contract and enrolled sparse H2 envelope are separate APIs, unchanged here.

**Android decision update16.11:** source-derived reduced mobile UA/hints from
the authenticated Chromium157 source are now explicitly authorized; the
temporary Android refusal is removed. The fixture/code mark source-derived
provenance and capture_pending=true. Normal Android operation is allowed,
but mobile mimicry readiness still requires a real Chrome157/158 Android
capture with OS/origin/request-context provenance. The qualification checker
refuses source-only data: see the [Android follow-up](../operations/ua-coherence-20261116.md#android-source-derived-follow-up).
