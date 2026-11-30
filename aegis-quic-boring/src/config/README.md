# ClientHello and trust configuration

The boring-gated context builder selects cipher suites, groups, extension behavior, certificate compression, GREASE and platform trust handling.

### Contracts and limits

Browser-like configuration does not replace certificate verification. trust_anchor_hint carries a protocol hint rather than installing trust; Windows native CA paths need the existing Unicode handling. Certificate decompression must retain resource limits.

### Entry points and maintenance

mod.rs and ctx.rs connect these helpers to session configuration. Changes need actual first-flight comparison in addition to unit-level cipher/group checks.

### Local map

- [cert_compression.rs](cert_compression.rs)
- [ciphers.rs](ciphers.rs)
- [ctx.rs](ctx.rs)
- [extensions.rs](extensions.rs)
- [groups.rs](groups.rs)
- [mod.rs](mod.rs)
- [trust_anchor_hint.rs](trust_anchor_hint.rs)
- [windows_trust.rs](windows_trust.rs)

See the [parent guide](../README.md) for the enclosing component and runtime scope.

## TrustAnchorID platform policy

The enrolled QUIC context registers the profile's opaque extensions
(`0x12e0` and TrustAnchorIDs `0xca34`) on every platform, the same bodies
enrolled TCP sends. Locked AWS-LC 0.44 appends them after the built-in
permutation; their relative order is shuffled when the context is built.
`trust_anchor_hint.rs` is the older empty-list helper and is not what the
production context registers.

A server answer to `0xca34` is checked as a well-formed list and is not
installed as trust. Any other echoed opaque extension is refused. This is
not native TrustAnchorID negotiation and not a claim that the extension
order matches Chrome. A custom extension that is not in the profile must
not be added.

The enrolled TCP stack in aegis-client sends the measured Chrome 157 list
instead; see docs/chrome-mimicry-profile.md.

`Trust::Verifier` hands certificate verification to an application
`verify::PeerVerifier` from AWS-LC's custom-verify callback and loads no AWS-LC
store; the enrolled QUIC client uses it with the rustls WebPKI verifier over
its explicit roots, and presents its device certificate through
`SslCtx::new_chrome_with_identity`.

Normal configured CA, hostname and IP verification remains required. The hint
never installs a trust anchor or substitutes for certificate verification.
The first-flight tests inspect the real adapter's emitted bytes; they do not
complete a trusted handshake or change a system trust store.
