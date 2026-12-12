# Applying the Firefox 160 lab profile

The client feature `browser-family-firefox` plugs in a separate
`aegis_client::firefox_lab::FirefoxLabClient`. The constructor takes the exact ID
from `aegis_browser_catalog::firefox_lab::FIREFOX_160_LAB_ID`, an explicit
`allow_unqualified=true` and explicit trust roots. The profile stays
`qualified=false`. The shipped catalog signed by BrowserProfileId,
the ordinary parser and Chrome by default are preserved.

`connect_tls` applies the TLS plan through the owning PreparedContext and the common
authenticated driver. `connect_h2` passes the applied builder to the
real h2 writer; `prepare_request` sets the measured header order
and priority. The caller gets the HTTP identity values separately;
the unmeasured headed User-Agent and request kinds are not substituted.

Before creating a context, `AppliedTls::new` rejects a non-empty
`advertise_only_groups` and any TLS 1.2 cipher with `CipherSupport::AdvertiseOnly`.
The stack does not implement these policies yet. The lists of supported groups and cipher
names do not replace their semantics. The checks cover both transports,
every cipher position and the initial negative probes of the independent review.

The RSL protection tests use the real client driver and a separate
test TLS 1.3 peer with X25519, ChaCha20-Poly1305, a trusted certificate,
CertificateVerify and Finished verification. The peer controls the boundaries and padding
of protected records. Executed: responses 63/64/16385/16386, a wrong length,
refusal of an unrequested response, the first EE record and combined EE/Certificate
at the boundary and above it, a later excess with padding and outgoing
fragmentation at peer limit=64. The limit includes the TLSInnerPlaintext type byte.
Smaller local limits are checked with the existing setter only in
tests; the measured plan keeps 16385. Without an RSL response, the previous
TLS 1.3 limit and the previous fragmentation are kept. These are protocol checks that
do not replace a browser corpus of rare responses or Firefox qualification.

`quic_configs` binds AppliedTls, AppliedQuic, the Quinn TransportConfig and
EndpointConfig to the selected profile. `quic_endpoint` creates a client
IPv4 endpoint. The TP declaration checks the original Quinn block: the windows,
the number of streams, ACK, CID and DATAGRAM must already match the plan.
Replacing the TransportConfig with standard limits gives a refusal before Initial.
Only the representation, the order, the absence of service GREASE,
the GREASE version, the passive 0x1d and the draft-02 name min_ack_delay change.
SCID values are taken from the endpoint, not from saved packets.

The Quinn fork provides explicit client windows for three stream types and a
local max_ack_delay; they are applied both in the TP and in the internal state.
The server ignores these settings. By default they are absent, CID=5;
the CID queue of 8 is chosen separately only by the profile. Without the client feature
there are no new fields. AWS-LC with an explicit QUIC fixed-tail Firefox template keeps
the two legacy extensions advertised by NSS; TLS stays 1.3, the handlers of
server extensions and the cryptographic algorithms do not change.

`remaining_violations` checks the applicability of all three transport plans
and subtracts the implemented capabilities from the stock diagnostics. For Firefox 160
it is empty. `limits::stock_violations` keeps its previous meaning for the stock API:
its 19 items must not be hidden from a client that has not applied the plans.
`not_captured` keeps the twelve measurement gaps of the original profile:
H3, HRR, real ECH, Windows/Linux/Android builds of the browser, an installed
profile, rare server responses, other Accept-Language locales, the length law of
ECH GREASE, the headed User-Agent and an image request. The offline tests do not
qualify the profile and do not fill these gaps.

The limits of the measured Initial are as before: only IPv4 and the first fresh
flight; later Initials and retransmissions use the previous Quinn.
The new tests compare the decrypted ClientHello and TP bytes with the eleven
saved Firefox Initials, taking into account the random order of the main part of the
extensions, random, public keys, the entropy of ECH/CID/GREASE version.
The two fixed tail extensions, the datagram boundaries, the zeros outside the packet and the CRYPTO order
are checked separately. This is a comparison of the fingerprint,
not a reproduction of the browser's random ciphertext.

The inventory of both forks and the cumulative patches are in their AEGIS-PATCH.md
and UPSTREAM.json. The server graph is compared separately for both Linux
targets. The R10 pins are not updated in this line; the delta requires an independent
review. Full qualification and including Firefox in a release are not done.
