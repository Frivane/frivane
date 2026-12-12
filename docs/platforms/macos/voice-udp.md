# Voice UDP in the Mac tunnel

[English](voice-udp.md) · [Русский](voice-udp.ru.md)

## Data path

In the enrolled H2 mode, the packet engine keeps one association per pair of
source and destination IP:port. In `HeldRelayServices` it has one HTTP/2
request, the device's inner TLS and an Open with `Transport::Udp`. Datagrams
have a two-byte length boundary inside TLS. This is a reliable stream over TCP,
not QUIC DATAGRAM. The apps' TCP streams use the same pool of outer connections.
A lost TCP segment delays all streams of one such connection.

With the `udp-quic-datagram` flag, the shared client and NetworkExtension use
HTTP/3 DATAGRAM on enrolled `masque_quic`, with separate direction keys from
the device's inner TLS. Each target gets its own QUIC connection. Without the
flag, the shared client keeps enrolled UDP on H2; NetworkExtension refuses UDP
if the session chose QUIC. Legacy CONNECT-UDP does not replace device
authentication.

Negotiation of `aegis-udp-datagram: 2` enables two paths for one association.
Packets up to `min(1200, available MTU minus header and AEAD)` go as independent
DATAGRAMs. Larger packets, up to 65507 bytes, go with a two-byte length in the
existing inner TLS over a reliable QUIC stream. This applies to both
directions: DNS/EDNS 1232, QUIC Initial and a large target reply do not break
the association. The server UDP socket, the target policy and admission
revocation stay shared. The queues are bounded; an overflow of the queue of
small DATAGRAMs remains a packet loss. There is no truncation and no resending
of an already sent packet through another carrier. Between the reliable and the
unreliable path, delivery order is not guaranteed, as with ordinary UDP.

The reliable path for large packets was chosen instead of switching an open
association to H2: a carrier change would create a different UDP socket and
could break the binding of a DNS/QUIC application. Small voice packets keep
going through DATAGRAM. Large packets may wait for QUIC stream retransmission.
If the node supports only the earlier version of the extension, DATAGRAM is not
negotiated, UDP is unavailable before authentication or shaping is enabled, the
client tries the next allowed H2 carrier before Open. A certificate or target
policy refusal does not allow such a fallback.

A new own server offers `masque_quic → direct_h2`, and an update keeps the
installed set. `tcp-only` does not add a carrier_program. The order comes from
the signed profile, not from the presence of a UDP listener.
`quic_required=false` lets the server work when QUIC is unavailable; it is not a
setting for the client's transport choice. From an anonymized log it is not
possible to determine the installed carrier_program of a specific device.

## Isolation of UDP from TCP traffic

The NetworkExtension build flag `udp-flow-isolation` creates a separate pool of
outer H2 connections for UDP, including DNS. It is off by default. The pools
share the signed configuration, the interface binding and generations, the
WorkGate, the authorization limiter and the common window budget. UDP
connections are created lazily; the usual pre-opening of the TCP pool is kept.
Stopping the session closes both pools. The shared limit of live streams is
kept; with simultaneous TCP and UDP there can be more outer connections.
The flag acts on the H2 pool. The separate Web/SFU/QUIC channels keep using the
existing paths; it does not enable UDP on enrolled QUIC.

For the standard packaging scenario, `--features apple,udp-flow-isolation` is
used. With SFU enabled, the flag is added to the end of the existing set, for
example `apple,sfu-media-vp8,enrolled-quic,udp-flow-isolation`.
The checks of the native VP8 input materials still apply.
To return to the earlier behavior, build without the new flag.

Isolation removes the shared delivery queue with the apps' TCP streams. It does
not remove TCP retransmission inside the UDP association itself, general
congestion of the mobile link, or the loss of a PolicyAck. Unreliable enrolled
DATAGRAM is enabled by a separate flag `udp-quic-datagram` (build
`apple,udp-quic-datagram`), which also enables `enrolled-quic` and H2 isolation
for the fallback.

## Server errors and target policy

`grpc_request/request_failed` means a handler error of one HTTP/2 request: the
possible causes include TLS, Open, a target refusal, forwarding and idle. It is
not a separate request per UDP packet and not proof of the loss of a voice
packet. By default the error text and the addresses are not logged. Ordinary H2
closes are filtered, but the idle timeout remains an error. For the inner TLS,
the default idle time is 60 seconds and is refreshed by data movement in either
direction. Active voice must not expire because of the age of the association.
The H2 limit bounds simultaneous requests on a connection; the number of errors
per minute does not show its saturation.

By default the target policy allows public addresses and non-zero ports, except
25 without an explicit permission. STUN/TURN on the public ports 3478, 5349, 443
and media ports are not forbidden as a class. Non-public addresses are
forbidden, including private, loopback, link-local, metadata, CGNAT, multicast,
and also the addresses of the relay itself. An explicit allowed_ports can narrow
the list. A policy_denied refusal can concern both TCP and UDP; for ICE it may
be an attempt to reach a local candidate. Bypassing this protection is not
required for public calls.
