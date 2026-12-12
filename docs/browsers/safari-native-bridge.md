# Experimental Network.framework bridge

The implementation behind the apple-native flag is off by default. The bridge is written in Rust over the public Network/Security/CoreFoundation C APIs, modeled on path_watch.rs. No Swift/ObjC shim is needed.

The outer transport is injected explicitly through a new final-address method of the existing aegis_web_carrier::OuterTls interface and the client function native_outer_tls::connect_h2_from_held. This path receives the IP address before the TCP connection, because Network.framework itself owns TCP/TLS. The old method for a ready TcpStream deliberately refuses for the native connector, without opening a second socket. The existing client and NE selection paths do not change; there is no automatic selection by Safari, because qualified=false.

Native QUIC is opened separately through Protocol::Quic. The public limits match the earlier URLSession fixtures. The private parameter 0xff080808 and the rotate-tail are not implemented by hand: the OS writes them. This QUIC is not presented as Safari and is not connected to the enrolled H3. After TLS, the H2 path keeps the earlier client carrier, and its H2 is not qualified as Safari.

Before a connection is opened, a physical interface is required, with a check of the name/index and kernel flags. nw_parameters_require_interface, the bans on other/loopback, disabling peer-to-peer, prefer_no_proxy and a numeric endpoint exclude system DNS and proxies. The real path is rechecked at ready and on updates. Losing the path closes the connection at once; no grace period from the project was introduced. Loopback is allowed only by a private constructor under cfg(test).

The certificate chain is copied from Security with a limit of 16 certificates/1 MiB. WebPKI checks the name and the chain against explicit roots. Verify completion is called once; a panic yields false. Support for SPKI pins was not added as a separate entry; system SecTrustEvaluate evaluation is not used. A client path that requires ECH refuses before dial.

Receive and send use the RxBuffer/TxCredit of the Safari family: one receive at a time, backpressure and bounded credit. The callback holds a Weak reference, and cancellation leaves no background work item. Network.framework may hold its own callback and queue until cancellation completes. The negotiated ALPN API requires macOS 15.5 or newer in the experimental build.

The checks and the actual differences are recorded in the private task receipt of 05.12.2026. A build with the flag is not a qualification of a browser or of an installed extension.

## Measurement of 05.12.2026

On mac-builder, Apple Silicon, macOS 26.3.1, 13 native tests and five fresh pairs
of loopback TLS/QUIC captures were run. The normalized ClientHello fields
(ciphers, groups, key-share IDs, signatures, ALPN, versions, certificate
compression, OCSP, GREASE positions, session ID length and extension order)
matched the Safari/URLSession 26.3.1 fixtures in all five TLS probes and the
URLSession QUIC ClientHello in all five QUIC probes.

Each QUIC probe produced two datagrams of 1200 bytes, DCID of 8 bytes,
SCID of 0 bytes, first packet number 0 and first frames CRYPTO/PADDING.
All transport parameter values matched, except the connection ID, which was
excluded from the comparison; there are no extra or missing parameters.
The OS issued the private tail `0xff080808=07` last and cyclic shifts
of the seven standard parameters. This does not reproduce the earlier
observation by the Swift probe that the private tail was absent; the cause of
the difference is not established.
A custom rotate-tail algorithm in Rust and a patch of our own QUIC stack
were not added. On the native path, the sequence is formed by Network.framework.

The comparison excludes random bytes, key share values, GREASE and CIDs;
full byte-for-byte equality is not claimed. Five probes do not establish the
distribution of rotations, the behavior of other OS versions, Safari HTTP/3,
headers or the work of the installed extension in a full tunnel. `qualified=false`
and the shipped catalog remain.
