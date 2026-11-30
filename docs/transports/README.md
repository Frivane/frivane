# Protocols and transports

A device invitation establishes who may connect. A carrier moves bytes between the client and the relay. A SOCKS or TUN interface determines which local traffic reaches the client. These decisions take place at different points. For example, a SOCKS application can use an enrolled relay over HTTP/2 without creating a system tunnel.

## Enrollment and session identity

| Stage | Contract | Implementation |
| --- | --- | --- |
| Manage a VPS | SSH host-key confirmation authenticates the server before provisioning. A password or private SSH key authenticates its administrator. | [Provisioning interface](../../aegis-provision/README.md) |
| Register a device | The device redeems its own invitation with the enrollment authority. The bundle supplies the endpoint and trust material. | [Enrollment guide](../users/self-hosted.md) · [Client](../../aegis-client/src/device_enrollment.rs) |
| Authenticate a relay session | The outer TLS connection authenticates its endpoint. In enrolled profiles an inner TLS session authenticates the relay and device, including when an intermediary terminates the outer connection. | [Inner TLS](../operations/inner-tls-v1.md) · [Relay session](../../aegis-server/src/session/secure.rs) |
| Select a route | A digest-pinned profile can describe several relay endpoints. The client compares the profile with the SHA-256 digest saved when the device was prepared; the profile itself carries no signature. A certificate or identity failure stops the session. | [Carrier pool and failure handling](carrier-pool.md) · [Explicit ECH policy](public-profile-ech.md) |

## Carrier reference

| Family | Data model and limits | Read next |
| --- | --- | --- |
| gRPC over HTTP/2 | `grpc_stream` carries a stream. `grpc_datagram` frames datagrams on a reliable HTTP/2 stream; packet delay and loss therefore differ from native UDP. The access network sees TCP. | [Profile matrix](../operator-guides/protocols-and-transports.md) · [Relay handler](../../aegis-server/src/session/grpc.rs) |
| WebSocket over HTTP/2 | `https_ws` needs an endpoint that accepts extended CONNECT. Ordinary HTTP/1.1 WebSocket support alone is insufficient. | [Profile matrix](../operator-guides/protocols-and-transports.md) · [Relay handler](../../aegis-server/src/session/websocket.rs) |
| QUIC and HTTP/3 | An enrolled QUIC route authenticates a device. The legacy `masque_derived` route supports CONNECT-UDP with a different profile. Check which profile the client loaded. | [Relay QUIC handler](../../aegis-server/src/session/quic.rs) · [MASQUE framing](../../aegis-core/src/masque.rs) |
| Legacy TLS | An explicitly configured legacy client and relay exchange framed traffic over TLS. Enrolled clients require their device credentials. | [Compatibility matrix](../operator-guides/protocols-and-transports.md) |
| Owned HTTPS bridge | A provisioned HTTP/2 route on an operator-controlled HTTPS endpoint carries the inner device session. | [Bridge guide](../operations/https-bridge.md) · [Relay handler](../../aegis-server/src/session/https_bridge.rs) |
| Owned web-response | Pairs of bounded HTTP requests and responses carry session bytes. Both ends must agree on the framing. | [Protocol and limits](../operations/web-response-carrier.md) · [Crate guide](../../aegis-web-carrier/README.md) |
| WebRTC DataChannel | An optional reliable DataChannel carries a byte stream. Peers require compatible builds and separately provisioned signaling. | [WebRTC integration](../operations/webrtc-native.md) · [Crate guide](../../aegis-webrtc/README.md) |

The carrier program in a digest-pinned profile also defines where a direct or fronted HTTP/2 endpoint, an owned bridge or an optional SFU fits in a device profile. The [carrier pool](carrier-pool.md) page lists the accepted combinations, and [the validator](../../aegis-core/src/carrier_program.rs) enforces them.

For a change to a wire format, follow the encoder to the peer decoder and check how existing profiles handle the change. Test both a valid exchange and a refused exchange. Platform routing, DNS capture and installed-client behavior require separate platform checks. [Core library](../../aegis-core/README.md) · [Client](../../aegis-client/README.md) · [Relay](../../aegis-server/README.md)
