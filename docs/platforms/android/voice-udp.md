# Voice UDP in Android

[English](voice-udp.md) · [Русский](voice-udp.ru.md)

Android is used by the owner. Its path differs from NetworkExtension:
`VpnService` hands the TUN to Rust, the packet engine calls `AndroidRelay`, and
then the shared `run_relay_udp_flow` and `run_relay_udp_datagram_once`.
Persistent associations are separated by source and destination IP:port. DNS
goes through the same service; the engine also serves its own fake-IP records.

In the base build, enrolled UDP carries datagram boundaries inside TLS over
reliable H2/TCP. An explicit QUIC choice in the earlier build carries them over
reliable H3 CONNECT. Both variants can delay voice when a segment is lost.

## Enabling

As in macOS, `udp-quic-datagram` is an explicit build flag, off by default. JNI
passes it to the shared client. For the standard build scenario:

```sh
AEGIS_ANDROID_UDP_QUIC_DATAGRAM=1 android/scripts/build-rust-jni.sh
```

The build runs only on mac-builder. A shared `CARGO_TARGET_DIR` from the
coordinator's command can be passed. A zero or missing value of the setting
keeps the earlier build; any value other than `0` and `1` is rejected.
For an emulator check, `AEGIS_ANDROID_DEBUG_ONLY=1` is enough: the script ends
after the debug APK. A normal build keeps the release stage.
The physical directories of the allowed offline kit can be set with
`AEGIS_ANDROID_COMPOSE_LIBS` and `AEGIS_ANDROID_KOTLINC_HOME`. The Compose check
against the pinned composition, sizes and SHA256 is mandatory; a symlink
directory is not allowed for it.

The signed `carrier_program` must allow the preferred
`masque_quic → direct_h2`. An allowed `own_https_bridge` may also be a later
attempt. The build does not add an unknown UDP listener to an old profile. The
order and the addresses come from the profile. With the flag enabled, UDP
follows the role of each attempt, independently of the QUIC choice for TCP in
the interface. A profile without a QUIC role keeps H2 for UDP.

## Transfer and fallback

The shared protocol from the voice branch is used: H3 SETTINGS and negotiation
of the extension `aegis-udp-datagram: 2`, the device's inner TLS, Open version 2
and QUIC DATAGRAM. A reply of an old version, including `1`, does not negotiate
the extension: the client picks the next allowed H2 attempt before the inner TLS
and Open. The keys of each direction are derived from the inner TLS. The control
stream owns the authorization and the lifetime of the datagrams. Each UDP
association has its own QUIC connection; closing one does not close its
neighbor.

UDP silence before authentication, or the absence of the negotiated extension,
allows the next H2 attempt. A profile with authenticated shaping stays on H2.
Certificate errors, a target refusal and errors after payload transfer has begun
are not turned into a repeated delivery over another channel. Open TCP streams
keep their connection when UDP falls back and when the preferred QUIC is
restored.

With the flag enabled, the UDP H2 pool is separated from the TCP pool.
Preparing the next H2 connection keeps its pool membership. Datagrams of one H2
association still depend on TCP retransmission. The shared engine limits, socket
protection through `VpnService.protect` and the device check are kept.

A packet up to `min(1200, available QUIC MTU minus header and AEAD)` goes as a
datagram. A larger packet, up to 65507 bytes, is kept whole in the overflow
lane: the earlier u16 framing inside the already negotiated TLS of the same QUIC
connection. This works in both directions, with the same target socket,
admission and authorization revocation. Order between the lanes is not
guaranteed. Under congestion, small datagrams can be lost; large frames are
limited by backpressure. There is no change of carrier after Open.

## Checks

The emulator probe requires a DNS TXT reply of at least 1232 bytes and an exact
echo of 1300 bytes on two associations, then sends the voice 160 bytes again.
For a TUN with MTU 1280, the probe allows IPv4 fragmentation on its own UDP
sockets. The engine reassembles the original packet before sending it through
the shared overflow lane.

The Rust regressions use their own loopback sockets: H2 delay on segment loss,
DATAGRAM losses without repeated delivery, DNS, two associations to one target,
separate H2 pools, unavailable UDP and TCP preservation. Separate checks cover
certificate substitution, a target ban and closing of authorization. The Android
run is done on the mac-builder emulator with a local one-time fixture. The owner's
server is not needed for this. In the first phase the fixture closes H2,
including the already open pool connections: the successful DNS and UDP echo
must pass through DATAGRAM. Then H2 is opened and UDP is dropped by a local
proxy to check the fallback. The host's network settings are not changed.
