# QUIC v2 fallback

[English](quic-v2-fallback.md) · [Русский](quic-v2-fallback.ru.md)

In the `aegis-client` binary client, the first QUIC flight stays v1. The
fallback version needs both the server's permission in the signed device
profile and an explicit opt-in by the client.

Compatible version negotiation inside a connection under
[RFC 9368 §2.3](https://www.rfc-editor.org/rfc/rfc9368.html#section-2.3) is
outside the scope of this change by the coordinator's decision. The v2 fallback
is a separate new connection attempt after N timeouts of v1 while an
authenticated H2 is alive. It has its own handshake with a version chosen in
advance. The v2 client announces only v2 in `version_information`, even when
the endpoint also supports v1. This does not announce the ability of a
compatible switch to v1.

A Version Negotiation reply without a chosen version ends the attempt with a
`VersionMismatch` error; it does not start a new attempt and does not permit a
downgrade. A VN with an already chosen version is ignored, as is a VN after an
authenticated server reply. Changing the version preference remains a decision
of the Brain policy.

With `transport.quic_v2_fallback = false`, the server keeps
`EndpointConfig::default()` and the previous list of v1 plus six draft versions
in VN. When the flag is turned on, v2 is added to the end of that list. The
server accepts v2 only with this parameter:

```toml
[transport]
quic_v2_fallback = true
```

The public profile v4 must contain the permission in its signed bytes:

```json
{"transport":{"quic_v2_fallback":true}}
```

This is a fragment of the existing profile. A registered device, two signed
routes `masque_quic` and `direct_h2` to the same numeric socket and the same
server name, and the Brain carrier memory policy are required. Changing only
the local TOML does not create the permission. The startup check compares the
public profile with the protected device binding and issues a non-serializable
permission for the process.

The client is turned on separately:

```toml
[relay.quic_v2]
enabled = true
initial_timeouts = 2
```

By default `enabled = false`. The valid timeout threshold is from 1 to 8. The
server permission alone does not turn on the client flag. The provider of
signed profiles must explicitly issue a profile with the permission; the field
is not added automatically when an old profile is created.

Brain counts in a row only its own QUIC Initial/handshake timeouts. A success,
a reset, a trust refusal or another error interrupts the sequence. After the
threshold is reached, a successful authenticated H2 in the same session
permits one v2 probe to the same server. The check uses the outer QUIC/H3; the
already open H2 and application data are not repeated over v2.

The success of a probe is remembered for the Brain network key and the index of
the signed carrier. Later attempts of this carrier use v2. A failure resets the
v2 preference and starts the usual bounded doubling cooldown. A cancelled probe
releases the reservation. An unknown or changed network does not allow
observations to be carried over. When an allowed catalog exists, the memory is
kept through the existing Brain store and the lifetime of its records. The
evidence of a successful H2 is not written to disk.

When explicitly turned on, the `aegis::explain` channel contains
`decision=selected` and the reasons `quic_v1_blocked_h2_ok`, `quic_v2_probe`,
`quic_v2_remembered`. These decisions contain no addresses, server names or
network keys.

Version support and the RFC 9369 vectors are in our `quinn-proto`. The Brain
transition is connected to the binary client and its TCP/UDP sessions with a
signed carrier program. The separate held path of the macOS PacketTunnel keeps
v1; automatic switching for that owner is not added here. Field recognition of
filtering and the Linux-only branches need a separate run on the corresponding
platform.
