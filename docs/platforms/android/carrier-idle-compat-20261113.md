# Direct-relay idle, without a shared-bundle field

`carrier_idle_ms` is not a field of `bundle.json`. `PublicProfile` denies
unknown fields, and the clients on main, round12 and iOS do not know this
field. Putting it in the shared bundle makes those clients reject the
profile. This branch does not sign it, and it does not publish a sidecar
into the live bundle.

## What the product loader does

The product loader does not accept `carrier-idle.json` and does not apply
it. `accepted_bundle_names` allows the four digest members and the optional
`ca-transition.json` only. `load_snapshot` never calls
`apply_carrier_idle_extension`. Android import writes exactly those four
files and never delivers the idle file.

A directory of the four members still loads. The phone then reuses a
direct carrier for the fixed 15 s (`IDLE_REUSE`).

`apply_carrier_idle_extension` remains for tests and the lab. It accepts
15 000…120 000 ms into the in-memory `RelaySettings.carrier_idle_ms`.
`reuse_window` uses that value only for a direct relay, and only inside
that range. 120 001 ms and 300 000 ms fall back to 15 s. A bridge, a
fronted route and a mixed program stay at 15 s. The value is not signed
and it is not a bundle field.

## What would turn the client half on

Old clients reject an unknown filename beside the digest, and
`PublicProfile` denies an unknown field. The file is unsigned and outside
`profile_digest_bytes`. Publishing it now breaks those clients. The client
window stays 15 s until all of the following are true:

1. Every client line ignores unknown files that are not digest members.
2. The value is covered by the profile signature in a way old clients
   ignore.
3. Android import writes that signed value.
4. The relay config sets `post_auth_idle_ms = 150000` explicitly.

None of those steps is done here.

## Where the explicit window applies

`reuse_window` uses an in-memory `carrier_idle_ms` only for a direct
relay: no HTTPS bridge, and either no carrier program or a program whose
routes are direct (`DirectH2`, `GrpcDatagramDirect`) and not fronted
(`FrontedH2`, `GrpcDatagramFronted`, `OwnHttpsBridge`, `WebResponse`).
A bridge, a fronted route, a mixed program and an empty route list stay
at 15 s. The server applies `post_auth_idle_ms` only when `https_bridge`
and `fronted_origin` are absent. A bridge still closes at the 5 s
admission timeout. A CDN origin stays on its own admission clock.

## Relay resources (not deployed)

Default `max_connections` is 1000. A missing `post_auth_idle_ms` keeps
`read_timeout_ms` (30 000 ms unless that key is set). A new binary does
not move a live relay from 30 s to 150 s. The 150 000 ms hold is opt-in:
set `post_auth_idle_ms = 150000`, which is the 120 000 ms client window
plus 30 000 ms. `validate_auth_tokens` rejects an explicit value that does
not cover that window. The live config was not edited.

When the opt-in hold is set, the same semaphore admits about 1000/150 ≈ 7
new connections per second instead of about 33. One certificate must not
be able to sit on all 1000 slots: after the last stream on an outer
connection, a direct relay keeps at most 4 idle connections per device
certificate (the client's outer-pool cap) and closes the oldest beyond
that with GOAWAY. Bridge and fronted connections are not registered in
that ledger. A stream that already has HTTP 200 and is still in device
admission is not an idle hold. 250 devices can sit idle. Active streams
are not closed by this cap. A connection that never presents a device
certificate is not counted; an unauthenticated client still dies on the
admission deadline.

The cap is the outer HTTP/2 connection, keyed by the first inner-TLS
leaf fingerprint. Legacy token admission that never reaches that
handshake is not capped.

Inner sessions are separate. The binary default `idle_timeout_ms` is
300 000, with `max_sessions` 1024 and `max_sessions_per_peer` 128. The
live runbooks set `idle_timeout_ms = 60000` explicitly, so this binary
default does not apply there until that key changes. Do not raise the
live inner idle to 300 000 without resizing those two caps: one address
can hold 128 sessions, and eight such addresses fill 1024.

## UDP slots and liveness

`ANDROID_FLOW_IDLE` stays 300 s and is what aborts an idle TCP flow.
UDP other than the resolver is reaped at `min(tcp idle, 60 s)`. A
resolver slot with a query still unanswered stays up to that same UDP
idle, and is removed as soon as every queued query has an answer. The
2 s budget applies only when nothing is left in flight, so a relay round
trip longer than 2 s still delivers. The first answer does not drop the
slot while another query on it is unanswered.

Failover liveness is one PING loop per pooled carrier connection. A
collapse or a freeze is one controller record for that connection, not
one per session. A session that joins later does not replay a collapse
already published. Every session on a freeze still closes. The loop does
not send a PING while the connection has no open stream. Socket buffers
and the pump are unchanged (32 KiB, 16 MiB cap).
