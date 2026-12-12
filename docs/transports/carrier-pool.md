# Carrier pool

One device profile describes a pool of carriers. The client pins the SHA-256
digest of the profile, so the pool cannot change without a new pin; the profile
itself carries no signature. Brain chooses a carrier from the pool and moves to
another one when a carrier is blocked. Geneva is not part of the pool. On Linux it
is a separate, explicitly selected wrapper around the connection to the relay.

## Format

`relay.carrier_program` holds the routes. Their order is the order of preference.
A pool has 1 to 6 routes, and every route refers to a different endpoint. Each
endpoint has a numeric address (`server`) and an outer server name (`server_name`).
ECH comes from the profile; if the pool also has a route that does not go through a
CDN edge, ECH needs the `fronted_only` scope and a `fronted_ech_authority` name.
Inner device TLS is the same for every route. Parameters of the own HTTPS bridge
and of web-response are public fields of the profile and must match the private
file on the device.

Accepted routes, in this order: direct HTTP/2, HTTP/2 through a CDN edge, own HTTPS
bridge, WebSocket on the direct origin, web-response, enrolled QUIC. Two exceptions
may lead: enrolled QUIC directly ahead of direct HTTP/2, which is what a new own
server offers, and a web-response route with an explicit fetch contract. QUIC uses
UDP and may share its address and port with direct HTTP/2 on TCP. An unknown route
type, a repeated endpoint, a seventh route, or inconsistent names, ECH or bridge
settings make the client refuse the whole profile. A media route through an SFU is
a separate capability of the last endpoint, not an ordinary fallback.

A profile with one direct endpoint is valid, with one `direct_h2` route or without
a carrier program. Failover turns on by itself when the pool has two or more
endpoints and the profile has neither an endpoint bandit nor an SFU route.

## Signals

Before inner authentication the same session may move to the next carrier after a
refused or timed-out connection, a reset or cut outer handshake, an establishment
timeout, or an HTTP/2 answer other than 200. After authentication a frozen liveness check,
a slow one, or a reset of the open session affects only later sessions. Bytes that
were already sent are not repeated.

A certificate, ECH or identity failure is not a signal. The session stops. There is
no path around the tunnel: if no carrier opens, the connection closes. The same
holds for a TLS refusal raised by this client inside enrolled QUIC (its verdict on
the server certificate, its signature or ECH), for a refusal by the authenticated server there,
and for an outer TLS refusal in web-response. A close that arrives before the QUIC
peer is authenticated is not a trust decision, whatever code it carries: anyone who
sees the client's first packet can forge it. Neither is a server message or frame
that this client cannot accept before it has judged a certificate. Each is a carrier
failure, and the next carrier is tried.

Usable carriers come first, in profile order, then carriers that are resting. When
the preferred carrier's rest ends, one session tries it; the others stay where they
are. Each further failure doubles the rest, from 5 seconds to at most 5 minutes by
default, so that a flapping carrier is not tried constantly. On Linux, attempts that
were under way when the rest began belong to the failure that began it: a batch of
connections that fail together starts one rest, not one per connection.

## Memory

Update of 04.12.2026: format 2 accounts for the time the client was off and gives
one starting preference to the stored carrier. On reading, expired
rows are cleared and `UNKNOWN` is not stored. A reset command is added;
the persistent macOS NE salt is not yet wired in. The exact contents, risks and limits of
the checks are given in the [memory description](../architecture/brain-network-memory.md).
The description below refers to the earlier behaviour.

Each access network has its own memory on Linux and in the macOS tunnel; other
systems share one. The network key is a salted SHA-256 over routing facts. Nothing
in it is an address. On Linux these are the default route's interface and gateway
and the gateway's link-layer address. Right after a change of network the neighbour
table does not hold that address yet: such a session uses the profile order, reads
no memory, and its result is kept only once the address is known on the same route.
On macOS the key has no link-layer address, so two networks with the same interface
and gateway address share one memory. The file `carrier-memory/<profile>.json` (at most 16 KiB each,
at most 32 files) holds carrier indexes, rest levels and that key. A file with an
unknown field, another pool size or an extra network is refused as a whole and
removed. It is written only when a state changes, atomically, with mode 0600, and
links are not followed. Networks untouched for 7 days are not written. Events carry
a short network label and a carrier index, without addresses.

By default the salt is random for each process, so after a restart the memory of a
known network is not reused. The profile option `persistent_network_salt` keeps the
salt in the memory directory, which makes the memory survive a restart and also
makes the keys on disk linkable to a network. On Linux the client uses the install
state directory when it exists.

## Tests and limits

Loopback tests cover switching to the own HTTPS bridge, web-response and enrolled
QUIC for TCP and UDP after the direct route is reset, and the return through one
trial. Switching on an installed client, a CDN deployment and separate bridge hosts
have not been tested here.
