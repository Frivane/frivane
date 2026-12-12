# Fixed first-hop deployment

[English](first-hop-deployment.md) · [Русский](first-hop-deployment.ru.md)

The first node A runs `aegis-server first-hop`. It forwards unchanged TCP streams
and UDP datagrams to one second node B. TLS, QUIC and device TLS terminate at B.
There is no choice of destination by SNI, HTTP, packet content or an address sent
by the client. DNS is not used for the upstream.

## Signed destination configuration

On the owner's trusted machine, first add the direct B to the signed fleet. The
record of A has its own entry addresses and the following role:

```json
"role":{"kind":"first_hop","next_server_id":"exit-b"}
```

The other required fields of the record are kept. The identity fields of A are
not used to authenticate B. The client takes the CA pins, the outer and inner
names, the registration name and the exit country from the signed record of B.
The relay/enrollment addresses are taken from A. The device private key stays the
same.

The existing `aegis-provision` can already sign such a record:

```sh
aegis-provision fleet --directory "$OWNER_FLEET_DIR" add \
  --server "$ENTRY_RECORD" --expires-at-unix-secs "$EXPIRY_UNIX"
```

`ENTRY_RECORD` is the full JSON `Server`, and `OWNER_FLEET_DIR` is the existing
private owner directory. Add B first, then A; remove them in the reverse order.
The list lifetime is limited to seven days. The command does not configure the
cloud, the firewall or a system service. The private signing key is not moved to
A.

Pass to A only the signed `own-fleet.json` and a separate configuration with the
trusted public key. The key must not be taken from the received list or from an
unverified network reply. A TOML example; replace the values in angle brackets
with data from the owner's trusted issue:

```toml
manifest = "own-fleet.json"
fleet_id = "<64 lowercase hex>"
signing_key = "<64 lowercase hex, Ed25519 public key>"
device_ca_sha256 = "<64 lowercase hex>"
server_id = "entry-a"
listen = "0.0.0.0:443"
service = "relay"

[limits]
max_tcp_connections = 1024
max_udp_associations = 1024
idle_timeout_ms = 60000
connect_timeout_ms = 10000
```

`manifest` is resolved relative to the TOML. The directories and files must
belong to a trusted operator and not allow writing by others. The existing
`secret_file` checks apply: usually 0600, or root:service-group 0640; access for
others is forbidden. The check of the signature, role, reference, time and limits
is done before the sockets are opened. Without a configuration the process
refuses to start. The optional `max_tcp_connections_per_source` (one IPv4 address
or IPv6 /64) and `max_udp_associations_per_prefix` (IPv4 /24 or IPv6 /64) are by
default equal to a quarter of the corresponding total limit. They appeared in
0.3.52: add them only after A is updated. The limits for connections and
associations allow 1–16384, the idle time 1–3600000 ms, the connection to B
1–60000 ms. By default TCP and UDP are listened on 443.

```sh
aegis-server first-hop --config /etc/aegis/first-hop.toml
```

Port 443 must be made available in advance to a separate unprivileged service
user through the operator's accepted capability setting or port forwarding.
Privilege-raising commands are not run here. For IPv6, run a separate instance
with `listen = "[::]:443"` given a suitable network configuration. Do not count
on identical dual-stack behavior of the OS.

If the enrollment of B listens on a separate port, run a second instance with
`service = "enrollment"` and a separate `listen` that matches the `enrollment` of
A in the signed list. Such an instance fixedly directs bytes to the `enrollment`
of B instead of the `relay` of B. The names and the CA of the client still refer
to B. You cannot direct two different services to one entry of A: the module does
not parse the streams. The initial issue of the profile and the invitation stays
a separate trusted procedure; this module does not rewrite old enrollment
profiles automatically.

## How B learns the address of A

All clients behind A come to B from one address. Starting with 0.3.52, node B
does not treat this address as one client: it does not ban it for other people's
login errors and gives it up to three quarters of each limit (TCP and QUIC before
authentication, inner handshakes and sessions, registration). A quarter stays for
direct clients. Device quotas do not change.

B takes the addresses of the first hops from the signed `own-fleet.json` that
lies next to the device CA: from the records with the role `first_hop`, the
fields `relay` and `enrollment`. The file is re-read once a minute; no restart is
needed. So the usual order of work does not change: sign the list with A and
deliver it to B.

If A goes out to the network from an address other than the one on which it
accepts clients, give the exit address explicitly. The order matters: first
update B to 0.3.52, then add the key. An older version with an unknown key will
not start.

```toml
# configuration of server B
[rate_limit]
first_hop_peers = ["<exit address of A>"]
```

```toml
# configuration of the registration service of B, top level of the file
first_hop_peers = ["<exit address of A>"]
```

On a server set up by the own-server installer, the update requires these two
files to match, byte for byte, the ones the installer creates. The explicit key
must be removed before the update and returned afterwards.

Do not add the address of A to `trusted_proxy_cidrs`. A client behind A writes
all bytes of the request itself, including the header with the address. With such
trust it could substitute someone else's address and ban its owner. The server
rejects a configuration in which one address is listed in both lists.

B still does not tell the clients behind A apart. One persistent client can take
a share of A and disturb its neighbors, although it can no longer ban them. The
number of connections from one source is limited by A itself. The full solution
is to pass the client address from A to B in a PROXY v2 header or in a signed
label. It is not implemented yet.

## Operation and client

On A, allow TCP/UDP entry only on the chosen ports, and allow the service's
outbound traffic only to the signed address and ports of B. Organize
administrative access separately. On B, limit network access to the address of A
if needed. The forwarder does not authenticate the source before allocating a
resource; global limits do not replace network protection against UDP spoofing,
reflection and volumetric attacks.

Each UDP client has its own connected upstream socket. Replies are accepted only
from B; the association is bound to the source IP/port, has a queue of eight
datagrams and is removed when idle. An overflowing queue means dropping, not
unbounded accumulation.

The UDP sender address is easy to forge, so a full table does not close the entry
to new clients. An association is considered confirmed when the client has sent a
datagram after a received reply. When there is not enough room, the new one
evicts the oldest unconfirmed one, but not one younger than 500 ms: that much is
allowed for the first exchange. If there are none, a confirmed one that has been
silent for longer than half of the idle limit is evicted. If there is none of
those either, the datagram is dropped. One IPv4 /24 or IPv6 /64 takes no more
than a quarter of the table and within this share evicts only itself.

One TCP source holds no more than a quarter of the connections, by default 256.
An extra connection is closed. If you have many users behind one carrier-grade
NAT (CGNAT) address, increase `max_tcp_connections_per_source`.

TCP keeps half-close; activity in either direction extends the common idle
timeout. A stop or the expiry of the list closes both entries and the current
sessions.

The process does not re-read the list on the fly. Update it atomically by trusted
delivery and restart before the expiry. A rollback of the revision between
restarts on A is not stored separately: the operator is responsible for the
freshness of delivery. The client keeps the previous checkpoint and rollback
check. On a running A, both the lifetime by the monotonic timer and a system
clock set backwards are checked.

Client selection, discovery, import of the backup envelope and held preparation
use the chain projection. The B referenced by A is excluded from automatic
selection and from the network inventory, even with an old preferred=B. Other
standalone nodes keep the owner's signed order. The old direct-selection API
`Fleet::attempts` continues to reject a chain. A trust error or an already
completed authentication forbids repeating the attempt with another node. The ECH
authority, the device key and the transport order are kept; an incompatible
change of the ECH name causes a refusal.

The forwarder log contains no client addresses, payload, keys or details of
network errors. An ordinary entry contains only the fact that work started; error
messages are fixed. OS and cloud logs are not managed by this module.

The loopback tests use free unprivileged ports. They check TCP/UDP, half-close,
limits and slot release, idle time, the check of the name and root of B, the
absence of payload in the observed TLS stream and a TLS failure when the
ciphertext is changed. This is not a field measurement of whitelist
reachability, performance or QUIC migration behavior. Linux code is not checked
on macOS.
