# Chain through a first node in Russia

[English](two-hop-chain.md) · [Русский](two-hop-chain.ru.md)

Project date: 04.12.2026. Basis: [own fleet](own-fleet-rotation.md), item 2
"Network robustness" of the roadmap. This document keeps the original design and
the description of the signed model. The implemented slice that followed: a
fixed L4 forwarder and a client projection of the address of A with the TLS
identity of B. Current commands, limits and operating constraints:
[deployment](first-hop-deployment.md). This work does not perform field
measurements or cloud qualification.

## Short summary

Use a fixed TCP/UDP forwarder in Russia as ingress and keep the existing outer
and device-authenticated inner TLS end to end from the client to the foreign
exit. Ingress sees connection metadata and ciphertext, never device private
keys or application plaintext. This provides neither anonymity against traffic
correlation nor guaranteed whitelist access: cloud tenancy does not whitelist
a VM. An additional ingress tunnel is a later option only if measurements
justify its complexity. Signed first-hop metadata rejects dangling links and
cycles. The L4 runtime fixes its destination from that metadata. Chain-aware
client selection uses ingress sockets with exit TLS identity and excludes the
referenced exit from direct fallback. Deployment details are linked above.

## Path and encryption boundaries

```text
Client ── TCP/UDP ──> first node A in Russia ── TCP/UDP ──> second node B ──> site
       [ existing outer TLS/QUIC and inner device TLS, up to B ]
       [        browser HTTPS up to the site itself, if the site uses HTTPS     ]
```

The recommended first prototype is fixed L4 forwarding. For TCP, A accepts a
connection and opens TCP to a predefined B; it copies bytes without terminating
TLS and without adding headers to the stream. For UDP, A keeps bounded client
associations and forwards unmodified datagrams to B. Both directions pass
through A; the reply is not sent directly to the client. Spoofing the original
client address is not needed. At the network level, B sees the address of A.
The forwarder limits UDP associations and their idle time. QUIC migration,
field characteristics and protection of the network against reflection need
separate measurements and operator configuration.

The client connects to the address of A, but verifies the outer TLS/QUIC and the
inner TLS of B itself: names, CA pins, ECH scope, validity periods and device
authentication must not be replaced with data from A or disabled. The device
private key stays on the client. A holds no TLS keys of B, no device CA, no list
signing key and no device invitations. B receives a certificate and a proof of
key possession; the device private key itself is not passed to B either. This
continues the existing outer/inner TLS nesting, with no additional
cryptographic termination at A. TLS protects data, but does not hide all
ClientHello parameters; in TLS 1.3 the messages after ServerHello are
encrypted, including Certificate.
[Basis: TLS 1.3, section 2](https://www.rfc-editor.org/rfc/rfc8446.html#section-2).

User requests, DNS and control operations must go inside the authenticated
channel to B. Enrollment/renewal need a separate fixed entry A → enrollment B
with verification of the identity of B; blindly substituting the address of A
into an old profile does not provide this. The new network slice needs checks
that there is no local DNS and no direct connections to B/the site when A
fails. Policy ACK, device revocation and policy expiry are checked on B as now.

A compromised A can read and modify ciphertext, delay, drop and replay packets,
and redirect the connection. As long as the pins and the client's trust are
kept, this causes a denial of service, not the ability to read plaintext.
Capture of the list key, of the trusted center or of a device is outside this
guarantee. Replaying an application request after authentication is not
allowed; an automatic direct exit when the chain fails is not a fallback path of
this scheme.

## What each party sees

| Party | Available information and limits |
| --- | --- |
| First node A and its administrator | Client IP/port (often CGNAT), B, duration, sizes, directions, open features of the outer handshake. User destination addresses and the content inside the inner TLS are not available; guesses from timing and volume are possible. |
| Second node B | Address of A, the authenticated device, tunnel requests, DNS and site addresses. Sees plain HTTP. For HTTPS, browser → site, it gets no HTTPS keys, and from the mere fact that the tunnel ends it does not get plaintext pages, URL paths or passwords. |
| Site | Address and network stack of the exit B, requests to the site, cookies and the user's application-level identity. The chain does not remove browser tracking and does not fix a mismatch between the TCP fingerprint of the exit and the browser's OS. |
| Mobile operator and censor before A | IP/port of A, TCP/UDP, timing, volumes, TLS/QUIC fingerprint and open ClientHello fields. The address of B does not follow from this segment, but the name of B may be visible without ECH. |
| Cloud of A and an observer of A → B | The link between A and B, its metadata, possible public TLS names. The cloud knows the tenant and may obtain the VM state. By correlating the two sides, the link between the client and B can be established. |

QUIC Initial does not keep ClientHello secret from an observer: its initial keys
are derived from public data. ECH, if supported and verified, hides the inner
name, but not the IP, timing and volume; the mandatory visible outer name
remains.
[QUIC TLS, sections 5.2 and 7](https://www.rfc-editor.org/rfc/rfc9001.html#section-7).
Two nodes give no protection against global correlation or collusion of
operators.

## How the first node looks from outside

A has a public cloud address, one or more pre-allocated TCP/UDP entries and
outgoing connections to the fixed B. The entry shows the client's transport
profile; TLS is answered by B. The name in ClientHello and the certificate on an
active connection can link A to B. An ordinary L4 forwarder by itself does not
create a site, a correct HTTP response or the identity of an allowed service. A
Russian IP, port 443 and a similar TLS fingerprint are not proof of
reachability.

If the filter checks only the address of A, the scheme may work. If a specific
allowed name, IP/name matching, an application protocol or some other
attestation of the service is required, transparent forwarding may fail. An
"allowed cloud" must not be promised as a property of a whole provider network.
The project does not assume using other people's domains, accounts or allowed
services without the right to do so. A separate public health page, if it is
needed, must be a service of our own; it does not make the tunnel allowed.

## Comparison of options and recommendation

| Property | TCP/UDP forwarding without TLS on A | Additional tunnel client → A, with a channel to B inside |
| --- | --- | --- |
| Encryption | Both existing TLS layers end at B. | The protective layer up to A ends at A, the inner channel to B stays end to end. Terminating only the tunnel at A and opening HTTP to B is not allowed. |
| Trust in A | Needed for delivery; stores only the forwarding configuration and connection state. | Stores its own server key, session state and separate ingress credentials; does not receive the device key or the inner TLS of B. |
| Appearance | The TLS name of B is visible unless ECH hides it; the TLS identity of A cannot be chosen independently. | The own ingress of A and its name can be authenticated independently. This is still not a whitelist guarantee. |
| Implementation cost | Fixed upstream, limits, return path, TCP/UDP checks. | Additional protocol, handshake, authorization of A, key rotation, nested framing and error handling. |
| Performance | No additional TLS layer; TCP is split into two legs. UDP keeps datagrams. | Adds CPU and overhead bytes, reduces the usable MTU. A reliable outer stream delays inner datagrams on loss; IP/TCP inside a reliable tunnel needs a separate check of how retransmissions interact. |
| Network authority | A can send only to the fixed B. | Even after ingress authorization, an arbitrary CONNECT or routing into the local network of A must not be allowed. |

Recommendation: start with L4 forwarding, because it keeps the existing trust
boundary up to B and needs fewer new keys and less protocol code. This is a
recommendation for a limited prototype, not a promise that it works under a
whitelist. If a real network needs an independent allowed TLS entry of A, return
to the nested tunnel after a legal and technical review. An independent outer
tunnel does not cancel the mandatory encryption up to B.

## Signed fleet model: implemented slice

The field `role: ServerRole` was added to `aegis-core::own_fleet::Server`.
`Direct` is the default value. In canonical JSON it is omitted entirely: earlier
lists, signature transcripts, checkpoints and the order of direct selection are
kept. An explicit `{"kind":"direct"}` is not a canonical record of the `role`
field; `null` is not used either. Example of the addition to server A:

```json
"role":{"kind":"first_hop","next_server_id":"exit-b"}
```

The `role` field goes after `device_ca_sha256`; inside it the order is `kind`,
then `next_server_id`. The reference is the exact `id` of server B from the
**same** list, not an address, URL or DNS name. The field holds no private keys
and no secrets. The general schema stays `aegis_fleet_servers_v1`, the signature
domain does not change. Old binaries with `deny_unknown_fields` will reject a
list with `role`; it must not be issued to them. New binaries accept the earlier
canonical form without re-signing.

The check runs both before signing (`Manifest::signing_bytes`) and on receipt
(`Trust::verify`). All earlier server restrictions are kept. B must be
`Direct`: a nonexistent reference, a reference to itself, any cycle and even an
acyclic chain longer than two servers give `Error::Format`. The order of A/B in
the array does not matter; several A may reference one B. Deleting or renaming B
requires changing the references at the same time. The new fields are part of
the canonical JSON under Ed25519 and of the checkpoint digest; changing them
requires a new signature and a new revision. Geography and whitelist inclusion
are not certified by the type.

[Home exits](trusted-circle.md) coexist with the first hop in one signed list,
but live in a separate `home_exits`. Such an exit cannot be the target of
`next_server_id`; its meeting point must also be `Direct`. Chain transport to a
home agent is not allowed in this slice. The optional country `exit_country` is
set only on B (`Direct`), and is rejected on a first hop. The hint gets the
country of B from the verified model; the hint itself grants no network
authority.

For the L4 executor, the `relay` and `enrollment` records of A are the addresses
of the forwarding entries corresponding to `relay` and `enrollment` of B. The
TLS identity and pins are chosen by B; the mandatory TLS fields that A already
has do not by themselves allow terminating a device there. The
`connection_server` projection keeps the addresses of A and takes the identity
of B; `connection_plan` excludes all B referenced by first nodes from the direct
candidates, even when preferred=B is kept. Standalone direct nodes keep the
signed order of the owner.

`Fleet::attempts` stays the API of direct selection and rejects a list with a
chain through `Error::UnsupportedTopology`. `Fleet::from_legacy` also rejects a
first hop. The common opener uses a separate `connection_attempts`; envelope
import and the network inventory use the same projection. Lists without a role
keep the earlier behavior. Held preparation gets the address of A with the pins
of B, and the network inventory contains only valid entries. A direct fallback
to the linked B is not allowed.

Enrollment needs a separate fixed entry A → enrollment B if B uses another port
for it. A separate forwarder instance with `service = "enrollment"` is provided
for it. Previously issued enrollment profiles are not rewritten automatically.
Projection, discovery, checkpoint and backup import do not cancel the trusted
issuing of keys and invitations. Privileged Linux routes and platform NE/Android
integrations need their own test stands; loopback checks of the common adapters
do not certify that they work in the OS.

## Risks for the operator of the first node in Russia

The technical absence of decryption does not mean the absence of legal
responsibility. Article 15.8 of Law No. 149-FZ provides restrictions for owners
of means of access to blocked resources, interaction with Roskomnadzor and
obtaining information about the owner through the hosting provider. Whether
these norms apply to a specific private forwarder must be assessed with a lawyer
before operation.
[Text of article 15.8](https://www.consultant.ru/document/cons_doc_LAW_61798/1a807328c80a540bd0bb724927d6e774595431dc/).
The Ministry of Digital Development also describes blocking of VPN services for
failure to meet requirements.
[Letter of 27.04.2026 No. P12-38124](https://www.consultant.ru/document/cons_doc_LAW_534443/).

The risks include identification of the tenant, requirements imposed on the
tenant or the hosting provider, blocking of the address, suspension of the
service and liability for violating applicable requirements. In addition, before
a product exists, a legal assessment is needed of the cloud terms, of the nature
of the service provided, of advertising, of licensing and of the processing of
personal data / cross-border transfer of metadata. This project draws no
conclusion about the specific elements of any violation and does not offer ways
to evade requirements. End-to-end encryption gives the operator no immunity.

Technically, A is vulnerable to DDoS, exhaustion of connection/UDP tables, costs
of other people's traffic, takeover of the cloud account and flow correlation.
Even without payload logs, the provider may have its own metadata. A future
forwarder needs a fixed B, a ban on being an open proxy and on access to
metadata/link-local/LAN, limits on state and bandwidth, UDP timeouts, safe
administration and budget signals. A simple L4 entry does not authenticate the
user before forwarding; the inner mTLS on B protects the exit, but not the costs
of A before authentication.

## Cost and latency

On top of one foreign server, there are the VM A, disk, public IP, outgoing
traffic, monitoring and maintenance. If both providers bill outgoing bytes, for
a useful download D and upload U, A sends about `D + U` outgoing bytes (to the
client and to B), and B also about `D + U` (to A and to the site), plus protocols
and retransmissions. In total about `2 × (D + U)` instead of one exit. For
example, with 100 GiB of download and 10 GiB of upload this is about 110 GiB on
each node before overhead; cloud GB and GiB must be converted to the tariff
units.

Monthly budget: `730 × (VM_A/hour + IP_A/hour + VM_B/hour + IP_B/hour) + disks +
E_A(outgoing volume of A) + E_B(outgoing volume of B) + maintenance`.
`E` accounts for included volumes, tiers, taxes and the contract. For Yandex
Cloud, the documentation prices the public IP and outgoing traffic separately;
prices depend on the region and currency. This is an example of the cost
structure, not a chosen tariff or a confirmed price of the project.
[VPC pricing rules](https://yandex.cloud/ru/docs/vpc/pricing).

For an exchange with B, the estimate of the path RTT is: `RTT(client,A) +
RTT(A,B) + processing at A`. The increase relative to the direct path is this
sum minus `RTT(client,B)`; the sign and size depend on the routes. A notional
25 + 55 instead of 65 ms gives about +15 ms per exchange; this is an arithmetic
example, not a measurement. A cold TCP connection needs both legs to be
established, then the existing TLS handshakes; a nested tunnel adds its own
setup. The speed is limited by the slowest leg, VM limits, loss and queues. We
need p50/p95/p99, not a promise of a constant addition in milliseconds.

## Open questions and measurements before a product

Only a candidate for research is publicly confirmed: Yandex Cloud has
[virtual machines](https://yandex.cloud/ru/docs/compute/concepts/vm) and a
[Russia region](https://yandex.cloud/ru/docs/overview/concepts/region).
The provider itself warns explicitly: hosting with it does not add a resource to
the whitelist automatically; the decision is made for each service separately.
[Obtaining information for the whitelist](https://yandex.cloud/ru/docs/overview/concepts/info-for-federal-ip-whitelist).
It follows that there is currently no confirmed "allowed cloud" for our VM.
Other clouds are not qualified by this work. The public sources were read on
04.12.2026; the reachability of our entries was not measured.

1. Which specific own services/IPs can legally be used as the entry? We need the
   hosting and inclusion terms, the consent of the provider if necessary, and a
   check of the applicable requirements. Do not carry over the status of a mass
   service to all addresses of its cloud.
2. What passes when a whitelist is really active: TCP 443 and UDP 443 separately,
   then only agreed additional ports? Compare the TCP handshake, TLS handshake,
   transfer of useful data and a long stream; do not count a single SYN/ACK as
   success. Check IPv4/IPv6, ECH/no ECH, name and address matching, ALPN, QUIC
   and a controlled H2 fallback.
3. Repeat the matrix on different mobile operators, in different regions, at
   different times and before/during/after restrictions. Confirm the mode with
   own control addresses and a publicly available service, without load on
   other people's infrastructure. Limit the result to a specific network/date;
   do not declare it a property of Russia.
4. Check A → B separately: foreign connectivity, long TCP/UDP sessions, loss and
   drops after a certain volume. Record RTT, TTFB, handshake, speed, CPU/memory
   use, outgoing bytes and the actual bill.
5. Check MTU/PMTUD, datagram sizes, NAT/CGNAT, UDP idle, network change, QUIC
   rebinding/migration, queues and loss. Compare the direct control path, L4 and
   the nested tunnel on the same traffic and sites.
6. Run failure checks: wrong B/CA/name, interception of A, device revocation,
   policy/list expiry, a break of each leg, replacement of the address of B, list
   update and backup import. Prove the absence of DNS/direct exit and of replay
   of already sent data. Check that A cannot be used to reach someone else's
   upstream.
7. Before a product, decide the storage of minimal metadata, its retention and
   access, costs before authentication, updating the configuration of A when B
   is rotated, and recovery after the loss of A. A separate security review, a
   legal opinion and reproducible network receipts without client data are
   needed.

## Implementation checks

The tests of the signed model keep the old JSON, a fixed transcript, the
signature of the role/reference, revisions, and rejection of dangling
references, cycles and long chains. The transport tests add TCP half-close, UDP
isolation, limits and idle, closing on list expiry, rejection of a missing
configuration and of a changed signed address. The TLS test stand checks the
root and name of B, the absence of payload in the observed stream and rejection
when ciphertext is changed. The client tests check the pins of B, the address of
A, the unchanged device key, held preparation, checkpoint persistence and
envelope import without a direct fallback to B.

Target commands:

```sh
cargo test --locked -p aegis-core --lib own_fleet::
cargo test --locked -p aegis-server --test first_hop
cargo test --locked -p aegis-client --lib own_fleet::
cargo test --locked -p aegis-client --bin aegis-client relay::fleet::
cargo test --locked -p aegis-provision fleet
cargo clippy --locked -p aegis-core -p aegis-server -p aegis-client --all-targets -- -D warnings
cargo fmt --all -- --check
```

Builds and tests run on mac-builder. Receipts and the state of a specific head are
kept in the private task journal. Linux code on macOS, field networks, root and
the full CI are not considered verified by this statement.
