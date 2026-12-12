# Trusted circle: a friend's home exit

[English](trusted-circle.md) · [Русский](trusted-circle.ru.md)

A slice from 04.12.2026 for the "Network robustness" item of the roadmap. Basis:
[own fleet](own-fleet-rotation.md). This branch has only the signed model,
validation and the test contract. There is no agent, reverse transport,
installation, limit enforcement or revocation commands yet. The test stands are
switched off; compilation, RED→GREEN and the full `rust` CI step were not
executed.
The branch is merged with the [first-hop chain](two-hop-chain.md). Both roles
are part of one signed `Manifest`. The target `FirstHop.next_server_id` must be
`ServerRole::Direct` from `servers`, so a home exit from `home_exits` cannot
become the second node. The meeting point of a home exit must also be a direct
server. Combining the chain with the reverse transport of a home agent needs a
separate project and is currently not allowed by the model.

## Who takes part and why

A friend abroad voluntarily provides an exit from a home address to one specific
fleet owner and to explicitly agreed devices. The friend installs the agent,
sees the load and can stop access immediately. The owner manages the list and
the device permissions. The fleet server serves as the meeting point and
forwards the encrypted streams. The final site sees the public address of the
home connection, possibly shared with other subscribers under CGNAT. This is
not a guarantee of bypassing blocks or of anonymity.

This is not classic P2P between users: there is no search for random nodes, no
DHT, no exchange of exits, no transit through clients, no automatic reciprocity,
no public pool and no resale of bandwidth. Installing the client does not make
it an exit. There is a separate server role `home_exit`, with separate consent
and revocation. So the person who accepts the risk is known, and the authority
is limited to one fleet. Compromise of the friend still endangers the traffic
that passes through them.

## Installation and rights: what is real

The first implementation must forward TCP requests and bounded UDP associations
through ordinary outgoing sockets. TUN, IP routing, raw sockets, traffic
capture, changing the system DNS and managing the home router are not needed.
TCP is implemented first; UDP is allowed only after a separate trial of DNS,
MTU, timers and protection against traffic amplification. The agent itself is
not written yet.

| Platform | Real minimal option | Limits |
| --- | --- | --- |
| Linux | A Rust binary agent run by an ordinary user; manual start or a systemd user service. No root and no capabilities. | Running after the user logs out needs linger to be allowed; this depends on the OS policy. Without it, continuous operation must not be promised. |
| macOS | A signed application with a voluntarily enabled Login Item/LaunchAgent in the friend's session. No system helper and no Network Extension. | Sleep, logout, shutdown and disabling background launch make the exit unavailable. Do not change power settings or autostart covertly. |
| OpenWrt | A package for a verified architecture; the administrator installs the package and a separate user once, and configures procd and isolation. The process itself runs without root. | There is no honest universal "install without administrator rights" option. A supported firmware, space, RAM and a CPU measurement are needed; do not promise support for any router. |

Basis: [systemd user service lifecycle](https://www.freedesktop.org/software/systemd/man/latest/loginctl.html),
[macOS background items](https://support.apple.com/guide/mac-help/open-items-automatically-when-you-log-in-mh15189/mac),
[user/group and limits parameters in procd](https://git.openwrt.org/openwrt/openwrt/tree/?path=package%2Fsystem%2Fprocd%2Ffiles%2Fprocd.sh).
The absence of root reduces the consequences of a mistake, but does not close
the access of ordinary sockets to the home network. Protection against such
access is separately mandatory.

## Invitation, signature and trust boundaries

1. The owner creates a short-lived one-time invitation for one exit. It binds
   `fleet_id`, the list signing key, the meeting point, the requested limits,
   the validity period and a random nonce. The invitation is passed over a
   personally chosen channel; the agent does not take its trust root from a
   random network reply.
2. The agent creates its own key locally. The friend checks the owner and the
   fleet fingerprint, accepts the terms and, if needed, lowers the limits. The
   confirmation binds the agent key, the invitation and the agreed terms. The
   format and the protection against reusing an invitation are not implemented
   yet.
3. The owner verifies the agent fingerprint outside the meeting-point channel
   and signs a new revision of the list with the `home_exit` role. The owner's
   signature allows the entry in the fleet; it does not replace the friend's
   consent. The agent has no list signing key, no private device CA and no right
   to issue invitations to clients.
4. In the future the meeting point authenticates the agent with a separate
   reverse-exit authority bound to one id. It does not give the rights of an
   ordinary relay/enrollment. The client verifies the list signature and the
   agent key, the agent verifies the device, the fleet and a fresh policy. The
   single statement of the meeting point about a client must not be trusted.

An inner authenticated channel "device → home agent" is proposed on top of the
forwarding of the meeting point, pinning the SHA-256 DER SPKI of the agent key.
The specific handshake and the binding of the role to the certificate still need
a design. The meeting point sees the home IP, devices, timing and volumes; the
final destinations can be hidden from it only by this inner channel. The friend
sees the destinations of the exit sockets and unencrypted application data, if
the application itself does not use TLS. The application's HTTPS must stay end
to end up to the site.

## NAT and incoming connections

| Option | Advantage | Cost and failure |
| --- | --- | --- |
| Manual port forwarding or public IPv6 with a firewall permission | Direct path and lower latency. | The friend opens incoming access; under CGNAT a single home port forward is not enough. A dynamic address needs a safe list update. |
| UPnP IGD, NAT-PMP, PCP where supported | The application can get a port mapping without manually configuring each session. | This is still an open incoming port. Gateway support and explicit consent are needed; double NAT and CGNAT do not go away. PCP helps only where the corresponding NAT supports it. |
| Reverse connection of the agent to the fleet server, forwarding through it | Needs no incoming port, no automatic mapping and no reachable public address at home. | All traffic goes through the meeting point; its bandwidth and the extra latency are paid for. A broken link closes the exit. |
| Meeting point only to establish a direct path, then hole punching | Potentially less transit traffic. | The result depends on NAT and filtering; it reveals direct addresses and complicates access and revocation. Do not include in the first product. |

UPnP maps incoming requests per the [WANIPConnection specification](https://upnp.org/specs/gw/UPnP-gw-WANIPConnection-v2-Service.pdf).
The limits of NAT-PMP and nested NAT are described in [RFC 6886](https://www.rfc-editor.org/rfc/rfc6886.html),
and PCP support in [RFC 6887](https://www.rfc-editor.org/rfc/rfc6887.html).

Only the reverse connection and data forwarding through the meeting point are
recommended. `rendezvous_only=true` forbids an automatic switch to a direct
path, UPnP/NAT-PMP and hole punching. The agent opens an outgoing authenticated
channel to an already signed server, and does bounded keepalives and reconnects
with backoff/jitter. No incoming listener on the home LAN/WAN is needed.
Outgoing access is also checked: a provider proxy and a strict firewall may
forbid this channel. They must not be changed automatically.

```text
device → reachable fleet server (meeting point)
                         ⇅ forwarding inside the reverse channel
                  home agent → site
```

The reverse channel is initiated by the home agent. Here the meeting point
forwards data, and does not merely introduce the parties. If it is blocked, the
home IP gives the client no fallback entry. The whitelist mode needs a
separately reachable first hop of the chain; the home role alone does not solve
this. A list of home addresses must not be presented as automatic rotation of
the client's entry addresses.

## Signed model in this slice

A separate module `home_exit` was added to `aegis-core::own_fleet`. At the end
of `Manifest`, after the earlier `servers`, there is an optional array
`home_exits`. `Server` contains a direct relay/enrollment or the first-hop role;
a home exit is a separate server role, and not an address for this old opener.

| HomeExit field in serialization order | Check and meaning |
| --- | --- |
| `id` | 1–64 ASCII letters/digits/`-`/`_`; unique among ordinary servers and home exits. |
| `role` | Mandatory value `home_exit`; an unknown role is rejected. |
| `identity_sha256` | 64 lowercase hex, not zero; SHA-256 DER SPKI of the agent key, unique among home exits. The key itself and the home IP are not published. |
| `rendezvous_server_id` | id of a direct server (`ServerRole::Direct`) in the same list. A first hop and a home exit cannot be the target. |
| `rendezvous_only` | Mandatory `true`. `false` is reserved for a separate future decision and is rejected now. |
| `limits` | All five integer fields are mandatory; zero, negative, fractional, null and unknown fields are rejected. |
| `exit_country` | Optional country of the final home exit, two uppercase ASCII letters. It is part of the signature and is skipped when absent. The operator sets an ISO 3166-1 alpha-2 code; this is not a geolocation measurement. |

The order of `HomeExitLimits`: `upload_bytes_per_sec` and
`download_bytes_per_sec` (`u32`, greater than zero), `quota_bytes` (`u64`,
greater than zero), `quota_period_secs` (`u32`, from 3600 to 2678400),
`max_connections` (`u16`, from 1 to 1024). The total of `servers` and
`home_exits` is at most 32; at least one ordinary server is mandatory. The
earlier document limit of 64 KiB, the validity period, the signature, the device
CA and the protection against revision rollback are kept.

An empty array is omitted when serializing. Old lists without `home_exits` are
parsed with an empty array and have the earlier bytes and the v1 signature. An
explicit empty array in a network envelope is non-canonical and is rejected. New
non-empty records are fully included in the earlier Ed25519 transcript; the
signature covers the role, key, meeting point, flag, all limits, the order and
the deletion of records. A new revision is needed for any change. Unknown or
repeated fields are not allowed.

Compatibility is one-way: an old client will reject the extended list because of
the unknown field. Until all clients are updated, such a list must not be
distributed as their only update. Capability negotiation is not done yet.
Safely ignoring the extension in old verifying code is forbidden.

`Fleet::home_exits()` provides the verified metadata. `servers()`,
`attempts()`, the opener and the network inventory keep working only with
ordinary servers; a list with a first hop is rejected fail-closed by direct
consumers. A new list does not enable a home exit by itself; a future explicit
choice of mode and a separate transport are needed. The legacy adapter creates
an empty `home_exits`. In this slice the limits are only validated, there is no
actual traffic limiting.

## Limits and protection of the home network: requirements for the agent

Initial proposed limits: 1 Mbit/s of outgoing and 5 Mbit/s of incoming traffic
to the Internet, 5 GB of useful data in total per day, 16 connections. This is a
starting point for trials, not a safe limit for any connection. The friend
chooses less according to their tariff and measured free bandwidth; it is
desirable to leave at least 80% of the narrow direction to the home. A pause, a
schedule, a counter of the remainder and a visible warning before the quota runs
out are needed.

`upload`/`download` are counted relative to the home connection to the
Internet: outgoing requests and incoming replies. The reverse channel occupies
both directions of the same line: the received reply is still sent to the client
through the meeting point. Therefore 1/5 Mbit/s of useful exit does not mean
1/5 Mbit/s of physical load on the line. The agent must separately limit the
total input/output of the reverse channel, accounting for overhead; the final
setting must show both estimates. The format of these additional local limits is
open.

The effective limit is the minimum of the signed ceiling and what the friend
allows locally. The owner cannot raise the local consent remotely. The aggregate
token bucket and the connection limit are common to all devices, not per stream;
the burst size still has to be agreed. The quota counts useful bytes of both
directions once, and all associations, without double counting of the reverse
forwarding. The period is fixed, aligned to Unix UTC (`floor(time / period)`),
and is not equal to a calendar month. The counter is stored durably; a restart,
reinstallation, a drop of the link and a clock rollback must not reset the
usage. Corruption of the state closes the exit until an explicit local decision.
The provider counts overhead differently.

On quota, pause or revocation, new streams are forbidden and active ones are
closed. They must not be silently sent through another home exit or directly
from the client. A speed reduction applies to already open streams. Separate
limits on CPU, memory, file descriptors and queues will be needed; they are not
in the model yet.

The agent must forbid targets in loopback, LAN, link-local, CGNAT, multicast,
service networks and the router's own addresses/services in all IP families,
including IPv4-mapped IPv6. DNS is checked against the final address of each
socket, with protection against rebinding and against access to local DNS as an
arbitrary exit. Rules against scanning, SMTP abuse and UDP amplification are
needed. The application checks targets even without root; on a router, isolation
by network rules is additionally needed. The exact policy of allowed targets
still has to be agreed.

## Revocation with one command

Below is the contract of a future CLI; these commands do not exist now. On the
friend's side, `aegis-home-exit revoke --all` must atomically forbid service,
close all sockets, cancel auto-connection and store a local revocation that
stays in force after a restart. It works without the network and without the
owner's permission. Resuming needs new local consent.

On the owner's side, `aegis-provision fleet home-exit revoke --id home-one` must
in one action revoke the agent's authority at the meeting point, close its
active channels, delete the record, increase the revision, sign and distribute
the list. Deleting from the JSON alone is not enough: live connections are kept,
and the old signed list stays valid until its expiry. The command must report an
incomplete revocation when any meeting point is unreachable, with no false
"done".

Remote revocation needs a short lease at the meeting point and the agent, not
renewable without a fresh policy; the proposed delay limit is 60 seconds, until
measured this is only a goal. A node cut off from management closes by the
lease. The seven-day list TTL and the one-hour policy window of an ordinary
fleet are too long for this purpose. Clock rollback, revocation during a network
partition and compromise of the meeting point itself need a separate protocol.
The friend's local stop stays an independent protection even when the fleet is
unreachable.

## What to show the friend and what to get consent for

Before activation a separate clear screen is needed, with no pre-checked
consent:

- Who the owner is, which devices are allowed, why the exit is needed and until
  when. New participants need a clear agreed procedure for adding them.
- "Someone else's traffic exits from the address of your connection. Complaints,
  site restrictions and provider inquiries may come to you." There is no promise
  that the friend will be legally protected by an agreement with the owner.
- Speed, quota, the cost of the tariff, background connections, sleep and
  autostart; a separate permission for any change of the network or of
  administrator rights.
- Who sees the home IP, destinations, timing and volumes; which counters are
  stored, the retention period, how to delete them and who has access. Do not
  write content, URLs, keys and invitations into an ordinary log.
- How to stop the exit immediately and revoke access locally, even without the
  Internet; how to remove the agent. The owner's contact for complaints and what
  to do in an incident.

Explicit consent is needed specifically to the role of an exit for someone
else's traffic, the set of allowed participants, the limits and the visibility
of data. Store locally the date, the version of the terms and the chosen
settings, and give the friend a copy. The consent of the account/network owner
is needed separately if the friend is not entitled to dispose of this
connection. A change of owner, of participants outside the agreed set or a raise
of the local limits needs renewed consent.

Risks: blocking of the address, CAPTCHA and reputation of shared family
accounts, copyright/fraud complaints, requests from law enforcement, provider
claims, extra payments, worse video calls, heating/energy and access to home
services in case of an agent error. Encrypted transport and the absence of
incoming ports do not remove these risks. The applicable obligations depend on
the country and the contract; before a pilot they are checked for the friend's
country. This is not a conclusion on legality in any jurisdiction. For example,
the [published residential AUP of Comcast](https://assets.xfinity.com/assets/dotcom/learn/Files/FEDCM-MIG/Batch-2/PDF/pages/Corporate/Customers/Policies/HighSpeedInternetAUP/Xfinity_Internet_AUP_Residential_ENG_02012021.pdf)
contains restrictions on proxy services; the current edition of one's own
contract must be checked separately, and an old example is not a permission to
run.

## Open questions and measurements before a product

| Question | What to measure or present before enabling |
| --- | --- |
| Reverse transport and first hop | CGNAT, double NAT, IPv4/IPv6, blocked UDP and outgoing TCP; success rate of connections, p50/p95 latency, bandwidth price of the meeting point. Separately the whitelist mode and replacing the meeting point with a new signed revision. |
| Authority and inner channel | Invitation format, one-time use, binding of role and key, replay, spoofing of the meeting point, policy expiry, device compromise. No unsigned stream may exit outward. |
| Revocation and pause | Open TCP/UDP during revocation, network partition, unreachable meeting point, restart and clock rollback. Check local revocation without a network and the upper bound of remote revocation; goal ≤60 s. |
| Bandwidth and quota | Mixed home load, video-call latency, bufferbloat, burst, all devices together; consumption of useful bytes against the provider's counter, surviving a restart and counter overflow. |
| Resources and lifecycle | CPU/RAM/temperature on the chosen OpenWrt, ARM/x86 Linux and macOS; sleep, Wi-Fi handover, IP change, router restart, logout, reconnect storm. Record the supported models and the minimum resources. |
| Home network | Rejections for private/loopback/link-local/CGNAT, DNS rebinding, mapped IPv6, a local public address, SMTP/UDP misuse; test with ordinary user rights and with a meeting-point error. |
| Compatibility | Old v1 bytes, an old client with a new list, migration of devices, canonical order and signature of each field, downgrade and checkpoint rollback. The extension must not be enabled before a migration plan. |
| Consent and daily life | Whether the friend understands the responsibility for the address, can stop the agent, whether the tariff and contract fit; check local norms and support in case of a complaint. No promises of legal immunity. |

The test contract is placed in `home_exit_tests.rs`; a separate commit of tests
precedes the implementation. For acceptance, RED on the test head, GREEN on the
implementation, the tests of Manifest consumers and the full applicable list of
`rust` steps from `.github/workflows/ci.yml` are needed, including workspace
clippy with `--all-features` and `-D warnings`. Short local checks do not
replace these runs.

## English summary

An explicitly invited friend hosts a separate residential exit for one owner's
fleet. This is not a public peer-to-peer network. Prefer an outbound authenticated
reverse connection with data relay through a fleet rendezvous; no inbound ports,
automatic UPnP/NAT-PMP, or direct fallback. Linux/macOS can use ordinary user
sockets; persistent OpenWrt installation needs administrator setup and a reduced
privilege service. The owner signs optional `home_exits` metadata, including role,
agent identity pin, rendezvous reference and mandatory aggregate limits. Old lists
retain their exact signing bytes; older readers reject extended lists. Existing
direct server selection never selects home exits. This slice implements only
types and validation. Agent transport, enforcement, invitation and revocation
commands are future work. Explicit informed consent, offline local revocation,
bounded remote revocation, LAN isolation and country/ISP review are required
before a product pilot. Rust execution is pending while build hosts are offline.
